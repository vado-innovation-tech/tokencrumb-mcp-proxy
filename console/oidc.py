"""OpenID Connect sign-in for the console administrators.

Authorization code flow with PKCE (S256), against any OpenID provider that publishes a discovery
document: Keycloak, Authentik, Entra ID, Okta, Google, Dex... A client secret is optional (a
confidential client sends it to the token endpoint; a public client relies on PKCE alone).

The ID token is verified here, never trusted as is: signature against the provider's JWKS
(RS256/384/512, PS256/384/512, ES256/384, EdDSA; never `none` or HMAC), `iss`, `aud`, `azp`,
`exp`, `iat` and the `nonce` bound to the login that started the flow. Roles come from one claim
of the ID token (default `groups`, a dotted path such as `realm_access.roles` is accepted) mapped
through two configured lists: administrators and approvers. A user in neither is refused.

Sessions are server-side: the browser holds a random identifier in an HttpOnly cookie.
Standard library plus `cryptography` only.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ADMIN = "admin"
APPROVER = "approver"
LEEWAY = 60  # seconds of clock skew tolerated on exp / iat
LOGIN_TTL = 600  # a login must come back from the provider within 10 minutes
MAX_PENDING = 1000
JWKS_REFRESH_INTERVAL = 30  # at most one forced JWKS refresh per 30 s (unknown kid)
METADATA_TTL = 3600

_HASHES = {"256": hashes.SHA256, "384": hashes.SHA384, "512": hashes.SHA512}
_CURVES = {"P-256": (ec.SECP256R1, "ES256", 32), "P-384": (ec.SECP384R1, "ES384", 48)}


class OIDCError(Exception):
    """A sign-in that must not succeed; the message is safe to show to the user."""


def _split(value: str | None) -> tuple[str, ...]:
    return tuple(v.strip() for v in (value or "").split(",") if v.strip())


@dataclass(frozen=True)
class Settings:
    issuer: str
    client_id: str
    redirect_uri: str
    client_secret: str = ""
    scopes: str = "openid profile email"
    groups_claim: str = "groups"
    admin_groups: tuple[str, ...] = ()
    approver_groups: tuple[str, ...] = ()
    session_ttl: int = 8 * 3600
    ca_file: str = ""

    @classmethod
    def from_env(cls, env: Mapping[str, str], public_url: str) -> "Settings":
        """Read `OIDC_*` variables; raise ValueError naming what is missing or wrong."""
        missing = [n for n in ("OIDC_ISSUER", "OIDC_CLIENT_ID") if not env.get(n, "").strip()]
        if missing:
            raise ValueError(f"CONSOLE_AUTH=oidc requires {', '.join(missing)}")
        issuer = env["OIDC_ISSUER"].strip().rstrip("/")
        parsed = urllib.parse.urlsplit(issuer)
        loopback = parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
            raise ValueError("OIDC_ISSUER must be an https URL (http only on loopback)")
        admins = _split(env.get("OIDC_ADMIN_GROUPS"))
        if not admins:
            raise ValueError("CONSOLE_AUTH=oidc requires OIDC_ADMIN_GROUPS (comma-separated)")
        try:
            ttl = int(env.get("OIDC_SESSION_TTL", "") or 8 * 3600)
        except ValueError:
            raise ValueError("OIDC_SESSION_TTL must be a number of seconds") from None
        if not 60 <= ttl <= 7 * 86400:
            raise ValueError("OIDC_SESSION_TTL must be between 60 and 604800 seconds")
        scopes = env.get("OIDC_SCOPES", "").strip() or "openid profile email"
        if "openid" not in scopes.split():
            raise ValueError("OIDC_SCOPES must include openid")
        return cls(
            issuer=issuer,
            client_id=env["OIDC_CLIENT_ID"].strip(),
            client_secret=env.get("OIDC_CLIENT_SECRET", "").strip(),
            redirect_uri=env.get("OIDC_REDIRECT_URI", "").strip() or f"{public_url}/auth/callback",
            scopes=scopes,
            groups_claim=env.get("OIDC_GROUPS_CLAIM", "").strip() or "groups",
            admin_groups=admins,
            approver_groups=_split(env.get("OIDC_APPROVER_GROUPS")),
            session_ttl=ttl,
            ca_file=env.get("OIDC_CA_FILE", "").strip(),
        )


def _b64url_decode(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _int(data: str) -> int:
    return int.from_bytes(_b64url_decode(data), "big")


def claim_values(claims: Mapping, path: str) -> list[str]:
    """Values of a possibly dotted claim (`realm_access.roles`), as a list of strings."""
    value: object = claims
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            return []
        value = value[part]
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def roles_for(claims: Mapping, settings: Settings) -> set[str]:
    groups = set(claim_values(claims, settings.groups_claim))
    # Some providers send groups as paths (`/tokencrumb-admins`): match either form.
    groups |= {g.lstrip("/") for g in groups}
    roles = set()
    if groups & set(settings.admin_groups):
        roles.add(ADMIN)
    if groups & set(settings.approver_groups):
        roles.add(APPROVER)
    return roles


@dataclass
class Identity:
    subject: str
    name: str
    roles: frozenset[str]
    expires_at: float
    id_token: str = field(default="", repr=False)

    def public(self) -> dict:
        return {"subject": self.subject, "name": self.name, "roles": sorted(self.roles)}


class Provider:
    """One configured OpenID provider: discovery, JWKS, login URL, code exchange."""

    def __init__(self, settings: Settings, clock: Callable[[], float] = time.time):
        self.settings = settings
        self.clock = clock
        self._lock = threading.Lock()
        self._metadata: tuple[float, dict] | None = None
        self._jwks: dict[str, dict] = {}
        self._jwks_fetched = 0.0
        self._ssl = ssl.create_default_context(cafile=settings.ca_file or None)

    # ------------------------------------------------------------------ HTTP

    def _request(self, url: str, data: dict | None = None) -> dict:
        headers = {"Accept": "application/json"}
        body = None
        if data is not None:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        req = urllib.request.Request(url, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10, context=self._ssl) as resp:
                return json.loads(resp.read(1 << 20))
        except urllib.error.HTTPError as err:
            raise OIDCError(f"identity provider answered {err.code} at {urllib.parse.urlsplit(url).path}") from None
        except (urllib.error.URLError, OSError, ValueError) as err:
            raise OIDCError(f"identity provider unreachable: {getattr(err, 'reason', err)}") from None

    def metadata(self) -> dict:
        with self._lock:
            if self._metadata and self.clock() - self._metadata[0] < METADATA_TTL:
                return self._metadata[1]
        doc = self._request(f"{self.settings.issuer}/.well-known/openid-configuration")
        if doc.get("issuer", "").rstrip("/") != self.settings.issuer:
            raise OIDCError("discovery document names another issuer")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            if not isinstance(doc.get(key), str):
                raise OIDCError(f"discovery document has no {key}")
        with self._lock:
            self._metadata = (self.clock(), doc)
        return doc

    def _key(self, kid: str | None) -> dict:
        with self._lock:
            known = self._jwks
            stale = self.clock() - self._jwks_fetched >= JWKS_REFRESH_INTERVAL
        match = [k for k in known.values() if kid is None or k.get("kid") == kid]
        if not match and stale:
            document = self._request(self.metadata()["jwks_uri"])
            keys = {k.get("kid") or str(i): k for i, k in enumerate(document.get("keys", []))
                    if isinstance(k, dict) and k.get("use", "sig") == "sig"}
            with self._lock:
                self._jwks, self._jwks_fetched = keys, self.clock()
            match = [k for k in keys.values() if kid is None or k.get("kid") == kid]
        if len(match) != 1:
            raise OIDCError("ID token signed with an unknown key")
        return match[0]

    # ------------------------------------------------------------------ flow

    def authorization_url(self, state: str, nonce: str, verifier: str) -> str:
        challenge = _b64url(hashlib.sha256(verifier.encode()).digest())
        query = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": self.settings.client_id,
            "redirect_uri": self.settings.redirect_uri,
            "scope": self.settings.scopes,
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        endpoint = self.metadata()["authorization_endpoint"]
        return f"{endpoint}{'&' if '?' in endpoint else '?'}{query}"

    def exchange(self, code: str, verifier: str, nonce: str) -> Identity:
        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.settings.redirect_uri,
            "client_id": self.settings.client_id,
            "code_verifier": verifier,
        }
        if self.settings.client_secret:
            form["client_secret"] = self.settings.client_secret
        tokens = self._request(self.metadata()["token_endpoint"], form)
        id_token = tokens.get("id_token")
        if not isinstance(id_token, str):
            raise OIDCError("token response has no ID token")
        claims = self.verify_id_token(id_token, nonce)
        roles = roles_for(claims, self.settings)
        if not roles:
            raise OIDCError("this account is in no console group: ask for administrator or approver access")
        name = next((str(claims[k]) for k in ("preferred_username", "email", "name") if claims.get(k)), claims["sub"])
        expires = min(self.clock() + self.settings.session_ttl, float(claims["exp"]) + self.settings.session_ttl)
        return Identity(str(claims["sub"]), name, frozenset(roles), expires, id_token)

    def end_session_url(self, id_token: str, after: str) -> str | None:
        try:
            endpoint = self.metadata().get("end_session_endpoint")
        except OIDCError:
            return None
        if not isinstance(endpoint, str):
            return None
        query = urllib.parse.urlencode({"id_token_hint": id_token, "post_logout_redirect_uri": after,
                                        "client_id": self.settings.client_id})
        return f"{endpoint}{'&' if '?' in endpoint else '?'}{query}"

    # ------------------------------------------------------------------ ID token

    def verify_id_token(self, token: str, nonce: str) -> dict:
        try:
            head_b64, body_b64, sig_b64 = token.split(".")
            header = json.loads(_b64url_decode(head_b64))
            claims = json.loads(_b64url_decode(body_b64))
            signature = _b64url_decode(sig_b64)
        except (ValueError, TypeError):
            raise OIDCError("malformed ID token") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise OIDCError("malformed ID token")
        _verify_signature(header, f"{head_b64}.{body_b64}".encode(), signature, self._key(header.get("kid")))
        now = self.clock()
        if claims.get("iss", "").rstrip("/") != self.settings.issuer:
            raise OIDCError("ID token from another issuer")
        audience = claims.get("aud")
        audiences = [audience] if isinstance(audience, str) else audience if isinstance(audience, list) else []
        if self.settings.client_id not in audiences:
            raise OIDCError("ID token meant for another client")
        if len(audiences) > 1 and claims.get("azp") != self.settings.client_id:
            raise OIDCError("ID token authorized for another client")
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] < now - LEEWAY:
            raise OIDCError("ID token expired")
        if isinstance(claims.get("iat"), (int, float)) and claims["iat"] > now + LEEWAY:
            raise OIDCError("ID token issued in the future")
        if not isinstance(claims.get("nonce"), str) or not secrets.compare_digest(claims["nonce"], nonce):
            raise OIDCError("ID token does not belong to this sign-in")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise OIDCError("ID token has no subject")
        return claims


def _verify_signature(header: dict, signed: bytes, signature: bytes, jwk: dict) -> None:
    alg = header.get("alg")
    if not isinstance(alg, str) or alg == "none" or alg.startswith("HS"):
        raise OIDCError("ID token algorithm refused")
    if jwk.get("alg") and jwk["alg"] != alg:
        raise OIDCError("ID token algorithm does not match its key")
    kty = jwk.get("kty")
    try:
        if alg[:2] in ("RS", "PS") and kty == "RSA" and alg[2:] in _HASHES:
            key = rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
            digest = _HASHES[alg[2:]]()
            pad = padding.PKCS1v15() if alg[:2] == "RS" else padding.PSS(
                mgf=padding.MGF1(digest), salt_length=padding.PSS.DIGEST_LENGTH)
            key.verify(signature, signed, pad, digest)
        elif alg in ("ES256", "ES384") and kty == "EC" and jwk.get("crv") in _CURVES:
            curve, expected, size = _CURVES[jwk["crv"]]
            if expected != alg or len(signature) != 2 * size:
                raise OIDCError("ID token signature does not match its key")
            key = ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), curve()).public_key()
            der = encode_dss_signature(int.from_bytes(signature[:size], "big"),
                                       int.from_bytes(signature[size:], "big"))
            key.verify(der, signed, ec.ECDSA(_HASHES[alg[2:]]()))
        elif alg == "EdDSA" and kty == "OKP" and jwk.get("crv") == "Ed25519":
            Ed25519PublicKey.from_public_bytes(_b64url_decode(jwk["x"])).verify(signature, signed)
        else:
            raise OIDCError("ID token algorithm refused")
    except InvalidSignature:
        raise OIDCError("ID token signature is invalid") from None
    except (KeyError, ValueError, TypeError):
        raise OIDCError("identity provider key is malformed") from None


@dataclass
class _Pending:
    nonce: str
    verifier: str
    created: float
    next_path: str


class Sessions:
    """Server-side sessions and in-flight logins, both bounded in time and size."""

    def __init__(self, clock: Callable[[], float] = time.time):
        self.clock = clock
        self._lock = threading.Lock()
        self._sessions: dict[str, Identity] = {}
        self._pending: dict[str, _Pending] = {}

    def begin(self, next_path: str = "/") -> tuple[str, _Pending]:
        state = secrets.token_urlsafe(32)
        pending = _Pending(secrets.token_urlsafe(32), secrets.token_urlsafe(48), self.clock(),
                           next_path if next_path.startswith("/") and not next_path.startswith("//") else "/")
        with self._lock:
            self._expire()
            if len(self._pending) >= MAX_PENDING:
                raise OIDCError("too many sign-ins in progress, try again shortly")
            self._pending[state] = pending
        return state, pending

    def take(self, state: str) -> _Pending:
        with self._lock:
            self._expire()
            pending = self._pending.pop(state, None)
        if pending is None:
            raise OIDCError("sign-in expired or already used: start again")
        return pending

    def open(self, identity: Identity) -> str:
        sid = secrets.token_urlsafe(32)
        with self._lock:
            self._expire()
            self._sessions[sid] = identity
        return sid

    def get(self, sid: str | None) -> Identity | None:
        if not sid:
            return None
        with self._lock:
            identity = self._sessions.get(sid)
            if identity and identity.expires_at <= self.clock():
                del self._sessions[sid]
                return None
            return identity

    def close(self, sid: str | None) -> Identity | None:
        with self._lock:
            return self._sessions.pop(sid, None) if sid else None

    def _expire(self) -> None:
        now = self.clock()
        self._pending = {k: v for k, v in self._pending.items() if now - v.created < LOGIN_TTL}
        self._sessions = {k: v for k, v in self._sessions.items() if v.expires_at > now}
