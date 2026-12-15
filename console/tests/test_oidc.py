"""Console sign-in: OIDC flow against a mocked identity provider, roles, and startup refusals.

Run from the repository root: python3 -m unittest discover -s console/tests
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

CONSOLE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CONSOLE))

import oidc  # noqa: E402


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(header: dict, claims: dict, sign) -> str:
    signed = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}"
    return f"{signed}.{b64url(sign(signed.encode()))}"


class FakeIdP:
    """Discovery, JWKS and token endpoint; the test plays the authorization endpoint."""

    def __init__(self):
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = self.rsa.public_key().public_numbers()
        self.jwks = {"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
                               "n": b64url(numbers.n.to_bytes(256, "big")),
                               "e": b64url(numbers.e.to_bytes(3, "big"))}]}
        self.codes: dict[str, dict] = {}
        idp = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, code, payload):
                body = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/realms/test/.well-known/openid-configuration":
                    base = idp.issuer
                    return self._json(200, {"issuer": base, "authorization_endpoint": f"{base}/auth",
                                            "token_endpoint": f"{base}/token", "jwks_uri": f"{base}/jwks",
                                            "end_session_endpoint": f"{base}/logout"})
                if self.path == "/realms/test/jwks":
                    return self._json(200, idp.jwks)
                self._json(404, {})

            def do_POST(self):
                form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
                grant = idp.codes.pop(form.get("code"), None)
                challenge = b64url(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
                if not grant or grant["challenge"] != challenge or form.get("client_id") != "console":
                    return self._json(400, {"error": "invalid_grant"})
                self._json(200, {"access_token": "opaque", "id_token": grant["id_token"]})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.issuer = f"http://127.0.0.1:{self.server.server_port}/realms/test"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def claims(self, nonce: str, **extra) -> dict:
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": "console", "sub": "user-1", "preferred_username": "alice",
                  "iat": now, "exp": now + 300, "nonce": nonce, "groups": ["tokencrumb-admins"]}
        claims.update(extra)
        return {k: v for k, v in claims.items() if v is not None}

    def rs256(self, claims: dict, kid: str = "k1", key=None) -> str:
        key = key or self.rsa
        return jwt({"alg": "RS256", "kid": kid, "typ": "JWT"}, claims,
                   lambda data: key.sign(data, padding.PKCS1v15(), hashes.SHA256()))

    def authorize(self, url: str, id_token_for) -> str:
        """Play the provider's authorization endpoint: issue a code bound to the PKCE challenge."""
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        assert query["code_challenge_method"] == "S256" and query["response_type"] == "code"
        code = b64url(os.urandom(16))
        self.codes[code] = {"challenge": query["code_challenge"], "id_token": id_token_for(query["nonce"])}
        return f"/auth/callback?code={code}&state={urllib.parse.quote(query['state'])}"


IDP: FakeIdP
server = None
CONSOLE_PORT = 0


def setUpModule():
    global IDP, server, CONSOLE_PORT
    IDP = FakeIdP()
    state = tempfile.mkdtemp(prefix="tc-console-test-")
    os.environ.update({
        "STATE_DIR": state, "CONSOLE_AUTH": "oidc", "OIDC_ISSUER": IDP.issuer, "OIDC_CLIENT_ID": "console",
        "OIDC_ADMIN_GROUPS": "tokencrumb-admins", "OIDC_APPROVER_GROUPS": "tokencrumb-approvers",
        "CONSOLE_PUBLIC_URL": "http://127.0.0.1:1", "TOKENCRUMB": "/nonexistent/tokencrumb",
    })
    import server as console  # noqa: E402  (reads the environment at import)
    server = console
    server.configure_auth()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    CONSOLE_PORT = httpd.server_port
    threading.Thread(target=httpd.serve_forever, daemon=True).start()


def request(method: str, path: str, cookie: str = "", body: dict | None = None, headers: dict | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", CONSOLE_PORT, timeout=10)
    hdrs = {"Host": "127.0.0.1"}
    if cookie:
        hdrs["Cookie"] = cookie
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs.update({"Content-Type": "application/json", "Content-Length": str(len(data))})
    hdrs.update(headers or {})
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    content = resp.read()
    cookies = {}
    for value in resp.headers.get_all("Set-Cookie") or []:
        name, _, rest = value.partition("=")
        cookies[name] = rest.split(";")[0]
    return resp.status, resp.headers, content, cookies


def sign_in(id_token_for=None, tamper=None) -> tuple[int, dict, bytes]:
    """Full browser round trip; returns the callback status, its cookies and body."""
    status, headers, _, cookies = request("GET", "/auth/login")
    assert status == 302, status
    login_cookie = f"tc_login={cookies['tc_login']}"
    callback = IDP.authorize(headers["Location"], id_token_for or (lambda n: IDP.rs256(IDP.claims(n))))
    if tamper:
        callback, login_cookie = tamper(callback, login_cookie)
    status, _, body, cookies = request("GET", callback, cookie=login_cookie)
    return status, cookies, body


class FlowTest(unittest.TestCase):
    def test_unauthenticated_page_redirects_and_api_answers_401(self):
        status, headers, _, _ = request("GET", "/")
        self.assertEqual(status, 302)
        self.assertEqual(headers["Location"], "/auth/login")
        status, _, body, _ = request("GET", "/api/me")
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body)["login"], "/auth/login")

    def test_login_redirect_carries_pkce_state_and_nonce(self):
        status, headers, _, cookies = request("GET", "/auth/login")
        self.assertEqual(status, 302)
        url = urllib.parse.urlsplit(headers["Location"])
        query = dict(urllib.parse.parse_qsl(url.query))
        self.assertEqual(f"{url.scheme}://{url.netloc}{url.path}", f"{IDP.issuer}/auth")
        self.assertEqual(query["client_id"], "console")
        self.assertEqual(query["code_challenge_method"], "S256")
        self.assertEqual(query["redirect_uri"], "http://127.0.0.1:1/auth/callback")
        self.assertIn("openid", query["scope"].split())
        self.assertEqual(cookies["tc_login"], query["state"])
        self.assertTrue(query["nonce"])

    def test_administrator_signs_in_and_uses_the_console(self):
        status, cookies, _ = sign_in()
        self.assertEqual(status, 302)
        session = f"tc_session={cookies['tc_session']}"
        status, _, body, _ = request("GET", "/api/me", cookie=session)
        self.assertEqual(status, 200)
        me = json.loads(body)
        self.assertEqual((me["auth"], me["name"], me["roles"]), ("oidc", "alice", ["admin"]))
        # An administrator passes the role check; the route itself then answers.
        status, _, _, _ = request("POST", "/api/approvals/deny", cookie=session, body={"id": "none"},
                                  headers={"X-Console": "1"})
        self.assertEqual(status, 400)
        # Without the CSRF header, refused before any action.
        status, _, _, _ = request("POST", "/api/approvals/deny", cookie=session, body={"id": "none"})
        self.assertEqual(status, 403)

    def test_approver_may_decide_approvals_but_not_administer(self):
        status, cookies, _ = sign_in(lambda n: IDP.rs256(IDP.claims(n, groups=["/tokencrumb-approvers"])))
        self.assertEqual(status, 302)
        session = f"tc_session={cookies['tc_session']}"
        self.assertEqual(json.loads(request("GET", "/api/me", cookie=session)[2])["roles"], ["approver"])
        status, _, _, _ = request("POST", "/api/approvals/deny", cookie=session, body={"id": "none"},
                                  headers={"X-Console": "1"})
        self.assertEqual(status, 400)  # allowed through, unknown approval
        status, _, body, _ = request("POST", "/api/services", cookie=session, body={},
                                     headers={"X-Console": "1"})
        self.assertEqual(status, 403)
        self.assertIn("administrators", json.loads(body)["error"])
        self.assertEqual(request("GET", "/api/sso", cookie=session)[0], 403)

    def test_account_in_no_console_group_is_refused(self):
        status, cookies, body = sign_in(lambda n: IDP.rs256(IDP.claims(n, groups=["staff"])))
        self.assertEqual(status, 403)
        self.assertNotIn("tc_session", cookies)
        self.assertIn(b"no console group", body)

    def test_forged_or_mismatched_tokens_are_refused(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cases = {
            "signature is invalid": lambda n: IDP.rs256(IDP.claims(n), key=other),
            "unknown key": lambda n: IDP.rs256(IDP.claims(n), kid="k2"),
            "does not belong to this sign-in": lambda n: IDP.rs256(IDP.claims("another-nonce")),
            "another client": lambda n: IDP.rs256(IDP.claims(n, aud="someone-else")),
            "another issuer": lambda n: IDP.rs256(IDP.claims(n, iss="https://evil.example")),
            "expired": lambda n: IDP.rs256(IDP.claims(n, exp=int(time.time()) - 3600)),
            "algorithm refused": lambda n: jwt({"alg": "none", "kid": "k1"}, IDP.claims(n), lambda d: b""),
            "authorized for another client": lambda n: IDP.rs256(IDP.claims(n, aud=["console", "x"], azp="x")),
        }
        for message, token in cases.items():
            with self.subTest(message):
                status, cookies, body = sign_in(token)
                self.assertEqual(status, 403)
                self.assertNotIn("tc_session", cookies)
                self.assertIn(message.encode(), body)

    def test_hmac_token_with_the_public_key_as_secret_is_refused(self):
        import hmac as _hmac
        token = lambda n: jwt({"alg": "HS256", "kid": "k1"}, IDP.claims(n),  # noqa: E731
                              lambda d: _hmac.new(IDP.jwks["keys"][0]["n"].encode(), d, "sha256").digest())
        status, _, body = sign_in(token)
        self.assertEqual(status, 403)
        self.assertIn(b"algorithm refused", body)

    def test_callback_from_another_browser_or_replayed_is_refused(self):
        status, _, body = sign_in(tamper=lambda cb, cookie: (cb, "tc_login=someone-elses-state"))
        self.assertEqual(status, 403)
        self.assertIn(b"state mismatch", body)
        # Replay of a callback whose state was already consumed.
        captured = {}

        def keep(callback, cookie):
            captured.update(callback=callback, cookie=cookie)
            return callback, cookie
        self.assertEqual(sign_in(tamper=keep)[0], 302)
        status, _, body, _ = request("GET", captured["callback"], cookie=captured["cookie"])
        self.assertEqual(status, 403)
        self.assertIn(b"expired or already used", body)

    def test_provider_error_is_shown_not_trusted(self):
        status, _, _, cookies = request("GET", "/auth/login")
        state = cookies["tc_login"]
        status, _, body, _ = request("GET", f"/auth/callback?error=access_denied&state={state}",
                                     cookie=f"tc_login={state}")
        self.assertEqual(status, 403)
        self.assertIn(b"access_denied", body)

    def test_logout_ends_the_session_and_visits_the_provider(self):
        _, cookies, _ = sign_in()
        session = f"tc_session={cookies['tc_session']}"
        status, headers, _, _ = request("GET", "/auth/logout", cookie=session)
        self.assertEqual(status, 302)
        self.assertTrue(headers["Location"].startswith(f"{IDP.issuer}/logout?"))
        self.assertEqual(request("GET", "/api/me", cookie=session)[0], 401)

    def test_open_redirect_after_login_is_refused(self):
        status, headers, _, cookies = request("GET", "/auth/login?next=//evil.example/")
        callback = IDP.authorize(headers["Location"], lambda n: IDP.rs256(IDP.claims(n)))
        status, headers, _, _ = request("GET", callback, cookie=f"tc_login={cookies['tc_login']}")
        self.assertEqual((status, headers["Location"]), (302, "/"))


class SignatureTest(unittest.TestCase):
    """ES256 and EdDSA providers, verified without a network round trip."""

    def provider(self, jwk: dict) -> oidc.Provider:
        settings = oidc.Settings(issuer="https://idp.example", client_id="console",
                                 redirect_uri="https://console.example/auth/callback", admin_groups=("a",))
        p = oidc.Provider(settings)
        p._key = lambda kid: jwk  # noqa: SLF001 - JWKS fetch is covered by FlowTest
        return p

    def claims(self):
        now = int(time.time())
        return {"iss": "https://idp.example", "aud": "console", "sub": "u", "exp": now + 60, "iat": now,
                "nonce": "n"}

    def test_es256(self):
        key = ec.generate_private_key(ec.SECP256R1())
        nums = key.public_key().public_numbers()
        jwk = {"kty": "EC", "crv": "P-256", "x": b64url(nums.x.to_bytes(32, "big")),
               "y": b64url(nums.y.to_bytes(32, "big"))}

        def sign(data):
            r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        token = jwt({"alg": "ES256"}, self.claims(), sign)
        self.assertEqual(self.provider(jwk).verify_id_token(token, "n")["sub"], "u")
        with self.assertRaises(oidc.OIDCError):
            self.provider(jwk).verify_id_token(token[:-4] + "AAAA", "n")

    def test_eddsa(self):
        key = Ed25519PrivateKey.generate()
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}
        token = jwt({"alg": "EdDSA"}, self.claims(), key.sign)
        self.assertEqual(self.provider(jwk).verify_id_token(token, "n")["sub"], "u")


class ConfigurationTest(unittest.TestCase):
    def test_roles_from_a_nested_claim(self):
        settings = oidc.Settings(issuer="https://idp.example", client_id="c", redirect_uri="r",
                                 groups_claim="realm_access.roles", admin_groups=("tc-admin",),
                                 approver_groups=("tc-approver",))
        claims = {"realm_access": {"roles": ["tc-approver", "tc-admin", 3]}}
        self.assertEqual(oidc.roles_for(claims, settings), {"admin", "approver"})
        self.assertEqual(oidc.roles_for({}, settings), set())

    def test_settings_refuse_incomplete_or_unsafe_values(self):
        base = {"OIDC_ISSUER": "https://idp.example/realms/x", "OIDC_CLIENT_ID": "c", "OIDC_ADMIN_GROUPS": "a"}
        self.assertEqual(oidc.Settings.from_env(base, "https://console.example").redirect_uri,
                         "https://console.example/auth/callback")
        for change, message in [({"OIDC_ISSUER": ""}, "OIDC_ISSUER"),
                                ({"OIDC_ISSUER": "http://idp.example"}, "https"),
                                ({"OIDC_ADMIN_GROUPS": " , "}, "OIDC_ADMIN_GROUPS"),
                                ({"OIDC_SCOPES": "profile"}, "openid"),
                                ({"OIDC_SESSION_TTL": "10"}, "OIDC_SESSION_TTL")]:
            with self.subTest(change), self.assertRaisesRegex(ValueError, message):
                oidc.Settings.from_env({**base, **change}, "https://console.example")

    def test_the_console_refuses_to_start_without_authentication(self):
        error = server.auth_config_error
        self.assertIn("CONSOLE_AUTH is not set", error({}))
        self.assertIn("one of", error({"CONSOLE_AUTH": "ldap"}))
        self.assertIn("CONSOLE_PASSWORD", error({"CONSOLE_AUTH": "basic", "CONSOLE_USER": "admin"}))
        self.assertIn("16 characters", error({"CONSOLE_AUTH": "basic", "CONSOLE_USER": "a", "CONSOLE_PASSWORD": "short"}))
        self.assertIsNone(error({"CONSOLE_AUTH": "basic", "CONSOLE_USER": "a", "CONSOLE_PASSWORD": "x" * 16}))
        self.assertIn("CONSOLE_DEV_NO_AUTH", error({"CONSOLE_AUTH": "none"}))
        self.assertIsNone(error({"CONSOLE_AUTH": "none", "CONSOLE_DEV_NO_AUTH": "1"}))
        self.assertIn("OIDC_ADMIN_GROUPS", error({"CONSOLE_AUTH": "oidc", "OIDC_ISSUER": "https://i.example",
                                                  "OIDC_CLIENT_ID": "c"}))


if __name__ == "__main__":
    unittest.main()
