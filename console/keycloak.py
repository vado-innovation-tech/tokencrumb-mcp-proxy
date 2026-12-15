"""Keycloak (realm TokenCrumb) vu par la console, via son compte de service `tokencrumb-console`.

Les droits d'un utilisateur sont ses rôles de realm `tool:<outil>` : le mapper Biscuit du client
`tokencrumb-agent` les transforme en `right("<outil>", "<opération>")` à chaque émission. Les
modifier ici est donc contraignant : le mandat suivant (au plus tard 5 min) les reflète, et
l'utilisateur ne peut pas s'en affranchir depuis son poste.

Groupes `<service>-full` : tous les outils d'un service, groupes par défaut du realm. Restreindre
un utilisateur le sort de ces groupes et lui attribue directement les rôles choisis.
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROLE_PREFIX = "tool:"
MAPPER = "oidc-biscuit-mapper"


class KeycloakError(RuntimeError):
    pass


class Keycloak:
    def __init__(self, base: str, realm: str, client_id: str, secret: str, agent_client: str,
                 redirect_uri: str = "http://127.0.0.1:49517/callback") -> None:
        self.base = base.rstrip("/")
        self.realm = realm
        self.client_id = client_id
        self.secret = secret
        self.agent_client = agent_client
        self.redirect_uri = redirect_uri
        self._token: str | None = None
        self._expires = 0.0
        self._lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        return bool(self.base and self.realm and self.secret)

    @property
    def issuer(self) -> str:
        return f"{self.base}/realms/{self.realm}"

    def agent_config(self) -> dict:
        oidc = f"{self.issuer}/protocol/openid-connect"
        return {"issuer": self.issuer, "authorization_endpoint": f"{oidc}/auth",
                "token_endpoint": f"{oidc}/token", "client_id": self.agent_client,
                "redirect_uri": self.redirect_uri}

    # ------------------------------------------------------------ transport

    def _service_token(self) -> str:
        with self._lock:
            if self._token and time.time() < self._expires - 30:
                return self._token
            body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.client_id,
                                           "client_secret": self.secret}).encode()
            req = urllib.request.Request(f"{self.issuer}/protocol/openid-connect/token", data=body)
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.load(resp)
            except (urllib.error.URLError, ValueError) as err:
                raise KeycloakError(f"jeton de service Keycloak indisponible : {getattr(err, 'reason', err)}")
            self._token, self._expires = data["access_token"], time.time() + data.get("expires_in", 60)
            return self._token

    def _call(self, method: str, path: str, data=None):
        headers = {"Authorization": f"Bearer {self._service_token()}"}
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{self.base}/admin/realms/{self.realm}{path}", data=body,
                                     headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as err:
            detail = err.read().decode(errors="replace")[:200]
            raise KeycloakError(f"Keycloak {method} {path} : HTTP {err.code} {detail}")
        except urllib.error.URLError as err:
            raise KeycloakError(f"Keycloak injoignable : {err.reason}")

    # ------------------------------------------------------------ utilisateurs

    def users(self) -> list[dict]:
        return [{"id": u["id"], "username": u["username"], "email": u.get("email"),
                 "enabled": u.get("enabled", True), "created": u.get("createdTimestamp")}
                for u in self._call("GET", "/users?max=500&briefRepresentation=true")]

    def find_user(self, username: str) -> dict | None:
        q = urllib.parse.quote(username)
        found = [u for u in self._call("GET", f"/users?username={q}&exact=true") if u["username"] == username]
        return found[0] if found else None

    def user_tools(self, uid: str) -> list[str]:
        roles = self._call("GET", f"/users/{uid}/role-mappings/realm/composite")
        return sorted(r["name"][len(ROLE_PREFIX):] for r in roles if r["name"].startswith(ROLE_PREFIX))

    def user_groups(self, uid: str) -> list[dict]:
        return self._call("GET", f"/users/{uid}/groups")

    def create_user(self, username: str, email: str | None, password: str,
                    first_name: str = "", last_name: str = "") -> str:
        # Profil complet : sinon Keycloak impose « Update profile » à la première connexion.
        rep = {"username": username, "enabled": True, "emailVerified": bool(email),
               "firstName": first_name or username, "lastName": last_name or "-",
               "credentials": [{"type": "password", "value": password, "temporary": False}]}
        if email:
            rep["email"] = email
        self._call("POST", "/users", rep)
        user = self.find_user(username)
        if not user:
            raise KeycloakError("utilisateur créé mais introuvable")
        return user["id"]

    def logout(self, uid: str) -> None:
        self._call("POST", f"/users/{uid}/logout")

    def set_user_tools(self, uid: str, tools: list[str], services: dict[str, list[str]]) -> str:
        """Droits exacts de l'utilisateur. Tous les outils de tous les services → groupes `-full` ;
        sinon, hors des groupes `-full` et rôles attribués un par un."""
        wanted = set(tools)
        everything = {t for names in services.values() for t in names}
        groups = {g["name"]: g for g in self._call("GET", "/groups?briefRepresentation=true")}
        member = {g["name"] for g in self.user_groups(uid)}
        direct = {r["name"]: r for r in self._call("GET", f"/users/{uid}/role-mappings/realm")
                  if r["name"].startswith(ROLE_PREFIX)}
        if wanted == everything:
            for service in services:
                group = groups.get(f"{service}-full")
                if group and group["name"] not in member:
                    self._call("PUT", f"/users/{uid}/groups/{group['id']}")
            if direct:
                self._call("DELETE", f"/users/{uid}/role-mappings/realm", list(direct.values()))
            return "groupes complets"
        for name in member:
            if name.endswith("-full") and name in groups:
                self._call("DELETE", f"/users/{uid}/groups/{groups[name]['id']}")
        wanted_roles = {f"{ROLE_PREFIX}{t}" for t in wanted}
        extra = [r for n, r in direct.items() if n not in wanted_roles]
        missing = [self._call("GET", f"/roles/{urllib.parse.quote(n, safe='')}")
                   for n in sorted(wanted_roles - set(direct))]
        if extra:
            self._call("DELETE", f"/users/{uid}/role-mappings/realm", extra)
        if missing:
            self._call("POST", f"/users/{uid}/role-mappings/realm", missing)
        return f"{len(wanted)} rôle(s) attribué(s) directement"

    # ------------------------------------------------------------ catalogue d'outils

    def sync_tools(self, catalog: dict[str, dict]) -> None:
        """Aligne Keycloak sur les outils découverts : rôles `tool:*`, groupes `<service>-full`
        (par défaut), table rôles → droits du mapper Biscuit du client agent.
        Un catalogue vide (console sans service) ne modifie rien : il viderait les droits."""
        if not catalog:
            return
        existing = {r["name"] for r in self._call("GET", "/roles?max=1000&briefRepresentation=true")}
        for public, spec in catalog.items():
            name = f"{ROLE_PREFIX}{public}"
            if name not in existing:
                self._call("POST", "/roles", {"name": name,
                                              "description": f"Droit TokenCrumb : {public} ({spec['operation']})"})
        groups = {g["name"]: g for g in self._call("GET", "/groups?briefRepresentation=true")}
        defaults = {g["name"] for g in self._call("GET", "/default-groups")}
        services: dict[str, list[str]] = {}
        for public, spec in catalog.items():
            services.setdefault(spec["service"], []).append(public)
        for service, tools in services.items():
            gname = f"{service}-full"
            if gname not in groups:
                self._call("POST", "/groups", {"name": gname, "attributes": {"tokencrumb.service": [service]}})
                groups = {g["name"]: g for g in self._call("GET", "/groups?briefRepresentation=true")}
            gid = groups[gname]["id"]
            have = {r["name"] for r in self._call("GET", f"/groups/{gid}/role-mappings/realm")}
            add = [self._call("GET", f"/roles/{urllib.parse.quote(ROLE_PREFIX + t, safe='')}")
                   for t in tools if ROLE_PREFIX + t not in have]
            if add:
                self._call("POST", f"/groups/{gid}/role-mappings/realm", add)
            if gname not in defaults:
                self._call("PUT", f"/default-groups/{gid}")
        client = self._call("GET", f"/clients?clientId={urllib.parse.quote(self.agent_client)}")[0]
        for mapper in self._call("GET", f"/clients/{client['id']}/protocol-mappers/models"):
            if mapper["protocolMapper"] != MAPPER:
                continue
            rights = [{"role": f"{ROLE_PREFIX}{p}", "tool": p, "operation": s["operation"]}
                      for p, s in sorted(catalog.items())]
            if json.loads(mapper["config"].get("biscuit.role.rights") or "[]") != rights:
                mapper["config"]["biscuit.role.rights"] = json.dumps(rights)
                self._call("PUT", f"/clients/{client['id']}/protocol-mappers/models/{mapper['id']}", mapper)
