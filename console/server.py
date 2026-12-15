#!/usr/bin/env python3
"""Console TokenCrumb : clients d'un côté, services MCP de l'autre, la gateway au milieu.

- Services : URL MCP + en-têtes secrets ; la console découvre les outils (tools/list),
  génère la politique et (re)lance `tokencrumb serve` avec un point d'entrée par service.
- Clients : une clé d'agent par client ; l'opérateur choisit les outils, le budget et la
  durée. Restreindre = atténuation hors ligne (bloc ajouté). Élargir = l'autorité émet un
  nouveau mandat et révoque l'ancien : jamais d'élargissement d'un mandat existant.
- Multi-autorité : un outil peut exiger la co-signature d'une seconde autorité,
  l'approbateur (clé distincte). Le détenteur du mandat envoie une requête liée à la
  dernière signature du jeton ; l'approbateur signe un bloc tiers sans voir le jeton ; le
  bloc est ajouté au mandat. La gateway ne lit ce bloc que pour les outils qui l'exigent.
  Poste SSO : la console signe pour la copie que le poste a publiée, le poste ajoute le bloc
  à son propre mandat, puis le fait re-signer à chaque renouvellement Keycloak jusqu'à
  l'échéance de l'approbation.
- Clients distants : la clé privée de l'agent est générée sur le poste client
  (`tokencrumb-agent enroll`) ; seule la clé publique arrive ici, avec un code d'enrôlement
  à usage unique. Le poste tire ensuite son mandat avec un jeton de tirage : un mandat seul
  ne sert à rien sans la clé de l'agent (profil hardened_biscuit_anchored).

La console détient la clé privée de l'autorité : la protéger (connexion OIDC, réseau, volume).

Authentication (CONSOLE_AUTH, required): `oidc` (administrators sign in with any OpenID
provider, see oidc.py and README.md), `basic` (single account, explicit opt-in) or `none`
(development only, refused unless CONSOLE_DEV_NO_AUTH=1).
"""
from __future__ import annotations

import html
import json
import os
import re
import unicodedata
import base64
import hashlib
import hmac
import secrets as rnd
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from keycloak import Keycloak, KeycloakError

try:  # connexion OIDC des administrateurs (requiert `cryptography`)
    import oidc
except ImportError:  # pragma: no cover - mode sans la dépendance
    oidc = None

try:  # vérification des preuves DPoP (Ed25519) des postes SSO
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:  # pragma: no cover - mode local sans la dépendance
    Ed25519PublicKey = None

HERE = Path(__file__).resolve().parent
ENV = os.environ.get
STATE = Path(ENV("STATE_DIR", str(HERE / "state")))
STATIC = HERE / "static"
TOKENCRUMB = ENV("TOKENCRUMB", "tokencrumb")
CONSOLE_HOST = ENV("CONSOLE_HOST", "127.0.0.1")
CONSOLE_PORT = int(ENV("CONSOLE_PORT", "19490"))
GATEWAY_HOST = ENV("GATEWAY_HOST", "127.0.0.1")
GATEWAY_PORT = int(ENV("GATEWAY_PORT", "19480"))
# URL de la gateway vue des clients (route OpenShift en déploiement).
GATEWAY_PUBLIC_URL = ENV("GATEWAY_PUBLIC_URL", f"http://127.0.0.1:{GATEWAY_PORT}").rstrip("/")
CONSOLE_PUBLIC_URL = ENV("CONSOLE_PUBLIC_URL", f"http://127.0.0.1:{CONSOLE_PORT}").rstrip("/")
ALLOWED_HOSTS = {h.strip() for h in ENV("ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()}
AUDIENCE = ENV("AUDIENCE", "console-gateway")
GATEWAY_ID = ENV("GATEWAY_ID", "gw-console")
CONSOLE_USER = ENV("CONSOLE_USER", "")
CONSOLE_PASSWORD = ENV("CONSOLE_PASSWORD", "")
AUTH_MODES = ("oidc", "basic", "none")
AUTH_MODE = ENV("CONSOLE_AUTH", "").strip().lower()
SECURE_COOKIES = CONSOLE_PUBLIC_URL.startswith("https://")
SESSION_COOKIE = "__Host-tc_session" if SECURE_COOKIES else "tc_session"
LOGIN_COOKIE = "__Host-tc_login" if SECURE_COOKIES else "tc_login"
OIDC_SETTINGS = None
OIDC_PROVIDER = None
SESSIONS = oidc.Sessions() if oidc else None
# Routes an approver may use: read the state, and decide on approval requests.
APPROVER_POSTS = {"/api/approvals/approve", "/api/approvals/deny", "/api/approvals/revoke"}
APPROVER_GETS = {"/api/state", "/api/me"}


def auth_config_error(env=os.environ) -> str | None:
    """Why the console must not start with this authentication setting, or None."""
    mode = env.get("CONSOLE_AUTH", "").strip().lower()
    if not mode:
        return ("CONSOLE_AUTH is not set: choose oidc (recommended), basic, or none for local "
                "development (with CONSOLE_DEV_NO_AUTH=1). The console holds the authority key.")
    if mode not in AUTH_MODES:
        return f"CONSOLE_AUTH must be one of {', '.join(AUTH_MODES)}"
    if mode == "basic" and not (env.get("CONSOLE_USER") and env.get("CONSOLE_PASSWORD")):
        return "CONSOLE_AUTH=basic requires CONSOLE_USER and CONSOLE_PASSWORD"
    if mode == "basic" and len(env.get("CONSOLE_PASSWORD", "")) < 16:
        return "CONSOLE_PASSWORD must be at least 16 characters"
    if mode == "none" and env.get("CONSOLE_DEV_NO_AUTH") != "1":
        return "CONSOLE_AUTH=none is for local development only: also set CONSOLE_DEV_NO_AUTH=1"
    if mode == "oidc":
        if oidc is None:
            return "CONSOLE_AUTH=oidc requires the Python package `cryptography`"
        try:
            oidc.Settings.from_env(env, CONSOLE_PUBLIC_URL)
        except ValueError as err:
            return str(err)
    return None


def configure_auth() -> None:
    """Validate the authentication setting at startup; refuse to start without one."""
    global OIDC_SETTINGS, OIDC_PROVIDER
    error = auth_config_error()
    if error:
        raise SystemExit(f"console: {error}")
    if AUTH_MODE == "oidc":
        OIDC_SETTINGS = oidc.Settings.from_env(os.environ, CONSOLE_PUBLIC_URL)
        OIDC_PROVIDER = oidc.Provider(OIDC_SETTINGS)
    elif AUTH_MODE == "none":
        print("console: WARNING authentication disabled (CONSOLE_AUTH=none): local development only",
              file=sys.stderr, flush=True)
# Keycloak de prod : realm TokenCrumb, émetteur des mandats des postes SSO.
KEYCLOAK = Keycloak(ENV("KEYCLOAK_URL", ""), ENV("KEYCLOAK_REALM", "tokencrumb"),
                    ENV("KEYCLOAK_CONSOLE_CLIENT", "tokencrumb-console"), ENV("KEYCLOAK_CONSOLE_SECRET", ""),
                    ENV("KEYCLOAK_AGENT_CLIENT", "tokencrumb-agent"))
KEYCLOAK_PUB = ENV("KEYCLOAK_BISCUIT_PUB", "").strip()  # clé épinglée, jamais lue depuis Keycloak
# External issuers whose mandates the gateway also accepts, such as tokencrumb-exchange: files
# holding a pinned `ed25519/<hex>` public key (the exchange writes `root.key.pub`), comma-separated.
ISSUER_PUB_FILES = [Path(p.strip()) for p in ENV("ISSUER_PUB_FILES", "").split(",") if p.strip()]
SSO_REFRESH_WINDOW = 90
MAX_ATTENUATION_TOOLS = 64  # `tokencrumb attenuate` (biscuit_ops.rs)
# CA à distribuer aux postes pour joindre la console et la gateway (CA privée d'un ingress) ;
# aucune par défaut : avec un certificat public, /agent/ca.pem répond 404.
CA_FILE = Path(ENV("CONSOLE_CA_FILE", "")) if ENV("CONSOLE_CA_FILE") else None
ONLINE_WINDOW = 45  # s : le poste client tire son mandat toutes les 10 s
ENROLL_TTL = 3600
PUBKEY = re.compile(r"^ed25519/[0-9a-f]{64}$")
SLUG = re.compile(r"^[a-z][a-z0-9-]{0,30}$")
HEADER = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")
TTLS = {"5m": 300, "15m": 900, "1h": 3600, "8h": 28800}
# Multi-autorité : l'approbateur et le prédicat qu'il a le droit d'affirmer (policy.yaml).
APPROVER = "approver"
ENDORSEMENT = "approval"
APPROVAL_TTLS = {"2m": 120, "5m": 300, "15m": 900}
MISSING_ENDORSEMENT = "third-party endorsement missing"
# Droit accordé par l'autorité propriétaire d'un outil, à la place du droit Keycloak/racine.
GRANT = "grant"
GRANT_TTLS = {"15m": 900, "1h": 3600, "8h": 28800}
MISSING_GRANT = "third-party grant missing"
# Restriction par argument (ex. dépôt GitHub) : alphabet imposé par la gateway (canonicalize_arg).
ARG_NAME = re.compile(r"^[a-z][a-z0-9_]{0,30}$")
ARG_VALUE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

LOCK = threading.RLock()
GATEWAY: dict = {"proc": None, "error": None, "started_at": None, "mapped": set()}


# ---------------------------------------------------------------- état persistant

def now() -> float:
    return time.time()


def iso(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None


def load(name: str, default):
    path = STATE / name
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def save(name: str, data) -> None:
    path = STATE / name
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def db() -> dict:
    return load("console.json", {"services": {}, "clients": {}})


def run(*args: str, env: dict | None = None) -> str:
    proc = subprocess.run(
        [TOKENCRUMB, *args], capture_output=True, text=True, env=env, timeout=30
    )
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip() or f"échec de {args[0]}")
    return proc.stdout


def ensure_keys() -> None:
    STATE.mkdir(mode=0o700, exist_ok=True)
    (STATE / "mandates").mkdir(mode=0o700, exist_ok=True)
    (STATE / "approvals").mkdir(mode=0o700, exist_ok=True)
    for kind, name in (("authority", "authority"), ("audit", "audit"), ("third-party", APPROVER)):
        if not (STATE / f"{name}.key").exists():
            run("keygen", "--type", kind, "--out", str(STATE / name))
    if KEYCLOAK_PUB:
        if not PUBKEY.match(KEYCLOAK_PUB):
            raise SystemExit("KEYCLOAK_BISCUIT_PUB : ed25519/<64 hex> attendu")
        (STATE / "keycloak.pub").write_text(KEYCLOAK_PUB + "\n")
    issuers = STATE / "issuers"
    issuers.mkdir(mode=0o700, exist_ok=True)
    for stale in issuers.glob("*.pub"):
        stale.unlink()
    for index, source in enumerate(ISSUER_PUB_FILES):
        try:
            key = source.read_text().strip()
        except OSError as err:
            raise SystemExit(f"ISSUER_PUB_FILES: cannot read {source}: {err.strerror}")
        if not PUBKEY.match(key):
            raise SystemExit(f"ISSUER_PUB_FILES: {source} must hold one ed25519/<64 hex> public key")
        (issuers / f"{index}.pub").write_text(key + "\n")
    refresh_revocations()


def refresh_revocations() -> None:
    """(Re)publie la liste signée : sans `--add`, nouvelle séquence et nouvelle fenêtre."""
    run("revoke", "--key", str(STATE / "authority.key"), "--out", str(STATE / "revoked.list"))


# ---------------------------------------------------------------- découverte MCP

def mcp_post(url: str, headers: dict, body: dict, session: str | None) -> tuple[dict | None, str | None]:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json, text/event-stream")
    req.add_header("MCP-Protocol-Version", "2025-06-18")
    if session:
        req.add_header("Mcp-Session-Id", session)
    for key, value in headers.items():
        req.add_header(key, value)
    with urllib.request.urlopen(req, timeout=20) as resp:
        session = resp.headers.get("Mcp-Session-Id") or session
        raw = resp.read().decode("utf-8", "replace")
        ctype = resp.headers.get("Content-Type", "")
    if not raw.strip():
        return None, session
    if "text/event-stream" in ctype:
        for line in raw.splitlines():
            if line.startswith("data:"):
                msg = json.loads(line[5:].strip())
                if msg.get("id") == body.get("id"):
                    return msg, session
        return None, session
    return json.loads(raw), session


def discover(url: str, headers: dict) -> dict:
    init, session = mcp_post(url, headers, {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "tokencrumb-console", "version": "1"}}}, None)
    if not init or "error" in init:
        raise RuntimeError(f"initialize refusé : {json.dumps((init or {}).get('error'), ensure_ascii=False)}")
    mcp_post(url, headers, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    tools, cursor = [], None
    for _ in range(20):
        params = {"cursor": cursor} if cursor else {}
        page, session = mcp_post(url, headers, {
            "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": params}, session)
        if not page or "error" in page:
            raise RuntimeError(f"tools/list refusé : {json.dumps((page or {}).get('error'), ensure_ascii=False)}")
        for tool in page["result"].get("tools", []):
            notes = tool.get("annotations") or {}
            tools.append({
                "name": tool["name"],
                "title": tool.get("title") or notes.get("title") or tool["name"],
                "description": (tool.get("description") or "").strip(),
                "read_only": bool(notes.get("readOnlyHint")),
                # Arguments texte déclarés : seuls candidats à une restriction par valeur.
                "args": sorted(k for k, v in ((tool.get("inputSchema") or {}).get("properties") or {}).items()
                               if isinstance(v, dict) and v.get("type") == "string" and ARG_NAME.match(k)),
                "destructive": bool(notes.get("destructiveHint")),
            })
        cursor = page["result"].get("nextCursor")
        if not cursor:
            break
    server = (init.get("result") or {}).get("serverInfo") or {}
    return {"tools": tools, "server": f"{server.get('name', '?')} {server.get('version', '')}".strip()}


# ---------------------------------------------------------------- politique et gateway

def public_tools(services: dict) -> dict:
    """Nom public -> (service, outil amont). Un nom en double est préfixé par son service."""
    seen: dict[str, int] = {}
    for svc in services.values():
        for tool in svc["tools"]:
            seen[tool["name"]] = seen.get(tool["name"], 0) + 1
    out = {}
    for name, svc in services.items():
        for tool in svc["tools"]:
            public = tool["name"] if seen[tool["name"]] == 1 else f"{name}_{tool['name']}"
            out[public] = {"service": name, "tool": tool["name"],
                           "operation": "read" if tool["read_only"] else "write"}
    return out


def tp_path(aid: str, ext: str) -> Path:
    """Clés d'une autorité tierce : l'approbateur historique garde ses fichiers."""
    return STATE / (f"{APPROVER}.{ext}" if aid == APPROVER else f"tp-{aid}.{ext}")


def tp_pub(aid: str) -> str:
    return tp_path(aid, "pub").read_text().strip()


def authorities(data: dict) -> dict:
    """Autorités de co-signature déclarées à la gateway (id → nom affiché)."""
    auth = data.setdefault("authorities", {})
    auth.setdefault(APPROVER, {"name": "Approbateur", "created_at": 0})
    return auth


def tool_authorities(svc: dict, tool: str) -> list[str]:
    """Autorités dont la co-signature est exigée pour cet outil (toutes, pas une seule)."""
    by = svc.get("cosign_by") or {}
    if tool in by:
        return list(by[tool])
    return [APPROVER] if tool in svc.get("cosign", []) else []


def tool_owner(svc: dict, tool: str) -> str | None:
    """Autorité propriétaire de l'outil : la seule qui peut l'accorder (une par outil)."""
    return (svc.get("grant_by") or {}).get(tool)


def grant_map(services: dict) -> dict[str, str]:
    out = {}
    for public, spec in public_tools(services).items():
        owner = tool_owner(services[spec["service"]], spec["tool"])
        if owner:
            out[public] = owner
    return out


def cosign_map(services: dict) -> dict[str, list[str]]:
    out = {}
    for public, spec in public_tools(services).items():
        aids = tool_authorities(services[spec["service"]], spec["tool"])
        if aids:
            out[public] = aids
    return out


def cosign_tools(services: dict) -> set[str]:
    """Noms publics des outils qui exigent au moins une co-signature."""
    return set(cosign_map(services))


def scoped_args(data: dict) -> set[str]:
    """Arguments restreints par au moins un mandat : la politique doit les projeter en arg(...)."""
    return {arg for client in data["clients"].values()
            for arg in ((client.get("mandate") or {}).get("scope") or {})}


def write_policy(services: dict, mapped: set[str] = frozenset()) -> None:
    GATEWAY["mapped"] = set(mapped)
    lines = [
        "# Généré par la console TokenCrumb : ne pas éditer à la main.",
        "mode: enforce",
        "deny_unknown_tools: true",
        "min_profile: hardened_biscuit_anchored",
        "max_ttl: 8h",
        "clock_skew_seconds: 30",
        f"revocation: {json.dumps(str(STATE / 'revoked.list'))}",
        "limits: {max_facts: 1000, max_iterations: 100, max_time_ms: 10, max_token_size: 16384}",
        "mcp:",
        '  spec_version: "2025-06-18"',
        "  allow_methods: [initialize, ping, notifications/initialized, notifications/cancelled]",
        "upstreams:",
    ]
    for name, svc in services.items():
        lines.append(f"  {name}: {json.dumps(svc['url'])}")
    cosigned = cosign_map(services)
    trusted = [aid for aid in authorities(db()) if tp_path(aid, "pub").exists()]
    if trusted:
        lines.append("third_party:")
        lines += [f"  {aid}: {{keys: [{json.dumps(tp_pub(aid))}], predicates: [{ENDORSEMENT}, {GRANT}]}}"
                  for aid in trusted]
    owners = grant_map(services)
    lines.append("tools:")
    for public, spec in public_tools(services).items():
        lines += [
            f"  - name: {json.dumps(public)}",
            f"    upstream: {spec['service']}",
            f"    operation: {spec['operation']}",
            "    allow: {budget: 200}",
            "    require: [call_signature_valid, nonce_fresh, arguments_bound]",
        ]
        if public != spec["tool"]:
            lines.append(f"    upstream_tool: {json.dumps(spec['tool'])}")
        required = [aid for aid in cosigned.get(public, []) if aid in trusted]
        if required:
            lines.append("    require_third_party: [" + ", ".join(
                f"{{authority: {aid}, predicate: {ENDORSEMENT}}}" for aid in required) + "]")
        if owners.get(public) in trusted:
            lines.append(f"    grant_third_party: {{authority: {owners[public]}, predicate: {GRANT}}}")
        declared = next(t for t in services[spec["service"]]["tools"] if t["name"] == spec["tool"]).get("args", [])
        bound = [arg for arg in declared if arg in mapped]
        if bound:
            lines.append("    args:")
            lines += [f"      - {{from: arguments.{arg}, as: {arg}}}" for arg in bound]
    path = STATE / "policy.yaml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def secret_env(service: str, header: str) -> str:
    return "TC_" + re.sub(r"[^A-Z0-9]", "_", f"{service}_{header}".upper())


def stop_gateway() -> None:
    proc = GATEWAY["proc"]
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    GATEWAY["proc"] = None


def port_open(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(0.2)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def restart_gateway() -> None:
    with LOCK:
        stop_gateway()
        data = db()
        services = data["services"]
        GATEWAY["error"] = None
        if not services:
            return
        write_policy(services, scoped_args(data))
        secrets = load("secrets.json", {})
        env = dict(os.environ)
        args = ["serve", "--authority-pub", str(STATE / "authority.pub"),
                "--policy", str(STATE / "policy.yaml"), "--audience", AUDIENCE,
                "--gateway-id", "gw-console", "--audit-key", str(STATE / "audit.key"),
                "--audit", str(STATE / "audit.log"), "--budget-state", str(STATE / "budget.json"),
                "--listen", f"{GATEWAY_HOST}:{GATEWAY_PORT}"]
        if KEYCLOAK_PUB:
            # Mandats émis par Keycloak (postes SSO), en plus de ceux de la console.
            args += ["--previous-authority", str(STATE / "keycloak.pub")]
        for pinned in sorted((STATE / "issuers").glob("*.pub")):
            # Mandates from an external issuer (tokencrumb-exchange), next to the console's own.
            args += ["--previous-authority", str(pinned)]
        if GATEWAY_HOST not in ("127.0.0.1", "localhost"):
            # TLS terminé par la route (edge) ; la NetworkPolicy n'admet que le routeur.
            args.append("--insecure-http")
        for name, svc in services.items():
            for header in svc["headers"]:
                var = secret_env(name, header)
                env[var] = secrets.get(var, "")
                args += ["--upstream-header", f"{name}:{header}={var}"]
        if port_open(GATEWAY_PORT):
            GATEWAY["error"] = f"le port {GATEWAY_PORT} est déjà pris (démo CLI ../kdrive encore lancée ?)"
            return
        log = open(STATE / "gateway.log", "ab")
        GATEWAY["proc"] = subprocess.Popen([TOKENCRUMB, *args], stdout=log, stderr=log, env=env)
        GATEWAY["started_at"] = now()
        for _ in range(50):
            if GATEWAY["proc"].poll() is not None:
                break
            if port_open(GATEWAY_PORT):
                return
            time.sleep(0.1)
        tail = (STATE / "gateway.log").read_text(errors="replace").strip().splitlines()[-3:]
        GATEWAY["error"] = "la gateway ne démarre pas : " + " / ".join(tail)


# ---------------------------------------------------------------- mandats

def inspect(token_file: Path) -> list[dict]:
    """Blocs Datalog du mandat, lus par `tokencrumb inspect --json` (décodage, pas une décision).

    `kind` : authority, attenuation ou third-party (bloc signé par une seconde autorité,
    dont `external_key` donne la clé)."""
    out = json.loads(run("inspect", "--json", str(token_file)))
    return [{"index": b["index"], "kind": b["kind"], "external_key": b.get("external_key"),
             "revocation_id": b.get("revocation_id"),
             "lines": [line for line in b["source"].splitlines() if line.strip()]}
            for b in out["blocks"]]


def is_narrowing(current: dict | None, tools: list[str], budget: int, expires: float,
                 scope: dict | None = None) -> bool:
    if not current:
        return False
    # Une restriction par argument se signe dans le bloc d'autorité : tout changement la réémet.
    if (scope or {}) != (current.get("scope") or {}):
        return False
    return (set(tools) <= set(current["tools"]) and budget <= current["budget"]
            and expires <= current["expires_at"] + 1)


def parse_scope(raw, tools: list[str], catalog: dict, services: dict) -> dict[str, list[str]]:
    """{"repo": ["a", "b"]} validé : chaque outil choisi doit déclarer chaque argument restreint."""
    if not raw:
        return {}
    if not isinstance(raw, dict) or len(raw) > 3:
        raise ValueError("restriction : au plus 3 arguments")
    scope = {}
    for arg, values in raw.items():
        values = sorted({str(v).strip() for v in (values or []) if str(v).strip()})
        if not values:
            continue
        if not ARG_NAME.match(str(arg)):
            raise ValueError(f"argument invalide : {arg}")
        if len(values) > 20 or not all(ARG_VALUE.match(v) for v in values):
            raise ValueError(f"{arg} : 1 à 20 valeurs, lettres, chiffres, . _ : - (pas de /)")
        scope[arg] = values
    for tool in tools:
        spec = catalog[tool]
        declared = next(t for t in services[spec["service"]]["tools"] if t["name"] == spec["tool"]).get("args", [])
        missing = [arg for arg in scope if arg not in declared]
        if missing:
            raise ValueError(f"{tool} n'a pas d'argument {', '.join(missing)} : le retirer ou lever la restriction")
    return scope


def apply_limits(client_id: str, tools: list[str], budget: int, ttl: str, scope_raw=None,
                 reissue: bool = False) -> dict:
    with LOCK:
        data = db()
        client = data["clients"].get(client_id)
        if not client:
            raise ValueError("client inconnu")
        catalog = public_tools(data["services"])
        unknown = [t for t in tools if t not in catalog]
        if unknown:
            raise ValueError(f"outils inconnus : {', '.join(unknown)}")
        if not tools:
            raise ValueError("choisir au moins un outil (ou révoquer le mandat)")
        if client.get("kind") == "sso":
            raise ValueError("poste SSO : ses droits se règlent dans Keycloak (onglet SSO)")
        if not client.get("agent_pubkey"):
            raise ValueError("client pas encore enrôlé : lancer tokencrumb-agent enroll sur le poste")
        scope = parse_scope(scope_raw, tools, catalog, data["services"])
        current = client.get("mandate")
        active = bool(current and current["expires_at"] > now())
        if not (1 <= budget <= 1000) or not (ttl in TTLS or (ttl == "keep" and active)):
            raise ValueError("budget entre 1 et 1000, durée parmi 5m, 15m, 1h, 8h")
        expires = current["expires_at"] if ttl == "keep" else now() + TTLS[ttl]
        ttl_seconds = max(1, int(expires - now()))
        mandate_file = STATE / "mandates" / f"{client_id}.b64"
        tmp = mandate_file.with_suffix(".tmp")
        if active and not reissue and is_narrowing(current, tools, budget, expires, scope):
            args = ["attenuate", "--token", str(mandate_file),
                    "--authority-pub", str(STATE / "authority.pub"), "--out", str(tmp)]
            for tool in tools:
                args += ["--tool", tool]
            if budget < current["budget"]:
                args += ["--budget", str(budget)]
            if expires < current["expires_at"] - 1:
                args += ["--ttl", f"{ttl_seconds}s"]
            run(*args)
            action = "attenuated"
            client["mandate"] = {**current, "tools": tools, "budget": budget,
                                 "expires_at": min(expires, current["expires_at"])}
        else:
            ordered = sorted(tools)
            first = ordered[0]
            args = ["forge", "--key", str(STATE / "authority.key"), "--tool", first,
                    "--operation", catalog[first]["operation"], "--agent-id", client_id,
                    "--agent-pubkey", client["agent_pubkey"],
                    "--audience", AUDIENCE, "--ttl", f"{ttl_seconds}s", "--budget", str(budget),
                    "--out", str(tmp)]
            for tool in ordered[1:]:
                args += ["--fact", f'right({json.dumps(tool)}, {json.dumps(catalog[tool]["operation"])})']
            for arg, values in scope.items():
                args += [x for v in values for x in ("--fact", f"allowed_{arg}({json.dumps(v)})")]
                args += ["--scope-arg", f"{arg}=allowed_{arg}"]
            run(*args)
            if current and mandate_file.exists():
                run("revoke", "--key", str(STATE / "authority.key"),
                    "--out", str(STATE / "revoked.list"), "--from-token", str(mandate_file))
            action = "reissued" if current else "issued"
            drop_endorsements(client_id, "reissued")
            client["mandate"] = {"tools": tools, "budget": budget, "expires_at": expires, "scope": scope,
                                 "issued_at": now(), "generation": (current or {}).get("generation", 0) + 1}
        tmp.replace(mandate_file)  # client-wrap recharge le fichier à chaud
        client.setdefault("history", []).append({"at": now(), "action": action, "tools": tools,
                                                  "budget": budget, "ttl": ttl, "scope": scope or None})
        save("console.json", data)
        # Un argument nouvellement restreint doit être projeté par la gateway, sinon tout appel est refusé.
        if not scoped_args(data) <= GATEWAY["mapped"]:
            restart_gateway()
        return {"action": action}


def revoke_client(client_id: str) -> None:
    with LOCK:
        data = db()
        client = data["clients"][client_id]
        mandate_file = STATE / "mandates" / f"{client_id}.b64"
        if mandate_file.exists():
            issuer = ["--authority-pub", str(STATE / "keycloak.pub")] if client.get("kind") == "sso" else []
            run("revoke", "--key", str(STATE / "authority.key"),
                "--out", str(STATE / "revoked.list"), *issuer, "--from-token", str(mandate_file))
        client["mandate"] = None
        client.setdefault("history", []).append({"at": now(), "action": "revoked"})
        save("console.json", data)


# ---------------------------------------------------------------- multi-autorité

def approvals() -> dict:
    return load("approvals.json", {"seq": 0, "items": []})


def approval_status(item: dict) -> str:
    if item["status"] == "approved" and item["expires_at"] < now():
        return "expired"
    return item["status"]


def drop_endorsements(client_id: str, why: str) -> None:
    """Un mandat réémis repart d'un bloc d'autorité neuf : ses blocs tiers disparaissent."""
    state = approvals()
    changed = False
    for item in state["items"]:
        if item["client"] == client_id and item["status"] == "approved":
            item.update(status="dropped", dropped=why, decided_at=item.get("decided_at") or now())
            changed = True
    if changed:
        save("approvals.json", state)


def collect_requests() -> None:
    """Un refus « co-signature manquante » ouvre une demande d'approbation (une seule en
    attente par client et par outil, aucune tant qu'une approbation est encore valide)."""
    path = STATE / "audit.log"
    if not path.exists():
        return
    with LOCK:
        state, data = approvals(), db()
        last, added = state["seq"], False
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                entry = json.loads(line)["entry"]
            except (ValueError, KeyError):
                continue
            if entry.get("seq", 0) <= last:
                continue
            state["seq"] = max(state["seq"], entry.get("seq", 0))
            client = data["clients"].get(entry.get("agent_id") or "")
            reason = entry.get("reason") or ""
            if entry.get("method") != "tools/call" or entry.get("decision") != "DENY" or not client:
                continue
            if MISSING_GRANT in reason:
                # Outil hors plafond Keycloak : demande d'accès à son autorité propriétaire.
                owner = re.search(rf"([A-Za-z0-9_-]+)\.{GRANT}\b", reason.split(MISSING_GRANT, 1)[-1])
                if owner and owner.group(1) in authorities(data):
                    added |= open_request(state, entry["agent_id"], entry["tool"], "deny",
                                          entry.get("correlation_id"), owner.group(1), GRANT)
                continue
            if MISSING_ENDORSEMENT not in reason:
                continue
            missing = re.findall(rf"([A-Za-z0-9_-]+)\.{ENDORSEMENT}\b", reason.split(MISSING_ENDORSEMENT, 1)[-1])
            for aid in [a for a in missing if a in authorities(data)] or [APPROVER]:
                added |= open_request(state, entry["agent_id"], entry["tool"], "deny",
                                      entry.get("correlation_id"), aid)
        if added or state["seq"] != last:
            save("approvals.json", state)


def open_request(state: dict, client_id: str, tool: str, source: str, correlation: str | None = None,
                 authority: str = APPROVER, kind: str = ENDORSEMENT) -> bool:
    # Approbation encore valide : poste SSO entre deux renouvellements, le bloc revient seul.
    if any(i["client"] == client_id and i["tool"] == tool and i.get("authority", APPROVER) == authority
           and i.get("kind", ENDORSEMENT) == kind
           and approval_status(i) in ("pending", "approved") for i in state["items"]):
        return False
    state["items"].append({"id": rnd.token_hex(4), "client": client_id, "tool": tool, "status": "pending",
                           "authority": authority, "kind": kind, "source": source, "correlation": correlation,
                           "requested_at": now()})
    state["items"] = state["items"][-200:]
    return True


def request_approval(client_id: str, tool: str, kind: str = ENDORSEMENT) -> None:
    with LOCK:
        data = db()
        client = data["clients"].get(client_id)
        if not client:
            raise ValueError("client inconnu")
        if kind == GRANT:
            owner = grant_map(data["services"]).get(tool)
            if not owner:
                raise ValueError(f"{tool} n'a pas d'autorité propriétaire")
            state = approvals()
            if not open_request(state, client_id, tool, "manual", None, owner, GRANT):
                raise ValueError("une demande d'accès est déjà en cours pour cet outil")
            save("approvals.json", state)
            return
        required = cosign_map(data["services"]).get(tool)
        if not required:
            raise ValueError(f"{tool} n'exige pas de co-signature")
        state = approvals()
        if not any([open_request(state, client_id, tool, "manual", None, aid) for aid in required]):
            raise ValueError("une demande est déjà en attente pour cet outil")
        save("approvals.json", state)


def find_approval(state: dict, approval_id: str) -> dict:
    item = next((i for i in state["items"] if i["id"] == approval_id), None)
    if not item:
        raise ValueError("demande inconnue")
    return item


def approve(approval_id: str, ttl: str) -> dict:
    """Le détenteur demande, l'autorité signe sans voir le jeton, le détenteur ajoute le bloc.
    Co-signature : condition en plus d'un droit existant. Accès (grant) : droit accordé par
    l'autorité propriétaire de l'outil, hors plafond Keycloak."""
    with LOCK:
        state, data = approvals(), db()
        item = find_approval(state, approval_id)
        if item["status"] != "pending":
            raise ValueError("demande déjà traitée")
        kind = item.get("kind", ENDORSEMENT)
        ttls = GRANT_TTLS if kind == GRANT else APPROVAL_TTLS
        if ttl not in ttls:
            raise ValueError(f"durée parmi {', '.join(ttls)}")
        client = data["clients"].get(item["client"]) or {}
        mandate = client.get("mandate")
        mandate_file = STATE / "mandates" / f"{item['client']}.b64"
        if not mandate or mandate["expires_at"] <= now() or not mandate_file.exists():
            raise ValueError("le client n'a pas de mandat actif")
        if kind == GRANT and grant_map(data["services"]).get(item["tool"]) != item.get("authority"):
            raise ValueError(f"{item['tool']} n'appartient plus à cette autorité")
        if kind != GRANT and item["tool"] not in mandate["tools"]:
            raise ValueError(f"le mandat n'accorde pas {item['tool']} : une approbation n'ajoute aucun droit")
        if client.get("kind") == "sso":
            # Le mandat est sur le poste : bloc signé pour sa copie, ajouté par le poste au prochain tirage.
            item.update(status="approved", ttl=ttl, decided_at=now(), expires_at=now() + ttls[ttl],
                        device=True, revocation_ids=[])
            sign_for_device(item, mandate_file)
            client.setdefault("history", []).append({"at": now(), "action": "granted" if kind == GRANT else "endorsed",
                                                      "tools": [item["tool"]], "ttl": ttl})
            save("approvals.json", state)
            save("console.json", data)
            return {"block": None, "device": True}
        work = STATE / "approvals" / item["id"]
        request, block, tmp = (work.with_suffix(x) for x in (".request", ".block", ".tmp"))
        # 1. côté détenteur : requête liée à la dernière signature du mandat (le jeton ne part pas)
        run("third-party-request", "--token", str(mandate_file),
            "--authority-pub", str(STATE / "authority.pub"), "--out", str(request))
        # 2. côté approbateur : bloc signé par sa propre clé, borné à l'outil et à la durée
        aid = item.get("authority", APPROVER)
        run("third-party-sign", "--key", str(tp_path(aid, "key")), "--request", str(request),
            "--predicate", kind, "--tool", item["tool"], "--ttl", f"{ttls[ttl]}s",
            "--out", str(block))
        # 3. côté détenteur : ajout du bloc, signataire vérifié
        run("third-party-append", "--token", str(mandate_file), "--authority-pub", str(STATE / "authority.pub"),
            "--block", str(block), "--third-party-pub", str(tp_path(aid, "pub")), "--out", str(tmp))
        blocks = inspect(tmp)
        tmp.replace(mandate_file)  # client-wrap recharge le fichier à chaud
        item.update(status="approved", ttl=ttl, decided_at=now(), expires_at=now() + ttls[ttl],
                    block=blocks[-1]["index"], revocation_id=blocks[-1]["revocation_id"],
                    request=request.read_text().strip())
        client.setdefault("history", []).append({"at": now(), "action": "granted" if kind == GRANT else "endorsed",
                                                  "tools": [item["tool"]], "ttl": ttl})
        save("approvals.json", state)
        save("console.json", data)
        return {"block": item["block"]}


def deny_approval(approval_id: str) -> None:
    with LOCK:
        state = approvals()
        item = find_approval(state, approval_id)
        if item["status"] != "pending":
            raise ValueError("demande déjà traitée")
        item.update(status="denied", decided_at=now())
        save("approvals.json", state)


def revoke_approval(approval_id: str) -> None:
    """Révoque le bloc tiers (tout jeton qui le porte est refusé), puis réémet le mandat
    sans approbation : le client garde ses autres droits, plus la co-signature."""
    with LOCK:
        state = approvals()
        item = find_approval(state, approval_id)
        if approval_status(item) not in ("approved", "expired"):
            raise ValueError("approbation inactive")
        ids = item.get("revocation_ids") or ([item["revocation_id"]] if item.get("revocation_id") else [])
        for rid in ids:
            run("revoke", "--key", str(STATE / "authority.key"), "--out", str(STATE / "revoked.list"),
                "--add", rid)
        item.update(status="revoked", revoked_at=now())
        if item.pop("pending", None):
            item["revoked_pending"] = True  # bloc déjà remis au poste : révoqué dès son retour
        save("approvals.json", state)
        if item.get("device"):
            # Le mandat du poste porte le bloc révoqué : nouveau mandat Keycloak, sans approbation.
            data = db()
            client = data["clients"].get(item["client"])
            if client:
                client["refresh_requested"] = True
                save("console.json", data)
            return
        mandate = (db()["clients"].get(item["client"]) or {}).get("mandate")
        if mandate and mandate["expires_at"] > now():
            apply_limits(item["client"], mandate["tools"], mandate["budget"], "keep",
                         mandate.get("scope"), reissue=True)


def sign_for_device(item: dict, copy: Path) -> dict | None:
    """Bloc tiers pour la copie publiée par le poste SSO, lié à sa dernière signature.
    Durée = reste de l'approbation : un renouvellement ne la prolonge jamais."""
    remaining = int(item["expires_at"] - now())
    if remaining < 5 or not copy.exists():
        return None
    last = inspect(copy)[-1]["revocation_id"]
    pending = item.get("pending")
    if pending and pending["bound"] == last:
        return pending
    work = STATE / "approvals" / item["id"]
    request, block = work.with_suffix(".request"), work.with_suffix(".block")
    run("third-party-request", "--token", str(copy), "--authority-pub", str(STATE / "keycloak.pub"),
        "--out", str(request))
    run("third-party-sign", "--key", str(tp_path(item.get("authority", APPROVER), "key")), "--request", str(request),
        "--predicate", item.get("kind", ENDORSEMENT), "--tool", item["tool"], "--ttl", f"{remaining}s",
        "--out", str(block))
    item["pending"] = {"bound": last, "block": block.read_text().strip(), "signed_at": now()}
    item["request"] = request.read_text().strip()
    return item["pending"]


def device_endorsements(cid: str, client: dict) -> list[dict]:
    """Blocs à ajouter par le poste : approbations valides absentes de sa dernière copie."""
    mandate = client.get("mandate") or {}
    copy = STATE / "mandates" / f"{cid}.b64"
    if mandate.get("expires_at", 0) <= now() or not copy.exists():
        return []
    state = approvals()
    present = {b["revocation_id"] for b in inspect(copy)}
    out, changed = [], False
    for item in state["items"]:
        if item["client"] != cid or approval_status(item) != "approved" or not item.get("device"):
            continue
        if present & set(item.get("revocation_ids") or []):
            continue
        if item.get("kind", ENDORSEMENT) != GRANT and item["tool"] not in mandate.get("tools", []):
            continue
        before = item.get("pending")
        pending = sign_for_device(item, copy)
        changed |= pending is not before
        if pending:
            out.append({"id": item["id"], "tool": item["tool"], "block": pending["block"],
                        "approver_pub": tp_pub(item.get("authority", APPROVER))})
    if changed:
        save("approvals.json", state)
    return out


def note_device_endorsements(cid: str) -> None:
    """Copie publiée par le poste : chaque bloc de l'approbateur rattaché à sa demande."""
    copy = STATE / "mandates" / f"{cid}.b64"
    keys = {tp_pub(aid): aid for aid in authorities(db()) if tp_path(aid, "pub").exists()}
    if not keys or not copy.exists():
        return
    state = approvals()
    known = {rid for i in state["items"] for rid in i.get("revocation_ids") or []}
    changed = False
    for block in inspect(copy):
        if block["kind"] != "third-party" or block["external_key"] not in keys or block["revocation_id"] in known:
            continue
        aid = keys[block["external_key"]]
        stated = {(m.group(1), m.group(2)) for line in block["lines"]
                  if (m := re.match(rf'^({ENDORSEMENT}|{GRANT})\("([^"]+)"', line))}
        item = next((i for i in state["items"] if i["client"] == cid
                     and (i.get("kind", ENDORSEMENT), i["tool"]) in stated
                     and i.get("authority", APPROVER) == aid and (
            (i.get("pending") and approval_status(i) == "approved") or i.get("revoked_pending"))), None)
        if item and item.pop("revoked_pending", None):
            run("revoke", "--key", str(STATE / "authority.key"), "--out", str(STATE / "revoked.list"),
                "--add", block["revocation_id"])
            item.setdefault("revocation_ids", []).append(block["revocation_id"])
            changed = True
        elif item:
            item.setdefault("revocation_ids", []).append(block["revocation_id"])
            item.update(block=block["index"], revocation_id=block["revocation_id"], delivered_at=now())
            item.pop("pending", None)
            changed = True
    if changed:
        save("approvals.json", state)


def set_cosign(name: str, tools: list[str]) -> None:
    with LOCK:
        data = db()
        svc = data["services"].get(name)
        if not svc:
            raise ValueError("service inconnu")
        known = {t["name"] for t in svc["tools"]}
        unknown = [t for t in tools if t not in known]
        if unknown:
            raise ValueError(f"outils inconnus : {', '.join(unknown)}")
        # Cadenas : garde les autorités déjà choisies, sinon l'approbateur par défaut.
        svc["cosign_by"] = {t: tool_authorities(svc, t) or [APPROVER] for t in sorted(set(tools))}
        svc.pop("cosign", None)
        save("console.json", data)
    restart_gateway()


def set_tool_authorities(name: str, tool: str, aids: list[str]) -> None:
    with LOCK:
        data = db()
        svc = data["services"].get(name)
        if not svc or tool not in {t["name"] for t in svc["tools"]}:
            raise ValueError("outil inconnu")
        known = authorities(data)
        if any(a not in known for a in aids):
            raise ValueError("autorité inconnue")
        if tool_owner(svc, tool) in aids:
            raise ValueError("une autorité ne peut pas à la fois accorder et co-signer le même outil")
        by = {t["name"]: tool_authorities(svc, t["name"]) for t in svc["tools"] if tool_authorities(svc, t["name"])}
        if aids:
            by[tool] = [a for a in known if a in aids]  # ordre stable
        else:
            by.pop(tool, None)
        svc["cosign_by"] = by
        svc.pop("cosign", None)
        save("console.json", data)
    restart_gateway()


def set_tool_owner(name: str, tool: str, aid: str | None) -> None:
    """Autorité propriétaire d'un outil : elle peut l'accorder hors plafond Keycloak."""
    with LOCK:
        data = db()
        svc = data["services"].get(name)
        if not svc or tool not in {t["name"] for t in svc["tools"]}:
            raise ValueError("outil inconnu")
        if aid and aid not in authorities(data):
            raise ValueError("autorité inconnue")
        if aid and aid in tool_authorities(svc, tool):
            raise ValueError("une autorité ne peut pas à la fois accorder et co-signer le même outil")
        by = dict(svc.get("grant_by") or {})
        if aid:
            by[tool] = aid
        else:
            by.pop(tool, None)
        svc["grant_by"] = by
        save("console.json", data)
        # Propriétaire changé ou retiré : les accès signés par l'ancien ne valent plus rien pour la gateway.
        public = next(p for p, spec in public_tools(data["services"]).items()
                      if spec["service"] == name and spec["tool"] == tool)
        state = approvals()
        stale = [i for i in state["items"] if i.get("kind") == GRANT and i["tool"] == public
                 and i.get("authority") != aid and approval_status(i) in ("pending", "approved")]
        for item in stale:
            item.update(status="dropped", dropped="owner_changed", decided_at=item.get("decided_at") or now())
        if stale:
            save("approvals.json", state)
    restart_gateway()


def create_authority(name: str) -> str:
    """Nouvelle autorité de co-signature : sa propre paire Ed25519, déclarée à la gateway.
    Démo : la console garde la clé privée ; en production, un détenteur distinct."""
    name = name.strip()
    if not 1 <= len(name) <= 60:
        raise ValueError("nom d'autorité : 1 à 60 caractères")
    base = re.sub(r"[^a-z0-9]+", "-", unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()).strip("-")[:30]
    base = base if base[:1].isalpha() else f"a-{base}".strip("-")
    with LOCK:
        data = db()
        known = authorities(data)
        aid, n = base, 2
        while aid in known or aid in ("authority", "audit", "keycloak"):
            aid, n = f"{base}-{n}", n + 1
        run("keygen", "--type", "third-party", "--out", str(tp_path(aid, "key").with_suffix("")))
        known[aid] = {"name": name, "created_at": now()}
        save("console.json", data)
    restart_gateway()
    return aid


def rename_authority(aid: str, name: str) -> None:
    """Nom affiché seulement : l'identifiant et la clé, inscrits dans la politique, ne changent pas."""
    name = name.strip()
    if not 1 <= len(name) <= 60:
        raise ValueError("nom d'autorité : 1 à 60 caractères")
    with LOCK:
        data = db()
        known = authorities(data)
        if aid not in known:
            raise ValueError("autorité inconnue")
        known[aid]["name"] = name
        save("console.json", data)


def remove_authority(aid: str) -> None:
    if aid == APPROVER:
        raise ValueError("l'approbateur par défaut ne se supprime pas")
    with LOCK:
        data = db()
        if aid not in authorities(data):
            raise ValueError("autorité inconnue")
        for item in approvals()["items"]:
            if item.get("authority") == aid and approval_status(item) == "approved":
                revoke_approval(item["id"])
        data = db()
        for svc in data["services"].values():
            by = {t["name"]: [a for a in tool_authorities(svc, t["name"]) if a != aid] for t in svc["tools"]}
            svc["cosign_by"] = {t: a for t, a in by.items() if a}
            svc.pop("cosign", None)
            svc["grant_by"] = {t: a for t, a in (svc.get("grant_by") or {}).items() if a != aid}
        authorities(data).pop(aid)
        save("console.json", data)
        for ext in ("key", "pub"):
            tp_path(aid, ext).unlink(missing_ok=True)
    restart_gateway()


def active_grants(cid: str) -> set[str]:
    """Outils réellement ouverts par un accès accordé : encore valide, signé par le propriétaire
    actuel de l'outil et compris dans la délégation du poste (sinon la gateway refuse)."""
    data = db()
    owners = grant_map(data["services"])
    kept = ((data["clients"].get(cid) or {}).get("attenuation") or {}).get("tools")
    return {i["tool"] for i in approvals()["items"]
            if i["client"] == cid and i.get("kind") == GRANT and approval_status(i) == "approved"
            and owners.get(i["tool"]) == i.get("authority") and (kept is None or i["tool"] in kept)}


def approvals_view(data: dict) -> list[dict]:
    names = {cid: c["name"] for cid, c in data["clients"].items()}
    out = []
    for item in approvals()["items"][-40:][::-1]:
        view = {k: v for k, v in item.items() if k not in ("request", "pending", "revocation_ids")}
        view["delivered"] = not item.get("device") or bool(item.get("revocation_ids"))
        view["status"] = approval_status(item)
        view["client_name"] = names.get(item["client"], item["client"])
        view["authority"] = item.get("authority", APPROVER)
        view["kind"] = item.get("kind", ENDORSEMENT)
        view["authority_name"] = (authorities(data).get(view["authority"]) or {}).get("name", view["authority"])
        view["request"] = (item.get("request") or "")[:24]
        for key in ("requested_at", "decided_at", "expires_at", "revoked_at", "delivered_at"):
            if item.get(key):
                view[key] = iso(item[key])
        out.append(view)
    return out


# ---------------------------------------------------------------- postes clients

def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def client_services(data: dict, client: dict) -> list[str]:
    catalog = public_tools(data["services"])
    tools = (client.get("mandate") or {}).get("tools", [])
    return sorted({catalog[t]["service"] for t in tools if t in catalog})


def new_enrollment(client: dict) -> None:
    client["enroll_code"] = rnd.token_urlsafe(9)
    client["enroll_expires"] = now() + ENROLL_TTL


def enroll(body: dict) -> dict:
    code, pubkey = str(body.get("code", "")), str(body.get("agent_pubkey", "")).strip()
    if not PUBKEY.match(pubkey):
        raise ValueError("clé publique attendue : ed25519/<64 hex>")
    with LOCK:
        data = db()
        for cid, client in data["clients"].items():
            expected = client.get("enroll_code")
            if expected and hmac.compare_digest(expected, code):
                if client["enroll_expires"] < now():
                    raise PermissionError("code d'enrôlement expiré : en générer un nouveau")
                pull = rnd.token_urlsafe(32)
                client.update({"agent_pubkey": pubkey, "pull_hash": digest(pull),
                               "enrolled_at": now(), "enroll_code": None, "enroll_expires": None,
                               "host": str(body.get("host", ""))[:80]})
                client.setdefault("history", []).append({"at": now(), "action": "enrolled"})
                save("console.json", data)
                return {"client_id": cid, "pull_token": pull, "gateway_url": GATEWAY_PUBLIC_URL}
    raise PermissionError("code d'enrôlement inconnu ou déjà utilisé")


def pull_mandate(token: str, service: str) -> dict:
    """Le poste tire son mandat (et signale sa présence) ; aucun secret n'en sort."""
    wanted = digest(token)
    with LOCK:
        data = db()
        for cid, client in data["clients"].items():
            if client.get("pull_hash") and hmac.compare_digest(client["pull_hash"], wanted):
                seen = client.setdefault("seen", {})
                seen[service or "-"] = now()
                save("console.json", data)
                path = STATE / "mandates" / f"{cid}.b64"
                services = client_services(data, client)
                endorsements = device_endorsements(cid, client) if client.get("kind") == "sso" else []
                return {"client_id": cid, "gateway_url": GATEWAY_PUBLIC_URL,
                        "services": services, "kind": client.get("kind"), "endorsements": endorsements,
                        "refresh_requested": bool(client.get("refresh_requested")),
                        "attenuation": client.get("attenuation"),
                        "mandate": path.read_text().strip() if client.get("mandate") and path.exists() else None,
                        "generation": (client.get("mandate") or {}).get("generation")}
    raise PermissionError("jeton de tirage inconnu")


def find_by_pull(token: str) -> tuple[dict, str, dict]:
    wanted = digest(token)
    data = db()
    for cid, client in data["clients"].items():
        if client.get("pull_hash") and hmac.compare_digest(client["pull_hash"], wanted):
            return data, cid, client
    raise PermissionError("jeton de tirage inconnu")


def activity(token: str) -> dict:
    """Vue d'un poste sur lui-même : connexions, mandat, serveur, ses décisions récentes.
    Lecture seule : ne compte pas comme un signal de présence."""
    with LOCK:
        data, cid, client = find_by_pull(token)
    rows, per_agent = journal(2000)
    mine = [r for r in rows if r["agent"] == cid][:10]
    stats = per_agent.get(cid) or {}
    mandate = client.get("mandate")
    view = None
    if mandate:
        path = STATE / "mandates" / f"{cid}.b64"
        view = {"tools": mandate["tools"], "budget": mandate["budget"],
                "remaining": remaining_budget(cid, mandate, rows),
                "expires_at": iso(mandate["expires_at"]), "issued_at": iso(mandate.get("issued_at")),
                "expired": mandate["expires_at"] < now(), "generation": mandate.get("generation"),
                "keycloak_tools": mandate.get("keycloak_tools"), "attenuated": mandate.get("attenuated", False),
                "scope": mandate.get("scope") or None,
                "blocks": inspect(path) if path.exists() else []}
    proc = GATEWAY["proc"]
    services = [{"name": n, "endpoint": f"{GATEWAY_PUBLIC_URL}/mcp/{n}", "tools": len(s["tools"]),
                 "server": s.get("server")} for n, s in data["services"].items()
                if n in client_services(data, client)]
    # Accès : chaque outil de chaque service, autorisé ou non par le mandat courant.
    granted = set((mandate or {}).get("tools", [])) if mandate and mandate["expires_at"] > now() else set()
    catalog = public_tools(data["services"])
    access = []
    for name, svc in data["services"].items():
        tools = []
        for tool in svc["tools"]:
            public = next(p for p, spec in catalog.items() if spec["service"] == name and spec["tool"] == tool["name"])
            tools.append({"name": public, "title": tool.get("title") or public,
                          "description": tool.get("description", "")[:240],
                          "operation": "read" if tool["read_only"] else "write",
                          "allowed": public in granted or public in active_grants(cid),
                          "owner": tool_owner(svc, tool["name"])})
        access.append({"service": name, "endpoint": f"{GATEWAY_PUBLIC_URL}/mcp/{name}",
                       "server": svc.get("server"), "tools": tools})
    seen = {svc: iso(ts) for svc, ts in (client.get("seen") or {}).items() if svc != "-"}
    history = [{"at": iso(h["at"]), "action": h["action"], "tools": h.get("tools"),
                "budget": h.get("budget"), "ttl": h.get("ttl")} for h in client.get("history", [])[-12:]][::-1]
    return {
        "client_id": cid, "name": client["name"], "kind": client["kind"], "host": client.get("host"),
        "sso_user": client.get("sso_user"), "attenuation": client.get("attenuation"),
        "issuer": "keycloak" if client.get("kind") == "sso" else "console",
        "agent_pubkey": client.get("agent_pubkey"), "channels": channels(client),
        "last_seen": iso(max((client.get("seen") or {}).values(), default=None)),
        "enrolled_at": iso(client.get("enrolled_at")), "audience": AUDIENCE,
        "required_profile": "hardened_biscuit_anchored",
        "mandate": view, "services": services, "access": access, "seen": seen, "history": history,
        "calls": {"allow": stats.get("allow", 0), "deny": stats.get("deny", 0), "last": stats.get("last")},
        "decisions": mine,
        "server": {"console_url": CONSOLE_PUBLIC_URL, "gateway_url": GATEWAY_PUBLIC_URL,
                   "gateway_running": bool(proc and proc.poll() is None), "audience": AUDIENCE,
                   "gateway_id": GATEWAY_ID},
    }


# ---------------------------------------------------------------- postes SSO (Keycloak)

FACT = re.compile(r'^(\w+)\((.*)\);$')


def mandate_facts(token_file: Path) -> dict:
    """Faits du bloc d'autorité d'un mandat déjà vérifié."""
    facts: dict = {"rights": []}
    for block in inspect(token_file):
        if block["kind"] != "authority":
            continue
        for line in block["lines"]:
            m = FACT.match(line)
            if not m:
                continue
            name, raw = m.groups()
            values = [v.strip().strip('"') for v in raw.split(",")]
            if name == "right" and len(values) == 2:
                facts["rights"].append((values[0], values[1]))
            elif name in ("user", "agent_id", "agent_pubkey", "audience", "required_profile", "jti"):
                facts[name] = values[0]
            elif name == "budget_cap":
                facts["budget_cap"] = int(values[0])
            elif name == "expires_at":
                facts["expires_at"] = datetime.fromisoformat(values[0].replace("Z", "+00:00")).timestamp()
    return facts


def verify_keycloak_mandate(biscuit: str) -> tuple[Path, dict]:
    """Signature vérifiée avec la clé Keycloak épinglée (`tokencrumb bootstrap`), puis contrat."""
    if not KEYCLOAK_PUB:
        raise PermissionError("SSO non configuré sur cette console")
    work = STATE / "sso-tmp"
    work.mkdir(mode=0o700, exist_ok=True)
    response, out = work / f"{rnd.token_hex(8)}.json", work / f"{rnd.token_hex(8)}.b64"
    response.write_text(json.dumps({"biscuit": biscuit}))
    try:
        run("bootstrap", "--response", str(response), "--authority-pub", str(STATE / "keycloak.pub"),
            "--out", str(out))
    except RuntimeError as err:
        out.unlink(missing_ok=True)
        raise PermissionError(f"mandat Keycloak refusé : {err}")
    finally:
        response.unlink(missing_ok=True)
    facts = mandate_facts(out)
    if facts.get("audience") != AUDIENCE:
        out.unlink(missing_ok=True)
        raise PermissionError(f"audience du mandat : {facts.get('audience')} au lieu de {AUDIENCE}")
    if not facts.get("agent_pubkey") or not facts.get("agent_id"):
        out.unlink(missing_ok=True)
        raise PermissionError("mandat sans clé d'agent ancrée ou sans agent_id")
    return out, facts


def b64url(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def verify_dpop(proof: str, method: str, url: str, pubkey: str) -> None:
    """Preuve DPoP (RFC 9449) du poste : clé = clé d'agent ancrée, requête exacte, fraîche."""
    if Ed25519PublicKey is None:
        raise PermissionError("vérification DPoP indisponible (dépendance cryptography absente)")
    try:
        head_b64, claims_b64, sig_b64 = proof.split(".")
        header, claims = json.loads(b64url(head_b64)), json.loads(b64url(claims_b64))
        jwk = header["jwk"]
        raw = b64url(jwk["x"])
    except (ValueError, KeyError) as err:
        raise PermissionError(f"preuve DPoP illisible : {err}")
    if header.get("typ") != "dpop+jwt" or header.get("alg") != "EdDSA" or jwk.get("crv") != "Ed25519":
        raise PermissionError("preuve DPoP : Ed25519 attendu")
    if "ed25519/" + raw.hex() != pubkey:
        raise PermissionError("preuve DPoP signée par une autre clé que la clé ancrée")
    if claims.get("htm") != method or claims.get("htu") != url:
        raise PermissionError("preuve DPoP émise pour une autre requête")
    if abs(now() - float(claims.get("iat", 0))) > 120:
        raise PermissionError("preuve DPoP périmée")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(b64url(sig_b64), f"{head_b64}.{claims_b64}".encode())
    except InvalidSignature:
        raise PermissionError("signature DPoP invalide")


ATTENUATED_TOOLS = re.compile(r'^check if tool\(\$t\), \{(.*)\}\.contains\(\$t\);$')


def attenuation_facts(token_file: Path) -> dict:
    """Restrictions des blocs d'atténuation (index ≥ 1) : outils gardés et plafond de budget."""
    tools: set[str] | None = None
    budget: int | None = None
    for block in inspect(token_file):
        if block["index"] == 0:
            continue
        for line in block["lines"]:
            m = ATTENUATED_TOOLS.match(line)
            if m:
                kept = set(re.findall(r'"([^"]+)"', m.group(1)))
                tools = kept if tools is None else tools & kept
            b = re.match(r'^budget_cap\((\d+)\);$', line)
            if b:
                budget = int(b.group(1)) if budget is None else min(budget, int(b.group(1)))
    return {"tools": tools, "budget": budget}


def store_sso_mandate(client: dict, cid: str, token_file: Path, facts: dict, att: dict | None = None) -> None:
    """Mandat Keycloak (plafond) éventuellement atténué par le poste (délégation à l'agent)."""
    keycloak_tools = sorted(t for t, _ in facts["rights"])
    tools = keycloak_tools if not att or att["tools"] is None else sorted(set(keycloak_tools) & att["tools"])
    budget = facts.get("budget_cap", 0)
    if att and att["budget"] is not None:
        budget = min(budget, att["budget"])
    previous = client.get("mandate") or {}
    same_root = bool(facts.get("jti")) and facts.get("jti") == previous.get("jti")
    token_file.replace(STATE / "mandates" / f"{cid}.b64")
    client["mandate"] = {"tools": tools, "budget": budget, "keycloak_tools": keycloak_tools,
                         "keycloak_budget": facts.get("budget_cap", 0),
                         "attenuated": bool(att) and (att["tools"] is not None or att["budget"] is not None),
                         "jti": facts.get("jti"),
                         "expires_at": facts.get("expires_at", now()),
                         # même racine (simple ré-atténuation) : même compteur de budget
                         "issued_at": previous.get("issued_at", now()) if same_root else now(),
                         "generation": previous.get("generation", 0) + (0 if same_root else 1),
                         "issuer": "keycloak"}
    if not same_root:
        client["refresh_requested"] = False
    note_device_endorsements(cid)
    if previous.get("keycloak_tools", previous.get("tools")) != keycloak_tools:
        client.setdefault("history", []).append({"at": now(), "action": "sso_rights", "tools": keycloak_tools,
                                                 "budget": facts.get("budget_cap"), "ttl": "Keycloak"})


def sso_register(body: dict) -> dict:
    """Connexion SSO d'un poste : mandat Keycloak + preuve de possession de la clé ancrée."""
    token_file, facts = verify_keycloak_mandate(str(body.get("biscuit", "")))
    try:
        verify_dpop(str(body.get("proof", "")), "POST", f"{CONSOLE_PUBLIC_URL}/agent/sso-register",
                    facts["agent_pubkey"])
    except PermissionError:
        token_file.unlink(missing_ok=True)
        raise
    cid = re.sub(r"[^a-z0-9-]+", "-", facts["agent_id"].lower()).strip("-")[:40] or "sso"
    pull = rnd.token_urlsafe(32)
    with LOCK:
        data = db()
        client = data["clients"].setdefault(cid, {"name": facts["agent_id"], "kind": "sso",
                                                  "created_at": now(), "history": []})
        if client.get("kind") != "sso":
            token_file.unlink(missing_ok=True)
            raise PermissionError(f"identifiant {cid} déjà pris par un client non SSO")
        client.update({"agent_pubkey": facts["agent_pubkey"], "pull_hash": digest(pull),
                       "sso_user": facts.get("user"), "enrolled_at": now(),
                       "host": str(body.get("host", ""))[:80]})
        client.setdefault("history", []).append({"at": now(), "action": "sso_login"})
        store_sso_mandate(client, cid, token_file, facts)
        save("console.json", data)
    return {"client_id": cid, "pull_token": pull, "gateway_url": GATEWAY_PUBLIC_URL}


def sso_mandate(token: str, body: dict) -> dict:
    """Mandat du poste : racine Keycloak (même utilisateur, même clé) et, s'il y en a une,
    sa copie atténuée — celle que l'agent présente réellement à la gateway."""
    token_file, facts = verify_keycloak_mandate(str(body.get("biscuit", "")))
    att = None
    if body.get("attenuated"):
        att_file, att_root = verify_keycloak_mandate(str(body["attenuated"]))
        if att_root.get("jti") != facts.get("jti"):
            token_file.unlink(missing_ok=True); att_file.unlink(missing_ok=True)
            raise PermissionError("la copie atténuée ne dérive pas de ce mandat")
        att = attenuation_facts(att_file)
        token_file.unlink(missing_ok=True)
        token_file = att_file
    with LOCK:
        data, cid, client = find_by_pull(token)
        if client.get("kind") != "sso" or facts["agent_pubkey"] != client.get("agent_pubkey") \
                or facts.get("user") != client.get("sso_user"):
            token_file.unlink(missing_ok=True)
            raise PermissionError("mandat d'un autre utilisateur ou d'une autre clé")
        store_sso_mandate(client, cid, token_file, facts, att)
        save("console.json", data)
    return {"ok": True}


def sso_set_attenuation(body: dict) -> dict:
    """Délégation à l'agent, sous le plafond Keycloak. Une atténuation ne fait que réduire :
    - plus restrictive que le mandat en cours → nouveau bloc chaîné sur ce mandat (« chain »),
      appliqué hors ligne par le poste ; révocation de la copie précédente facultative ;
    - plus large, ou retrait → jamais sur le mandat en cours : il est révoqué et le poste en obtient
      un nouveau de Keycloak (nouvelle racine), sur lequel la délégation est appliquée."""
    cid = str(body.get("client_id", ""))
    tools = body.get("tools")
    budget = body.get("budget")
    with LOCK:
        data = db()
        client = data["clients"].get(cid)
        if not client or client.get("kind") != "sso":
            raise ValueError("poste SSO inconnu")
        mandate = client.get("mandate") or {}
        # Plafond : droits Keycloak, plus les outils qu'une autorité propriétaire peut accorder.
        owned = set(grant_map(data["services"]))
        granted = set(mandate.get("keycloak_tools") or []) | owned
        kept = (client.get("attenuation") or {}).get("tools")
        current_tools = set(mandate.get("tools") or []) | (owned if kept is None else owned & set(kept))
        current_budget = mandate.get("budget") or mandate.get("keycloak_budget") or 0
        if tools is None and budget is None:
            spec = None
            narrowing = False
        else:
            tools = sorted(set(map(str, tools))) if tools is not None else None
            if tools is not None and not tools:
                raise ValueError("garder au moins un outil (ou révoquer le mandat)")
            if tools is not None and granted and not set(tools) <= granted:
                raise ValueError("une atténuation ne peut que restreindre les droits Keycloak et accordables")
            if tools is not None and granted and set(tools) == granted:
                tools = None  # tous les droits Keycloak : aucune liste (et pas de plafond de 64 outils)
            if tools is not None and len(tools) > MAX_ATTENUATION_TOOLS:
                raise ValueError(f"au plus {MAX_ATTENUATION_TOOLS} outils par atténuation (limite Biscuit)")
            if budget is not None and not (1 <= int(budget) <= 1000):
                raise ValueError("budget entre 1 et 1000")
            budget = int(budget) if budget is not None else None
            narrowing = (mandate.get("expires_at", 0) > now()
                         and (tools is None or set(tools) <= current_tools)
                         and (budget is None or budget <= current_budget))
            spec = {"tools": tools, "budget": budget, "chain": narrowing,
                    "rev": ((client.get("attenuation") or {}).get("rev", 0)) + 1}
        client["attenuation"] = spec
        mode = "chain" if narrowing else "reissue"
        client.setdefault("history", []).append({
            "at": now(), "action": "sso_attenuation" if narrowing else "sso_reissue",
            "tools": (spec or {}).get("tools"), "budget": (spec or {}).get("budget"),
            "ttl": "bloc ajouté" if narrowing else "nouveau mandat Keycloak"})
        revoked = False
        path = STATE / "mandates" / f"{cid}.b64"
        if (not narrowing or body.get("force")) and path.exists():
            run("revoke", "--key", str(STATE / "authority.key"), "--out", str(STATE / "revoked.list"),
                "--authority-pub", str(STATE / "keycloak.pub"), "--from-token", str(path))
            revoked = True
        if not narrowing:
            client["refresh_requested"] = True
        save("console.json", data)
    return {"attenuation": spec, "mode": mode, "revoked": revoked}


def sso_admin() -> dict:
    """Utilisateurs du realm et leurs droits effectifs (rôles tool:*)."""
    if not KEYCLOAK.enabled:
        return {"enabled": False}
    data = db()
    by_user = {c.get("sso_user"): cid for cid, c in data["clients"].items() if c.get("kind") == "sso"}
    users = []
    for user in KEYCLOAK.users():
        if user["username"].startswith("service-account-"):
            continue
        groups = [g["name"] for g in KEYCLOAK.user_groups(user["id"])]
        users.append({**user, "tools": KEYCLOAK.user_tools(user["id"]), "groups": groups,
                      "client_id": by_user.get(user["id"])})
    return {"enabled": True, "issuer": KEYCLOAK.issuer, "users": users}


def sso_services_catalog() -> dict[str, list[str]]:
    services: dict[str, list[str]] = {}
    for public, spec in public_tools(db()["services"]).items():
        services.setdefault(spec["service"], []).append(public)
    return services


def sso_set_limits(body: dict) -> dict:
    """Droits Keycloak d'un utilisateur. `force` : révoque le mandat en cours et demande au poste
    d'en obtenir un nouveau tout de suite (sinon, effet au prochain renouvellement, ≤ 5 min)."""
    uid = str(body.get("user_id", ""))
    tools = [str(t) for t in body.get("tools", [])]
    catalog = public_tools(db()["services"])
    unknown = [t for t in tools if t not in catalog]
    if unknown:
        raise ValueError(f"outils inconnus : {', '.join(unknown)}")
    result = KEYCLOAK.set_user_tools(uid, tools, sso_services_catalog())
    revoked = False
    with LOCK:
        data = db()
        for cid, client in data["clients"].items():
            if client.get("kind") == "sso" and client.get("sso_user") == uid:
                client["refresh_requested"] = True
                client.setdefault("history", []).append({"at": now(), "action": "sso_limits",
                                                         "tools": sorted(tools), "ttl": "Keycloak"})
                path = STATE / "mandates" / f"{cid}.b64"
                if body.get("force") and path.exists():
                    run("revoke", "--key", str(STATE / "authority.key"), "--out", str(STATE / "revoked.list"),
                        "--authority-pub", str(STATE / "keycloak.pub"), "--from-token", str(path))
                    revoked = True
        save("console.json", data)
    return {"keycloak": result, "revoked": revoked}


def channels(client: dict) -> list[str]:
    return sorted(s for s, ts in (client.get("seen") or {}).items()
                  if s != "-" and now() - ts < ONLINE_WINDOW)


# ---------------------------------------------------------------- journal

def journal(limit: int = 60) -> tuple[list[dict], dict]:
    path = STATE / "audit.log"
    rows, per_agent = [], {}
    if not path.exists():
        return rows, per_agent
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            entry = json.loads(line)["entry"]
        except (ValueError, KeyError):
            continue
        if entry.get("method") != "tools/call":
            continue
        reason = entry.get("reason") or ""
        if "following checks failed:" in reason:
            reason = reason.split("following checks failed:", 1)[1].strip()
        rows.append({"seq": entry["seq"], "ts": entry["ts"], "agent": entry.get("agent_id"),
                     "tool": entry.get("tool"), "decision": entry["decision"], "reason": reason,
                     "third_party": [e["authority"] for e in (entry.get("detail") or {}).get("third_party", [])],
                     "correlation": entry.get("correlation_id"),
                     "remaining": entry.get("remaining_budget")})
        agent = entry.get("agent_id")
        if agent:
            stats = per_agent.setdefault(agent, {"allow": 0, "deny": 0, "last": None, "remaining": None})
            stats["allow" if entry["decision"] == "ALLOW" else "deny"] += 1
            stats["last"] = entry["ts"]
            if entry.get("remaining_budget") is not None:
                stats["remaining"] = entry["remaining_budget"]
    return rows[-limit:][::-1], per_agent


def remaining_budget(cid: str, mandate: dict | None, rows: list[dict]) -> int | None:
    """Budget restant du mandat courant : seules comptent les décisions postérieures à son
    émission (une réémission ouvre une nouvelle racine, donc un nouveau compteur)."""
    if not mandate:
        return None
    issued = mandate.get("issued_at") or 0
    for row in rows:  # du plus récent au plus ancien
        if row["agent"] != cid or row["remaining"] is None:
            continue
        ts = datetime.fromisoformat(row["ts"].replace("Z", "+00:00")).timestamp()
        if ts >= issued:
            return row["remaining"]
        break
    return mandate["budget"]


def audit_verify() -> dict:
    if not (STATE / "audit.log").exists():
        return {"ok": True, "text": "journal vide"}
    proc = subprocess.run([TOKENCRUMB, "audit-verify", "--log", str(STATE / "audit.log"),
                           "--pub", str(STATE / "audit.pub")], capture_output=True, text=True)
    text = (proc.stdout + proc.stderr).strip().splitlines()
    return {"ok": proc.returncode == 0, "text": text[-1] if text else ""}


# ---------------------------------------------------------------- API

def ca_pem() -> str | None:
    return CA_FILE.read_text(encoding="ascii") if CA_FILE and CA_FILE.is_file() else None


def ca_fingerprint() -> str | None:
    """SHA-256 du premier certificat (DER), comme l'affiche TokenCrumb Bar avant de lui faire confiance."""
    pem = ca_pem()
    match = pem and re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem, re.S)
    if not match:
        return None
    digest = hashlib.sha256(base64.b64decode("".join(match.group(1).split()))).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def snapshot() -> dict:
    collect_requests()
    data = db()
    all_rows, per_agent = journal(2000)
    rows = all_rows[:60]
    catalog = public_tools(data["services"])
    services = []
    for name, svc in data["services"].items():
        services.append({
            "name": name, "url": svc["url"], "server": svc.get("server"),
            "headers": svc["headers"], "discovered_at": iso(svc.get("discovered_at")),
            "endpoint": f"{GATEWAY_PUBLIC_URL}/mcp/{name}",
            "tools": [{**t, "public": next(p for p, s in catalog.items()
                                           if s["service"] == name and s["tool"] == t["name"]),
                       "cosign": bool(tool_authorities(svc, t["name"])),
                       "cosign_by": tool_authorities(svc, t["name"]),
                       "grant_by": tool_owner(svc, t["name"])}
                      for t in svc["tools"]],
        })
    clients = []
    for cid, client in data["clients"].items():
        mandate = client.get("mandate")
        mandate_view = None
        if mandate:
            mandate_view = {**mandate, "expires_at": iso(mandate["expires_at"]),
                            "issued_at": iso(mandate.get("issued_at")),
                            "expired": mandate["expires_at"] < now()}
            path = STATE / "mandates" / f"{cid}.b64"
            if path.exists():
                mandate_view["blocks"] = inspect(path)
        clients.append({
            "id": cid, "name": client["name"], "kind": client["kind"],
            "mandate": mandate_view, "grants": sorted(active_grants(cid)),
            "stats": {**(per_agent.get(cid) or {}), "remaining": remaining_budget(cid, mandate, all_rows)},
            "enrolled": bool(client.get("agent_pubkey")), "host": client.get("host"),
            "sso_user": client.get("sso_user"), "attenuation": client.get("attenuation"),
            "agent_pubkey": client.get("agent_pubkey"),
            "enroll_code": client.get("enroll_code") if (client.get("enroll_expires") or 0) > now() else None,
            "channels": channels(client),
            "last_seen": iso(max((client.get("seen") or {}).values(), default=None)),
            "services": client_services(data, client),
            "history": [{**h, "at": iso(h["at"])} for h in client.get("history", [])[-8:]][::-1],
        })
    proc = GATEWAY["proc"]
    return {
        "gateway": {"running": bool(proc and proc.poll() is None), "error": GATEWAY["error"],
                    "port": GATEWAY_PORT, "audience": AUDIENCE, "public_url": GATEWAY_PUBLIC_URL,
                    "console_url": CONSOLE_PUBLIC_URL,
                    "keycloak": KEYCLOAK.issuer if KEYCLOAK.enabled else None,
                    "ca_fingerprint": ca_fingerprint(),
                    "started_at": iso(GATEWAY["started_at"])},
        "services": services, "clients": clients, "journal": rows,
        "approver": {"name": APPROVER, "predicate": ENDORSEMENT,
                     "pub": (STATE / f"{APPROVER}.pub").read_text().strip(),
                     "authority_pub": (STATE / "authority.pub").read_text().strip(),
                     "keycloak_pub": KEYCLOAK_PUB or None,
                     "cosign": sorted(cosign_tools(data["services"]))},
        "authorities": [{"id": aid, "name": a["name"], "pub": tp_pub(aid) if tp_path(aid, "pub").exists() else None,
                         "tools": sorted(p for p, aids in cosign_map(data["services"]).items() if aid in aids),
                         "grants": sorted(p for p, owner in grant_map(data["services"]).items() if owner == aid)}
                        for aid, a in authorities(data).items()],
        "approvals": approvals_view(data),
    }


def add_service(body: dict) -> dict:
    name = str(body.get("name", "")).strip().lower()
    url = str(body.get("url", "")).strip()
    if not SLUG.match(name):
        raise ValueError("nom : minuscules, chiffres, tirets (ex. kdrive)")
    if not re.match(r"^https?://", url):
        raise ValueError("URL MCP http(s) attendue")
    headers = {}
    for row in body.get("headers", []):
        key, value = str(row.get("name", "")).strip(), str(row.get("value", ""))
        if not key:
            continue
        if not HEADER.match(key):
            raise ValueError(f"en-tête invalide : {key}")
        headers[key] = value
    secrets = load("secrets.json", {})
    with LOCK:
        data = db()
        previous = data["services"].get(name)
        # Valeur laissée vide pour un en-tête existant : on garde le secret déjà enregistré.
        for key in list(headers):
            if headers[key] == "" and previous and key in previous["headers"]:
                headers[key] = secrets.get(secret_env(name, key), "")
    found = discover(url, headers)
    if not found["tools"]:
        raise ValueError("le serveur ne déclare aucun outil")
    with LOCK:
        data = db()
        data["services"][name] = {"url": url, "headers": sorted(headers), "tools": found["tools"],
                                  "server": found["server"], "discovered_at": now()}
        for key, value in headers.items():
            secrets[secret_env(name, key)] = value
        save("secrets.json", secrets)
        save("console.json", data)
    restart_gateway()
    warning = sync_keycloak()
    return {"tools": len(found["tools"]), "server": found["server"], "keycloak": warning or "synchronisé"}


def sync_keycloak() -> str | None:
    """Rôles tool:*, groupes <service>-full et table du mapper alignés sur les outils découverts."""
    if not KEYCLOAK.enabled:
        return None
    try:
        KEYCLOAK.sync_tools(public_tools(db()["services"]))
        return None
    except KeycloakError as err:
        print(f"synchronisation Keycloak : {err}", file=sys.stderr)
        return str(err)


def remove_service(name: str) -> None:
    with LOCK:
        data = db()
        data["services"].pop(name, None)
        save("console.json", data)
    restart_gateway()


def add_client(body: dict) -> dict:
    name = str(body.get("name", "")).strip()[:60]
    kind = body.get("kind", "claude-desktop")
    if not name or kind not in ("claude-desktop", "claude-code", "other"):
        raise ValueError("nom et type de client requis")
    with LOCK:
        data = db()
        base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24] or "client"
        cid, n = base, 2
        while cid in data["clients"]:
            cid, n = f"{base}-{n}", n + 1
        data["clients"][cid] = {"name": name, "kind": kind, "created_at": now(),
                                "mandate": None, "history": []}
        new_enrollment(data["clients"][cid])
        save("console.json", data)
    return {"id": cid}


def reenroll_client(cid: str) -> None:
    """Nouvelle clé d'agent : l'ancien mandat est révoqué, l'ancien jeton de tirage invalidé."""
    with LOCK:
        if (db()["clients"][cid]).get("mandate"):
            revoke_client(cid)
        data = db()
        client = data["clients"][cid]
        client.update({"agent_pubkey": None, "pull_hash": None, "seen": {}})
        new_enrollment(client)
        save("console.json", data)


def delete_client(cid: str) -> None:
    with LOCK:
        data = db()
        if (data["clients"].get(cid) or {}).get("mandate"):
            revoke_client(cid)
            data = db()
        data["clients"].pop(cid, None)
        save("console.json", data)


_VERSION: list[str] = []


def console_version() -> str:
    """The console ships with, and carries the version of, its `tokencrumb` binary."""
    if not _VERSION:
        try:
            _VERSION.append(run("--version").split()[-1])
        except (RuntimeError, OSError, IndexError, subprocess.SubprocessError):
            _VERSION.append("unknown")
    return _VERSION[0]


class Handler(BaseHTTPRequestHandler):
    server_version = "tokencrumb-console"

    def log_message(self, fmt, *args):  # journal HTTP silencieux
        pass

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        return host in ALLOWED_HOSTS  # contre le DNS rebinding

    # ------------------------------------------------------------ authentication

    def _cookie(self, name: str) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            key, _, value = part.strip().partition("=")
            if key == name:
                return value
        return None

    def _set_cookie(self, name: str, value: str, max_age: int) -> str:
        flags = "; Secure" if SECURE_COOKIES else ""
        return f"{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{flags}"

    def _identity(self) -> dict | None:
        """The signed-in administrator: {"name", "roles"}; None when not signed in."""
        if AUTH_MODE == "none":
            return {"name": "development", "roles": {"admin", "approver"}}
        if AUTH_MODE == "basic":
            header = self.headers.get("Authorization") or ""
            if not header.startswith("Basic "):
                return None
            try:
                user, _, password = base64.b64decode(header[6:]).decode().partition(":")
            except ValueError:
                return None
            ok = hmac.compare_digest(user.encode(), CONSOLE_USER.encode()) & \
                hmac.compare_digest(password.encode(), CONSOLE_PASSWORD.encode())
            return {"name": CONSOLE_USER, "roles": {"admin", "approver"}} if ok else None
        if AUTH_MODE == "oidc":
            identity = SESSIONS.get(self._cookie(SESSION_COOKIE))
            return {"name": identity.name, "roles": set(identity.roles)} if identity else None
        return None

    def _challenge(self) -> None:
        """Not signed in: Basic challenge, sign-in redirect for a page, 401 for the API."""
        if AUTH_MODE == "basic":
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="TokenCrumb console", charset="UTF-8"')
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.command == "GET" and not self.path.startswith("/api/"):
            self._redirect("/auth/login")
        else:
            self._send(401, {"error": "not signed in", "login": "/auth/login"})

    def _allowed(self, identity: dict, route: str) -> bool:
        if "admin" in identity["roles"]:
            return True
        allowed = APPROVER_GETS | {"/"} if self.command == "GET" else APPROVER_POSTS
        return "approver" in identity["roles"] and route in allowed

    def _redirect(self, location: str, cookies: tuple[str, ...] = ()) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _auth_routes(self) -> bool:
        """/auth/login, /auth/callback and /auth/logout (OIDC). True when handled."""
        route, _, query = self.path.partition("?")
        if AUTH_MODE != "oidc" or route not in ("/auth/login", "/auth/callback", "/auth/logout"):
            return False
        params = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        try:
            if route == "/auth/login":
                state, pending = SESSIONS.begin(params.get("next", "/"))
                url = OIDC_PROVIDER.authorization_url(state, pending.nonce, pending.verifier)
                # The state also travels in a cookie: a callback from another browser fails.
                self._redirect(url, (self._set_cookie(LOGIN_COOKIE, state, oidc.LOGIN_TTL),))
            elif route == "/auth/callback":
                if "error" in params:
                    raise oidc.OIDCError(f"identity provider refused the sign-in: {params['error']}")
                state = params.get("state", "")
                if not state or not hmac.compare_digest(state, self._cookie(LOGIN_COOKIE) or ""):
                    raise oidc.OIDCError("sign-in state mismatch: start again")
                pending = SESSIONS.take(state)
                identity = OIDC_PROVIDER.exchange(params.get("code", ""), pending.verifier, pending.nonce)
                sid = SESSIONS.open(identity)
                print(f"console: {identity.name} signed in ({', '.join(sorted(identity.roles))})",
                      file=sys.stderr, flush=True)
                self._redirect(pending.next_path, (
                    self._set_cookie(SESSION_COOKIE, sid, int(identity.expires_at - now())),
                    self._set_cookie(LOGIN_COOKIE, "", 0)))
            else:
                identity = SESSIONS.close(self._cookie(SESSION_COOKIE))
                after = OIDC_PROVIDER.end_session_url(identity.id_token, CONSOLE_PUBLIC_URL + "/") \
                    if identity else None
                self._redirect(after or "/", (self._set_cookie(SESSION_COOKIE, "", 0),))
        except oidc.OIDCError as err:
            body = (f"<!doctype html><meta charset=utf-8><title>TokenCrumb console</title>"
                    f"<p>Sign-in failed: {html.escape(str(err))}</p><p><a href=/auth/login>Try again</a></p>")
            self._send(403, body.encode(), "text/html; charset=utf-8")
        return True

    def _bearer(self) -> str:
        header = self.headers.get("Authorization") or ""
        return header[7:].strip() if header.startswith("Bearer ") else ""

    def _send(self, code: int, payload, ctype="application/json") -> None:
        body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            return self._send(200, {"status": "ok"})
        if not self._host_ok():
            return self._send(403, {"error": "hôte refusé"})
        if self.path == "/agent/ca.pem":
            pem = ca_pem()
            if not pem:
                return self._send(404, {"error": "aucune CA à distribuer : certificat public"})
            return self._send(200, pem.encode(), "application/x-pem-file")
        if self.path == "/agent/sso-config":
            if not (KEYCLOAK.enabled and KEYCLOAK_PUB):
                return self._send(404, {"error": "SSO non configuré"})
            return self._send(200, {**KEYCLOAK.agent_config(), "keycloak_pub": KEYCLOAK_PUB,
                                    "gateway_url": GATEWAY_PUBLIC_URL, "console_url": CONSOLE_PUBLIC_URL})
        if self.path == "/agent/activity":
            try:
                return self._send(200, activity(self._bearer()))
            except PermissionError as err:
                return self._send(401, {"error": str(err)})
        if self.path.startswith("/agent/mandate"):
            service = self.path.partition("service=")[2].split("&")[0]
            try:
                return self._send(200, pull_mandate(self._bearer(), service[:40]))
            except PermissionError as err:
                return self._send(401, {"error": str(err)})
        if self._auth_routes():
            return None
        identity = self._identity()
        if identity is None:
            return self._challenge()
        if not self._allowed(identity, self.path.partition("?")[0]):
            return self._send(403, {"error": "action reserved to administrators"})
        if self.path == "/":
            return self._send(200, (STATIC / "index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/me":
            return self._send(200, {"auth": AUTH_MODE, "name": identity["name"],
                                    "roles": sorted(identity["roles"]), "version": console_version(),
                                    "logout": "/auth/logout" if AUTH_MODE == "oidc" else None})
        if self.path == "/api/state":
            return self._send(200, snapshot())
        if self.path == "/api/audit-verify":
            return self._send(200, audit_verify())
        if self.path == "/api/sso":
            try:
                return self._send(200, sso_admin())
            except KeycloakError as err:
                return self._send(502, {"error": str(err)})
        self._send(404, {"error": "introuvable"})

    def do_POST(self):
        # En-tête maison obligatoire : une page tierce ne peut l'envoyer sans pré-vol CORS,
        # auquel la console ne répond pas. Bloque le CSRF vers la clé de l'autorité.
        if not self._host_ok():
            return self._send(403, {"error": "hôte refusé"})
        length = int(self.headers.get("Content-Length") or 0)
        if length > 65536:
            return self._send(413, {"error": "requête trop grande"})
        if self.path in ("/agent/sso-register", "/agent/sso-mandate"):
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path == "/agent/sso-register":
                    return self._send(200, sso_register(body))
                return self._send(200, sso_mandate(self._bearer(), body))
            except PermissionError as err:
                return self._send(401, {"error": str(err)})
            except (ValueError, KeyError) as err:
                return self._send(400, {"error": str(err)})
        if self.path == "/agent/enroll":
            try:
                return self._send(200, enroll(json.loads(self.rfile.read(length) or b"{}")))
            except PermissionError as err:
                return self._send(401, {"error": str(err)})
            except (ValueError, KeyError) as err:
                return self._send(400, {"error": str(err)})
        identity = self._identity()
        if identity is None:
            return self._challenge()
        if self.headers.get("X-Console") != "1":
            return self._send(403, {"error": "requête refusée"})
        if not self._allowed(identity, self.path.rstrip("/")):
            return self._send(403, {"error": "action reserved to administrators"})
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            route = self.path.rstrip("/")
            if route == "/api/services":
                return self._send(200, add_service(body))
            if route == "/api/services/remove":
                remove_service(body["name"])
            elif route == "/api/clients":
                return self._send(200, add_client(body))
            elif route == "/api/clients/remove":
                delete_client(body["id"])
            elif route == "/api/clients/limits":
                return self._send(200, apply_limits(body["id"], list(body.get("tools", [])),
                                                    int(body.get("budget", 20)), body.get("ttl", "15m"),
                                                    body.get("scope")))
            elif route == "/api/clients/token":
                # Mandat tel que présenté à la gateway (copie publiée par le poste SSO), pour l'inspecter ailleurs.
                cid = str(body.get("id", ""))
                path = STATE / "mandates" / f"{cid}.b64"
                if cid not in db()["clients"] or not path.exists():
                    raise ValueError("aucun mandat pour ce client")
                return self._send(200, {"token": path.read_text().strip()})
            elif route == "/api/clients/revoke":
                revoke_client(body["id"])
            elif route == "/api/clients/reenroll":
                reenroll_client(body["id"])
            elif route == "/api/sso/attenuation":
                return self._send(200, sso_set_attenuation(body))
            elif route == "/api/sso/limits":
                return self._send(200, sso_set_limits(body))
            elif route == "/api/sso/users":
                uid = KEYCLOAK.create_user(str(body["username"]).strip(), (body.get("email") or "").strip() or None,
                                           str(body["password"]), str(body.get("first_name") or "").strip(),
                                           str(body.get("last_name") or "").strip())
                return self._send(200, {"id": uid})
            elif route == "/api/sso/logout":
                KEYCLOAK.logout(str(body["user_id"]))
            elif route == "/api/sso/sync":
                return self._send(200, {"keycloak": sync_keycloak() or "synchronisé"})
            elif route == "/api/gateway/restart":
                restart_gateway()
            elif route == "/api/services/cosign":
                if "tool" in body:
                    set_tool_authorities(str(body["name"]), str(body["tool"]), [str(x) for x in body.get("authorities", [])])
                else:
                    set_cosign(str(body["name"]), [str(x) for x in body.get("tools", [])])
            elif route == "/api/services/grant":
                set_tool_owner(str(body["name"]), str(body["tool"]), body.get("authority") or None)
            elif route == "/api/authorities/create":
                return self._send(200, {"id": create_authority(str(body.get("name", "")))})
            elif route == "/api/authorities/rename":
                rename_authority(str(body["id"]), str(body.get("name", "")))
            elif route == "/api/authorities/remove":
                remove_authority(str(body["id"]))
            elif route == "/api/approvals/request":
                request_approval(str(body["client"]), str(body["tool"]), str(body.get("kind", ENDORSEMENT)))
            elif route == "/api/approvals/approve":
                return self._send(200, approve(str(body["id"]), str(body.get("ttl", "5m"))))
            elif route == "/api/approvals/deny":
                deny_approval(str(body["id"]))
            elif route == "/api/approvals/revoke":
                revoke_approval(str(body["id"]))
            else:
                return self._send(404, {"error": "introuvable"})
            self._send(200, {"ok": True})
        except KeycloakError as err:
            self._send(502, {"error": str(err)})
        except (ValueError, KeyError, RuntimeError, PermissionError, urllib.error.URLError, OSError) as err:
            self._send(400, {"error": str(getattr(err, "reason", None) or err)})


def maintenance() -> None:
    """Republie la liste de révocation toutes les 20 min ; relance la gateway si elle tombe."""
    last = now()
    while True:
        time.sleep(10)
        try:
            if now() - last > 20 * 60:
                with LOCK:
                    refresh_revocations()
                last = now()
            collect_requests()
            proc = GATEWAY["proc"]
            if proc is not None and proc.poll() is not None:
                print("gateway arrêtée : relance", file=sys.stderr)
                restart_gateway()
        except RuntimeError as err:
            print(f"maintenance : {err}", file=sys.stderr)


def main() -> None:
    os.umask(0o077)
    configure_auth()
    ensure_keys()
    restart_gateway()
    threading.Thread(target=maintenance, daemon=True).start()
    threading.Thread(target=sync_keycloak, daemon=True).start()  # rôles et mapper alignés au démarrage
    httpd = ThreadingHTTPServer((CONSOLE_HOST, CONSOLE_PORT), Handler)

    def shutdown(*_):
        stop_gateway()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"console : {CONSOLE_PUBLIC_URL}  ·  gateway : {GATEWAY_PUBLIC_URL}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
