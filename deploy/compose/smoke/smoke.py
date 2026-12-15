#!/usr/bin/env python3
"""End-to-end check of the all-in-one stack, from inside its network (see run.sh).

1. An administrator signs in to the console through Keycloak (authorization code + PKCE).
2. The administrator registers the demo MCP service; the console starts its gateway.
3. A user signs in to Keycloak, and the exchange turns the access token and a DPoP proof into a
   mandate anchored to the user's agent key.
4. Through the gateway, the agent's call within its rights reaches the service; the same mandate
   with another agent key, and a tool outside its rights, are refused before the service.
"""
from html import unescape
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import re
import selectors
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

DOMAIN = os.environ["TOKENCRUMB_DOMAIN"]
CA = "/trust/ca.pem"
USER = os.environ.get("TOKENCRUMB_ADMIN_USER") or "admin"
PASSWORD = os.environ["TOKENCRUMB_ADMIN_PASSWORD"]
CONSOLE = f"https://console.{DOMAIN}"
EXCHANGE = f"https://exchange.{DOMAIN}"
GATEWAY = f"https://gateway.{DOMAIN}"
ISSUER = f"https://auth.{DOMAIN}/realms/tokencrumb"
TLS = ssl.create_default_context(cafile=CA)
FAILURES = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f": {detail}"), flush=True)
    if not ok:
        FAILURES.append(name)


def opener(jar=None):
    handlers = [urllib.request.HTTPSHandler(context=TLS)]
    if jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(jar))
    return urllib.request.build_opener(*handlers)


def call(open_, url, data=None, headers=None, method=None):
    """`(status, body)`, error statuses included."""
    request = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with open_.open(request, timeout=30) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode()


def wait(url, what):
    deadline = time.monotonic() + 300
    while True:
        try:
            status, _ = call(opener(), url)
            if status < 500:
                return
        except (urllib.error.URLError, OSError):
            pass
        if time.monotonic() > deadline:
            sys.exit(f"{what} did not answer at {url}")
        time.sleep(2)


def tokencrumb(*args, **kwargs):
    return subprocess.run(["tokencrumb", *map(str, args)], check=True, capture_output=True,
                          text=True, **kwargs).stdout


def console_sign_in():
    jar = CookieJar()
    browser = opener(jar)
    status, page = call(browser, f"{CONSOLE}/auth/login?next=/")
    form = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
    check("the console sends the administrator to Keycloak", status == 200 and form, page[:300])
    if not form:
        sys.exit(1)
    body = urllib.parse.urlencode({"username": USER, "password": PASSWORD, "credentialId": ""}).encode()
    status, _ = call(browser, unescape(form.group(1)), body,
                     {"Content-Type": "application/x-www-form-urlencoded"})
    status, me = call(browser, f"{CONSOLE}/api/me")
    roles = json.loads(me).get("roles", []) if status == 200 else []
    check("the administrator is signed in with the admin role", "admin" in roles, f"{status} {me}")
    return browser


def main():
    for url, what in ((f"{ISSUER}/.well-known/openid-configuration", "Keycloak"),
                      (f"{EXCHANGE}/readyz", "the exchange"), (f"{CONSOLE}/auth/login", "the console")):
        wait(url, what)

    status, _ = call(opener(), f"{CONSOLE}/api/state")
    check("the console API refuses an anonymous caller", status == 401, status)

    browser = console_sign_in()
    console_api = {"Content-Type": "application/json", "X-Console": "1"}
    status, body = call(browser, f"{CONSOLE}/api/services", json.dumps(
        {"name": "demo", "url": "http://mcp-demo:8000/mcp", "headers": []}).encode(), console_api)
    check("the administrator registers the demo MCP service", status == 200, f"{status} {body}")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        status, state = call(browser, f"{CONSOLE}/api/state")
        gateway = json.loads(state).get("gateway", {}) if status == 200 else {}
        if gateway.get("running"):
            break
        time.sleep(1)
    check("the console starts its gateway", gateway.get("running"), state[:500])

    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for name in ("agent", "other"):
            tokencrumb("keygen", "--type", "agent", "--out", work / name)

        form = urllib.parse.urlencode({"grant_type": "password", "client_id": "tokencrumb-cli",
                                       "username": USER, "password": PASSWORD, "scope": "openid"}).encode()
        status, body = call(opener(), f"{ISSUER}/protocol/openid-connect/token", form,
                            {"Content-Type": "application/x-www-form-urlencoded"})
        check("the user signs in to Keycloak", status == 200, f"{status} {body[:300]}")
        access_token = json.loads(body)["access_token"]

        token_url = f"{EXCHANGE}/v1/token"
        proof = tokencrumb("dpop-proof", "--agent-key", work / "agent.key", "--url", token_url).strip()
        status, body = call(opener(), token_url, b"", {"Authorization": f"Bearer {access_token}",
                                                       "DPoP": proof}, method="POST")
        check("the exchange issues a mandate anchored to the agent key", status == 200,
              f"{status} {body[:300]}")
        (work / "response.json").write_text(body)
        tokencrumb("bootstrap", "--response", work / "response.json",
                   "--authority-pub", "/trust/exchange.pub", "--out", work / "mandate.b64")

        def session(key):
            wrapper = subprocess.Popen(
                ["tokencrumb", "client-wrap", "--proxy", f"{GATEWAY}/mcp/demo", "--ca", CA,
                 "--token", work / "mandate.b64", "--agent-key", work / key],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            sequence = 0

            def rpc(method, params):
                nonlocal sequence
                sequence += 1
                wrapper.stdin.write(json.dumps({"jsonrpc": "2.0", "id": sequence,
                                                "method": method, "params": params}) + "\n")
                wrapper.stdin.flush()
                with selectors.DefaultSelector() as selector:
                    selector.register(wrapper.stdout, selectors.EVENT_READ)
                    if not selector.select(30):
                        raise TimeoutError(f"no answer to {method}")
                return json.loads(wrapper.stdout.readline())

            rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                               "clientInfo": {"name": "smoke", "version": "1"}})
            return wrapper, rpc

        def denied(response):
            return bool(response.get("error") or response.get("result", {}).get("isError"))

        def calls():
            with urllib.request.urlopen("http://mcp-demo:8000/calls", timeout=10) as response:
                return len(json.load(response))

        wrapper, rpc = session("agent.key")
        answer = rpc("tools/call", {"name": "echo", "arguments": {"text": "hello"}})
        text = (answer.get("result", {}).get("content") or [{}])[0].get("text")
        check("a call within the mandate reaches the service", text == "hello" and calls() == 1, answer)
        answer = rpc("tools/call", {"name": "unknown", "arguments": {}})
        check("a tool outside the mandate is refused at the gateway", denied(answer) and calls() == 1,
              answer)
        wrapper.terminate()

        wrapper, rpc = session("other.key")
        answer = rpc("tools/call", {"name": "echo", "arguments": {"text": "stolen"}})
        check("the mandate with another agent key is refused", denied(answer) and calls() == 1, answer)
        wrapper.terminate()

    status, body = call(browser, f"{CONSOLE}/api/audit-verify")
    check("the gateway audit chain verifies", status == 200 and json.loads(body).get("ok") is True,
          body[:300])

    if FAILURES:
        sys.exit(f"{len(FAILURES)} check(s) failed")
    print("ALL PASSED")


if __name__ == "__main__":
    main()
