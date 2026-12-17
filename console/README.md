# TokenCrumb admin console

A web console in front of one `tokencrumb serve` gateway. MCP clients on the left, the gateway and its live decisions in the middle, MCP services on the right. The console:

- discovers a service's tools (`initialize` + `tools/list`), generates the policy (one `/mcp/<name>` endpoint per service; `readOnlyHint` → `read`, otherwise `write`) and restarts the gateway;
- enrolls clients: the agent key is generated on the client machine, and only the public key reaches the console, with a one-time enrollment code;
- issues, narrows (offline attenuation) and revokes mandates, publishes the signed revocation list, and verifies the audit chain;
- handles co-signatures: a tool may require an approver's third-party block, and a tool owner may grant it in place of the root right.

It ships with, and carries the version of, the `tokencrumb` binary of this repository. Supported combinations with the exchange and the Keycloak provider are listed in `COMPATIBILITY.md` at the repository root.

The console holds the authority private key. Protect it with administrator sign-in, network exposure and the data volume's permissions.

## Run

```sh
docker run --rm -p 127.0.0.1:8080:8080 -p 127.0.0.1:9443:9443 \
  -v tokencrumb-console:/data \
  -e CONSOLE_AUTH=oidc \
  -e OIDC_ISSUER=https://idp.example/realms/corp \
  -e OIDC_CLIENT_ID=tokencrumb-console -e OIDC_CLIENT_SECRET=... \
  -e OIDC_ADMIN_GROUPS=tokencrumb-admins -e OIDC_APPROVER_GROUPS=tokencrumb-approvers \
  -e CONSOLE_PUBLIC_URL=https://console.example -e ALLOWED_HOSTS=console.example \
  -e GATEWAY_PUBLIC_URL=https://gateway.example \
  registry.vado-innovation.tech/tokencrumb/tokencrumb-console:0.4.0
```

The hostnames above are placeholders. From a checkout, without a container: `pip install -r console/requirements.txt`, build `tokencrumb`, then `TOKENCRUMB=target/release/tokencrumb STATE_DIR=console/state python3 console/server.py` with the variables below.

## Administrator sign-in

`CONSOLE_AUTH` is required: without it the console refuses to start.

| `CONSOLE_AUTH` | Use |
| --- | --- |
| `oidc` | Recommended. Administrators sign in with an OpenID provider: Keycloak, Authentik, Entra ID, Okta, Google, Dex… |
| `basic` | A single account (`CONSOLE_USER`, `CONSOLE_PASSWORD` of at least 16 characters), for a console reached only through a trusted network. |
| `none` | Local development only, and only with `CONSOLE_DEV_NO_AUTH=1`. A warning is logged at startup. |

### OpenID Connect

The console runs the authorization code flow with PKCE (S256), and a client secret when one is configured. It verifies the ID token itself:

- the signature against the provider's JWKS (RS*, PS*, ES256/384, EdDSA; never `none` or HMAC);
- `iss`, `aud`, `azp`, `exp` and `iat`;
- the `nonce` bound to the sign-in that started the flow.

The `state` of the sign-in also travels in a cookie, so a callback opened in another browser fails. Sessions are server-side, in an HttpOnly, SameSite=Lax cookie (`__Host-` prefixed and Secure when `CONSOLE_PUBLIC_URL` is https). They do not survive a console restart.

| Variable | Default | |
| --- | --- | --- |
| `OIDC_ISSUER` | required | Exact issuer; discovery at `<issuer>/.well-known/openid-configuration`. https, except on loopback. |
| `OIDC_CLIENT_ID` | required | |
| `OIDC_CLIENT_SECRET` | empty | Confidential client. Empty: public client, PKCE only. |
| `OIDC_REDIRECT_URI` | `<CONSOLE_PUBLIC_URL>/auth/callback` | Register it with the provider. |
| `OIDC_SCOPES` | `openid profile email` | Add the scope that releases the groups claim if your provider needs one. |
| `OIDC_GROUPS_CLAIM` | `groups` | ID token claim holding the user's groups or roles; dotted paths such as `realm_access.roles` are accepted. `/group` paths match `group`. |
| `OIDC_ADMIN_GROUPS` | required | Comma-separated: full access. |
| `OIDC_APPROVER_GROUPS` | empty | Comma-separated: may view the console and approve, deny or revoke approval requests, nothing else. |
| `OIDC_SESSION_TTL` | `28800` | Session lifetime in seconds (60 to 604800). |
| `OIDC_CA_FILE` | system CAs | CA bundle to reach a provider with a private certificate. |

A user in neither group list is refused. `GET /auth/logout` ends the session and, when the provider publishes an `end_session_endpoint`, the provider session too. Register `<CONSOLE_PUBLIC_URL>/` as a post-logout redirect URI.

Keycloak: create an OpenID Connect client with standard flow, PKCE S256 and the redirect URI above. Add a *Group Membership* mapper (claim `groups`, "Full group path" off) to the ID token, or use `OIDC_GROUPS_CLAIM=realm_access.roles` with realm roles. Authentik and most providers send `groups` by default.

## Other settings

| Variable | Default | |
| --- | --- | --- |
| `STATE_DIR` | `console/state` (`/data` in the image) | Keys, mandates, policy, audit. Back it up; keep it private. |
| `TOKENCRUMB` | `tokencrumb` on `PATH` | The gateway binary. |
| `CONSOLE_HOST` / `CONSOLE_PORT` | `127.0.0.1` / `19490` (`0.0.0.0` / `8080` in the image) | |
| `GATEWAY_HOST` / `GATEWAY_PORT` | `127.0.0.1` / `19480` (`0.0.0.0` / `9443` in the image) | The gateway the console starts. |
| `CONSOLE_PUBLIC_URL`, `GATEWAY_PUBLIC_URL` | loopback URLs | As clients reach them; https URLs make cookies Secure. |
| `ALLOWED_HOSTS` | `127.0.0.1,localhost` | Accepted `Host` headers (DNS rebinding protection): add the public hostname. |
| `AUDIENCE`, `GATEWAY_ID` | `console-gateway`, `gw-console` | Audience of issued mandates; gateway identifier in the audit. |
| `CONSOLE_CA_FILE` | none | CA served to client machines at `/agent/ca.pem` when the gateway uses a private CA. |
| `ISSUER_PUB_FILES` | none | Comma-separated files, each holding the pinned `ed25519/<hex>` public key of an external issuer, such as the exchange's `root.key.pub`. The gateway accepts their mandates as well as the console's own. Checked at startup. |
| `KEYCLOAK_URL`, `KEYCLOAK_REALM`, `KEYCLOAK_CONSOLE_CLIENT`, `KEYCLOAK_CONSOLE_SECRET`, `KEYCLOAK_AGENT_CLIENT`, `KEYCLOAK_BISCUIT_PUB` | empty | Optional: client machines that sign in with Keycloak and the TokenCrumb provider (the SSO tab). Independent of administrator sign-in. |

## Tests

```sh
pip install -r console/requirements.txt
python3 -m unittest discover -s console/tests
```

The tests run the sign-in end to end against a mocked identity provider:

- an administrator and an approver sign in, and roles are enforced on every route;
- a user in no group, forged or mismatched ID tokens (signature, key, nonce, audience, issuer, expiry, `alg` `none` and HMAC) and a callback from another browser or replayed are refused;
- open redirects after sign-in are blocked, and sign-out ends the session;
- a missing or unsafe `CONSOLE_AUTH` setting stops the start.

## Known limits

- Server-side messages and code comments are still partly in French, from the console's origin as a demonstration; the interface itself is available in English and French.
- One gateway per console, on the same host or pod; sessions are in memory.
