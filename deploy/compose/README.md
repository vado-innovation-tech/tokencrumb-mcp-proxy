# All-in-one stack (Docker Compose)

One host runs the whole TokenCrumb chain:

```
browser / agent ──TLS──▶ Caddy ──▶ Keycloak (profile "keycloak", or your own provider)
                                ├─▶ exchange   OIDC access token + DPoP proof → mandate (Biscuit)
                                ├─▶ console    administrator sign-in (OIDC), services, clients
                                └─▶ gateway    runs in the console container; checks each MCP call
```

The exchange image is in a private Harbor project: run `docker login registry.vado-innovation.tech` with an account or robot that can pull it before `docker compose up`. The other images are public.

| Service | Image | Role |
| --- | --- | --- |
| `caddy` | `caddy:2.10` | TLS front for the four hostnames. It uses its own CA (`TOKENCRUMB_TLS=internal`) or Let's Encrypt (`TOKENCRUMB_TLS=<email>`). |
| `keycloak`, `postgres` | `registry.vado-innovation.tech/tokencrumb/tokencrumb-keycloak` | Profile `keycloak`. Keycloak with the TokenCrumb provider. The `tokencrumb` realm is imported on first start. |
| `exchange` | `registry.vado-innovation.tech/tokencrumb-private/tokencrumb-exchange` | Turns a user's access token into a mandate anchored to their agent key. Its root key is created on first start. |
| `console` | `registry.vado-innovation.tech/tokencrumb/tokencrumb-console` | Admin console and the gateway it runs. Its authority, audit and approver keys are created on first start. |
| `trust-ca`, `exchange-init`, `exchange-pub` | `caddy`, `busybox` | One-shot setup tasks: the CA bundle, ownership of the exchange volume, and pinning the exchange key for the gateway. |

The gateway trusts two issuers: the console's own authority, and the exchange's root key, pinned from a file. That file is copied once from the exchange volume, so the console never sees the exchange's seed.

## Start

Requirements:
- Docker Compose 2.24 or later;
- ports 80 and 443 free;
- access to the images, by version. COMPATIBILITY.md at the repository root lists which versions work together.

```sh
cd deploy/compose
cp .env.example .env && chmod 600 .env
# Fill in .env: each empty secret with `openssl rand -base64 32`.
docker compose up -d --wait
```

`.env` holds the passwords and secrets. Keep it private.

### Local trial

Keep `TOKENCRUMB_DOMAIN=localhost`.
- Open <https://console.localhost> and sign in as `TOKENCRUMB_ADMIN_USER`.
- Browsers resolve `*.localhost` to the machine.
- The certificates come from Caddy's local CA. Either accept the warning, or trust the root once:

```sh
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt tokencrumb-local-ca.crt
```

### On a server

1. Point `auth.`, `console.`, `gateway.` and `exchange.<domain>` to the host.
2. Set `TOKENCRUMB_DOMAIN=<domain>` and `TOKENCRUMB_TLS=<your email>`. Caddy then obtains the certificates from Let's Encrypt.
3. Open ports 80 and 443.

Containers reach each other through Caddy, under the same public names, thanks to network aliases. Hairpin NAT is therefore not needed.

## Identity provider

With the `keycloak` profile (the default in `.env.example`), the realm import creates:
- the groups `tokencrumb-admins`, `tokencrumb-approvers` and `tokencrumb-users`;
- the client `tokencrumb-console`: confidential, PKCE, with a `groups` claim in the ID token;
- the client `tokencrumb-cli`: public, for the users' agents, with browser and device flows. Its access tokens carry `groups` and the audience `tokencrumb-exchange`;
- the first administrator.

The import runs only once. After that, manage the realm in the Keycloak admin console at `https://auth.<domain>/admin`, signed in as `KEYCLOAK_ADMIN_USER`.

With an external provider:
1. Remove `keycloak` from `COMPOSE_PROFILES`.
2. Set `OIDC_ISSUER`.
3. Create the two clients there, as described in the [deployment guide](../../docs/deploy.md#identity-provider), which has sections for Keycloak, Authentik and Entra ID.
4. Set `CONSOLE_OIDC_CLIENT_ID`, `CONSOLE_OIDC_CLIENT_SECRET`, `CONSOLE_OIDC_GROUPS_CLAIM`, the group names and `EXCHANGE_OIDC_AUDIENCE` to match.

The Caddy site `auth.<domain>` is then unused, and you can remove it from `compose.yaml`.

## Rights

Who may call what is defined in two places:
- **In the console:** register an MCP service, and the console generates the gateway policy. Each tool is a `read` or `write` operation.
- **In the exchange:** `EXCHANGE_ROLE_RIGHTS` grants `right(tool, operation)` per role or group, in YAML flow form. For example:

```sh
EXCHANGE_ROLE_RIGHTS=[{ role: tokencrumb-users, tool: search, operation: read }, { role: tokencrumb-admins, tool: create_issue, operation: write }]
```

After changing `.env`, run `docker compose up -d` again.

Users' agents then use the following steps (see the main README for the commands):
1. Sign in to the provider with `tokencrumb-cli`.
2. Exchange the access token at `https://exchange.<domain>/v1/token`, with a DPoP proof from `tokencrumb dpop-proof`.
3. Verify the mandate with `tokencrumb bootstrap --authority-pub` and the exchange key, served at `https://exchange.<domain>/v1/public-key`. Compare it with the key in the `exchange-pub` logs.
4. Call `https://gateway.<domain>/mcp/<service>` through `tokencrumb client-wrap`.

Machines enrolled in the console (the Clients tab) use the console's own mandates instead.

## Keys, backup and updates

| Volume | Contents | Back up |
| --- | --- | --- |
| `exchange-data` | `root.key` (0600) and `root.key.pub` | Yes. Losing it invalidates every mandate it signed. |
| `console-data` | authority, audit and approver keys, services and their secrets, mandates, signed audit log | Yes |
| `postgres-data` | Keycloak database | Yes, with the profile |
| `caddy-data` | certificates, Caddy's local CA | Recommended |
| `trust` | public files only (CA bundle, pinned exchange key) | No. It is rebuilt at start. |

Back up with the stack stopped. The [deployment guide](../../docs/deploy.md#back-up-and-restore) gives the commands. To update:
1. Change the image tags in `.env`, after checking COMPATIBILITY.md.
2. Run `docker compose pull && docker compose up -d --wait`.

The keys stay in their volumes, and no key is ever replaced on start.

## Smoke test

`smoke/run.sh` does the following:
- starts the stack with throwaway secrets, plus a demo MCP service;
- signs in to the console through Keycloak and registers the service;
- obtains a mandate from the exchange, makes an allowed call, then two refused ones;
- verifies the audit chain;
- removes everything.

To test local builds:

```sh
docker build -f console/Dockerfile -t tokencrumb-console:dev .
CONSOLE_IMAGE=tokencrumb-console:dev EXCHANGE_IMAGE=<exchange image> KEYCLOAK_IMAGE=<keycloak image> \
  deploy/compose/smoke/run.sh
```

It enables the password grant on `tokencrumb-cli` for the test only. Leave `TOKENCRUMB_CLI_PASSWORD_GRANT` unset otherwise.
