# Deployment guide

This guide installs TokenCrumb for a team that already has single sign-on. The chain is:

```
identity provider ──▶ exchange ──▶ gateway ──▶ MCP services
      ▲                 ▲            ▲
      └──── workstation: agent key, sign-in, mandate, signed calls
```

1. **Identity provider (IdP).** Users and administrators sign in to your OpenID Connect provider: Keycloak, Authentik, Entra ID, Okta and others.
2. **Exchange.** It turns a user's access token, plus a DPoP proof made with their agent key, into a **mandate**: a Biscuit token anchored to that key. The mandate carries the user's rights (`right(tool, operation)`), and the gateway's audience. It lives a few minutes.
3. **Gateway.** It sits in front of the MCP services. On every call it verifies the mandate (issuer signature, audience, expiry, rights) and the agent's signature over that exact call. It also writes a signed audit chain. The **admin console** runs the gateway: it registers MCP services, generates the gateway policy, enrolls machines and handles approvals. Administrators sign in to the console with OIDC.
4. **Workstation.** The agent's private key never leaves the machine. The MCP client (Claude Desktop, an IDE, a CLI) talks to `tokencrumb client-wrap`, which signs each call and forwards it to the gateway.

Contents:

- [Choose an installation](#choose-an-installation)
- [Identity provider](#identity-provider)
- [Exchange](#exchange)
- [Gateway and console](#gateway-and-console)
- [Workstation](#workstation)
- [Update](#update)
- [Back up and restore](#back-up-and-restore)
- [Rotate keys](#rotate-keys)
- [Checklist](#checklist)

## Choose an installation

| | Docker Compose | Helm |
| --- | --- | --- |
| Where | One host: homelab, small team, trial | Kubernetes or OpenShift |
| Contents | TLS front (Caddy), optional Keycloak with the TokenCrumb provider, exchange, console with its gateway | Console with its gateway, exchange. TLS via your ingress or routes. |
| Start | [deploy/compose](../deploy/compose/README.md) | [deploy/helm/tokencrumb](../deploy/helm/tokencrumb/README.md) |

Both create the keys on first start, on persistent volumes, and never replace an existing key. Supported versions of the gateway, console, exchange and Keycloak provider are listed in `COMPATIBILITY.md` (repository root). The images are published on the VADO Harbor: the gateway, console and Keycloak images under `registry.vado-innovation.tech/tokencrumb/` (public project, no login), the exchange under `registry.vado-innovation.tech/tokencrumb-private/` (private project: `docker login registry.vado-innovation.tech`, or a pull secret for your runtime, such as the chart's `imagePullSecrets`).

You need four hostnames:
- `console.` and `gateway.` your domain;
- `exchange.` your domain;
- `auth.` your domain, only when TokenCrumb runs the provider.

Every one of them needs TLS. The exchange and the console refuse a provider that is reachable over plain HTTP, except on loopback.

## Identity provider

TokenCrumb needs two OpenID clients and a few groups (or roles).

| Client | Type | Used by | Must provide |
| --- | --- | --- | --- |
| `tokencrumb-console` | Confidential, or public with PKCE. Authorization code flow. | Administrators, in the browser | Redirect URI `https://console.<domain>/auth/callback`. The groups or roles in the **ID token**. Post-logout redirect `https://console.<domain>/` (optional). |
| `tokencrumb-cli` | Public. Device code, or authorization code with PKCE and a loopback redirect. | Users' agents | Access tokens that are **JWT**, carry the groups or roles, and an audience the exchange checks. |

Groups:
- `tokencrumb-admins`: full access to the console;
- `tokencrumb-approvers`: may approve, deny or revoke the calls held for human approval, nothing else;
- one or more groups of users, which the exchange maps to rights.

The console verifies ID tokens signed with RS, PS, ES or EdDSA algorithms. It refuses `none` and HMAC (`HS256`). The exchange accepts RS256, ES256 and EdDSA by default.

### Keycloak

The compose stack's `keycloak` profile imports this setup, as a realm `tokencrumb`. By hand:

1. **Create the groups** `tokencrumb-admins`, `tokencrumb-approvers` and `tokencrumb-users`.
2. **Create the client `tokencrumb-console`:**
   - OpenID Connect, *Client authentication* on, *Standard flow* only;
   - valid redirect URI `https://console.<domain>/auth/callback`;
   - *Advanced* → *Proof Key for Code Exchange* → `S256`;
   - *Client scopes* → dedicated scope → add a *Group Membership* mapper: claim `groups`, *Full group path* off, *Add to ID token* on.
3. **Create the client `tokencrumb-cli`:**
   - *Client authentication* off;
   - *Standard flow* with redirect `http://127.0.0.1/*`, and *OAuth 2.0 Device Authorization Grant* on;
   - in its dedicated scope:
     - add a *Group Membership* mapper (claim `groups`, full path off, *Add to access token* on);
     - add an *Audience* mapper with *Included custom audience* `tokencrumb-exchange`, added to the access token.
4. **Settings:**
   - console: `OIDC_ISSUER=https://<keycloak>/realms/<realm>`, `OIDC_GROUPS_CLAIM=groups`;
   - exchange issuer: `issuer: https://<keycloak>/realms/<realm>` and `audiences: [tokencrumb-exchange]`. Its default claim mapping already reads `groups` and the realm and client roles.

Keycloak can also issue mandates itself, with the [TokenCrumb Keycloak provider](https://github.com/vado-innovation-tech/TokenCrumb---keycloak-Plugin). Its image is `registry.vado-innovation.tech/tokencrumb/tokencrumb-keycloak`. The exchange remains the provider-independent path, and the one this guide uses.

### Authentik

1. **Create the groups** `tokencrumb-admins`, `tokencrumb-approvers` and `tokencrumb-users`.
2. **Console provider and application:**
   - create an *OAuth2/OpenID Provider*, client type *Confidential*;
   - redirect URI `https://console.<domain>/auth/callback` (strict);
   - **choose a signing key**: without one, Authentik signs with HS256, which the console refuses;
   - keep the default scopes: the `profile` scope already includes a `groups` claim with the group names;
   - create an *Application* `tokencrumb-console` that uses this provider.
3. **Agent provider and application:**
   - create a second provider, client type *Public*, with the same signing key, for an application `tokencrumb-cli`;
   - enable the device code flow on your brand (*Brands* → *Device code flow*), or use a loopback redirect URI;
   - Authentik access tokens are JWTs whose `aud` is the provider's client ID.
4. **Settings:**
   - console: `OIDC_ISSUER=https://<authentik>/application/o/tokencrumb-console/`, `OIDC_GROUPS_CLAIM=groups`;
   - exchange issuer: `issuer: https://<authentik>/application/o/tokencrumb-cli/` and `audiences: [<client ID of tokencrumb-cli>]`;
   - each application has its own issuer URL, which must match exactly, trailing slash included.

### Microsoft Entra ID

Entra puts group **object IDs** in tokens, not names. Use **app roles** instead: they carry readable names in the `roles` claim.

1. **App registration `tokencrumb-console`:**
   - platform *Web*, redirect URI `https://console.<domain>/auth/callback`;
   - create a client secret;
   - in *App roles*, create `tokencrumb-admins` and `tokencrumb-approvers`, allowed for users and groups;
   - assign them under *Enterprise applications* → *Users and groups*.
2. **App registration `tokencrumb-cli`:**
   - *Authentication* → *Allow public client flows* on (device code), plus a *Mobile and desktop* redirect `http://localhost`;
   - *Expose an API* → Application ID URI and a scope such as `access`;
   - create app roles for the user groups, for example `tokencrumb-users`, and assign them;
   - in the *Manifest*, set `"requestedAccessTokenVersion": 2`, so that access tokens use the v2 issuer.
   Agents then request the scope `api://<tokencrumb-cli app ID>/access`.
3. **Settings:**
   - console: `OIDC_ISSUER=https://login.microsoftonline.com/<tenant ID>/v2.0`, `OIDC_GROUPS_CLAIM=roles`;
   - exchange issuer: `issuer: https://login.microsoftonline.com/<tenant ID>/v2.0`, `audiences: [<tokencrumb-cli application ID>]`, `claims: {subject: oid, client: azp}`, and `role_facts: [{claim: roles, fact: role}]`. The exchange README has a complete Entra example.

## Exchange

The exchange is configured by one YAML file. The compose stack builds it from `.env`, and the chart from `exchange.*` values. What to decide:

- **Issuers:** the exact `issuer` of each provider, and the `audiences` its access tokens must carry. A provider behind a private CA needs `ca_file`, a PEM bundle trusted for that issuer only.
- **Rights:** `role_rights` maps a role or group to `right(tool, operation)`.
  - Tools are named as the console shows them; it prefixes a name with its service only when two services declare the same tool.
  - The operation is `read` for tools marked read-only by their server, and `write` otherwise.
- **Audience:** the gateway's audience is added to every mandate (`extra_facts`). The compose stack and the chart do this for you. A gateway refuses a mandate meant for another audience.
- **DPoP:** keep `require_dpop: true`. A mandate is then anchored to a key whose possession was proven, and the gateway requires that key's signature on every call.
- **Lifetime:** `token_ttl` (default 300 s). There is no revocation list for exchange mandates, so keep it short.

The exchange's public key, `ed25519/<hex>`, is what the gateway and the workstations pin:
- it is printed in the exchange's start log (`public_key`);
- it is written next to the seed as `root.key.pub`;
- it is served at `/v1/public-key`.

Distribute it out of band, for example in your device management or onboarding documentation. Never fetch it at the moment you use it.

## Gateway and console

Sign in to the console as a member of the admin group. Then:

1. **Services:**
   - add each MCP service by name and URL, with the headers it needs, such as its API key;
   - the console lists the service's tools, writes the gateway policy and restarts the gateway;
   - the service is then reachable at `https://gateway.<domain>/mcp/<name>`;
   - header values stay on the console's volume (`secrets.json`, mode 600).
2. **Issuers:** the gateway trusts the console's own authority and the pinned exchange key (`ISSUER_PUB_FILES`, set by the compose stack and the chart).
3. **Approvals and co-signatures:** tools can require a human approval per call, or a second signature. See the main README, sections [Human approval (HOLD)](../README.md#human-approval-hold) and [Third-party authorities](../README.md#third-party-authorities).
4. **Audit:** each decision is appended to a signed chain on the console's volume. The console verifies it in one click. `tokencrumb audit-verify` verifies it offline.

The gateway speaks plain HTTP behind the TLS front (ingress, route or Caddy). Do not expose ports 8080 and 9443 any other way.

## Workstation

Each user, or each agent, holds an Ed25519 key, generated on the workstation:

```sh
tokencrumb keygen --type agent --out ~/.tokencrumb/agent          # agent.key (0600), agent.pub
printf '%s\n' 'ed25519/<exchange public key>' > ~/.tokencrumb/exchange.pub   # pinned, from your admins
```

To obtain a mandate, sign in to the provider with the `tokencrumb-cli` client, then exchange the access token. With a device code flow, here against Keycloak:

```sh
idp=https://auth.example.com/realms/tokencrumb/protocol/openid-connect
curl -s -d client_id=tokencrumb-cli -d scope=openid "$idp/auth/device"      # open verification_uri_complete
curl -s -d client_id=tokencrumb-cli -d grant_type=urn:ietf:params:oauth:grant-type:device_code \
     -d device_code=<device_code> "$idp/token"                               # once approved: access_token

url=https://exchange.example.com/v1/token
curl -s -X POST "$url" -H "Authorization: Bearer <access_token>" \
     -H "DPoP: $(tokencrumb dpop-proof --agent-key ~/.tokencrumb/agent.key --url "$url")" \
     > ~/.tokencrumb/response.json
tokencrumb bootstrap --response ~/.tokencrumb/response.json \
     --authority-pub ~/.tokencrumb/exchange.pub --out ~/.tokencrumb/mandate.b64
```

The hostnames above are placeholders. `bootstrap` checks the mandate against the pinned key before writing it.

Then point the MCP client at the wrapper, for example in Claude Desktop's `claude_desktop_config.json`:

```json
{"mcpServers": {"search": {"command": "tokencrumb", "args": [
  "client-wrap", "--proxy", "https://gateway.example.com/mcp/search",
  "--token", "/home/me/.tokencrumb/mandate.b64", "--agent-key", "/home/me/.tokencrumb/agent.key"]}}}
```

Add `--ca <file>` if the gateway's certificate comes from a private CA. Mandates are short-lived: refresh them by repeating the exchange, while the provider session or refresh token lasts. A distributable workstation agent that automates enrollment and refresh is on the roadmap.

Machines can also be **enrolled in the console** (*Clients* tab). The console then issues them its own mandates, with limits per client, without the provider. That suits service accounts and unattended agents.

## Update

1. **Read the release notes** (CHANGELOG) and `COMPATIBILITY.md` (repository root) for the target versions.
2. **Back up** (below).
3. **Update** the exchange and the Keycloak provider first, then the console and gateway image:
   - compose: set the image tags in `.env`, then `docker compose pull && docker compose up -d --wait`;
   - Helm: `helm upgrade` with the new chart, whose `appVersion` sets the console image, and `exchange.image.tag`.
4. **Check:**
   - the console shows the gateway as running and the audit chain as verified;
   - a workstation can still obtain a mandate and call a tool.

The keys stay in their volumes, and a start never replaces one. If a start fails on a key (unreadable, mismatched public file, missing private half), it says which file. Fix the file rather than deleting it.

## Back up and restore

What to keep:
- **Exchange:** the seed `root.key` (or your Secret). Losing it invalidates every mandate it signed, and every gateway and workstation that pinned it.
- **Console:** its whole volume:
  - `authority.*`, `audit.*` and the approver keys;
  - `console.json` (services, clients) and `secrets.json` (service headers);
  - mandates, the signed revocation list and `audit.log`.
- **Keycloak**, when TokenCrumb runs it: its database.

Back up with the services stopped, so the files are consistent, and store the archive encrypted. The archive holds private keys and service credentials.

**Compose:**

```sh
docker compose stop
for v in exchange-data console-data postgres-data; do
  docker run --rm -v tokencrumb_$v:/v:ro -v "$PWD":/backup busybox:1.37 tar czf /backup/$v.tgz -C /v .
done
docker compose start
```

To restore, recreate the volume and extract the archive into it, then start:

```sh
docker compose down
docker volume rm tokencrumb_console-data
docker volume create tokencrumb_console-data
docker run --rm -v tokencrumb_console-data:/v -v "$PWD":/backup busybox:1.37 tar xzf /backup/console-data.tgz -C /v
docker compose up -d --wait
```

The volume names carry the Compose project name (`tokencrumb` by default).

**Kubernetes:**
- prefer volume snapshots or Velero for the PVCs `<release>-tokencrumb-console` and `<release>-tokencrumb-exchange`;
- or keep the exchange seed in a Secret managed by your secret store (`exchange.rootKey.existingSecret`);
- the PVCs are kept on `helm uninstall`, so reinstalling with the same release name reuses them.

After a restore:
- the console verifies the audit chain;
- the exchange logs `origin: loaded` with the same public key as before;
- the pinned exchange key in the console still matches. A mismatch stops the console with an explicit message.

## Rotate keys

- **Exchange root key:**
  1. Generate a new seed.
  2. Pin the new public key next to the old one: `ISSUER_PUB_FILES` accepts several files, and with the chart you set `exchange.rootKey.publicKey` (or delete the pinned file once the new key is in place).
  3. Switch the exchange.
  4. Remove the old key once the longest-lived mandate has expired: `token_ttl` after the switch.
- **Console authority key:** it signs the mandates of enrolled machines. Rotating it means re-enrolling them.
- **Audit key:** the console's audit chain is verified with `audit.pub`. Keep the old public keys to verify old segments: see the main README, [Keys and persistence](../README.md#keys-and-persistence).

## Checklist

- [ ] TLS on the four hostnames, and ports 8080, 8787 and 9443 not exposed directly.
- [ ] Console: OIDC sign-in, admin and approver groups mapped, no `basic` or `none` in production.
- [ ] Exchange: exact issuer and audience, `require_dpop: true`, short `token_ttl`, minimal `role_rights`.
- [ ] The exchange public key distributed out of band, and compared with the exchange's start log.
- [ ] Backups of the exchange seed and the console volume, with a restore tested.
- [ ] Image versions pinned and checked against COMPATIBILITY.md.
