# Changelog

## Unreleased

### Release

- No CI on GitHub any more: the workflows are removed and `scripts/ci.sh` runs the same checks locally. Images move from GHCR to the VADO Harbor: `registry.vado-innovation.tech/tokencrumb/tokencrumb-mcp-proxy` and `tokencrumb-console` (public project), `registry.vado-innovation.tech/tokencrumb-private/tokencrumb-exchange` (private, pull secret required). 0.4.0 is published there only, without GitHub release binaries.

## 0.4.0 - 2026-12-16

### Added

- Add `code-mode`, the client side of Code Mode ([ADR 0007](docs/adr/0007-code-mode.md)).
  - One stdio entry for several gateway services, exposing `search` and `execute`.
  - Model-written JavaScript runs in an embedded QuickJS sandbox: no file system, network, timers or modules; memory, time, call count and output size are bounded.
  - Each call a script makes is a `tools/call` with a fresh agent attestation, sent to its service's endpoint, so policy, budget, approval and audit apply per call, unchanged.
  - A refused call raises a catchable exception. A held call stops the script and returns the calls already made with the request to approve.
- Add the gateway side of Code Mode.
  - `tools_list: granted` lists only the tools the presented mandate grants, and nothing without a valid mandate.
  - `flows` (`default`, `allow`, `deny` pairs of upstreams) refuses a call within a script after a call to an upstream whose data may not reach it.
  - The `tokencrumb/script` request records a script's full code in the audit as a `SCRIPT` entry, after checking its hash. It is answered locally and never forwarded.
  - Calls tagged with `TokenCrumb-Script-Run` and `TokenCrumb-Script-Hash` carry them in `detail.script`.
- Add the deployment guide ([docs/deploy.md](docs/deploy.md)): identity provider (Keycloak, Authentik, Entra ID), exchange, gateway and console, workstation, update, backup and restore, key rotation, checklist.
- Add a Helm chart ([deploy/helm/tokencrumb](deploy/helm/tokencrumb/README.md)) for the console with its gateway and the exchange:
  - keys created on first start on kept volumes, or the exchange key taken from a Secret;
  - the exchange key pinned for the gateway, from values or on first start;
  - Ingress or OpenShift Routes, and an optional inbound NetworkPolicy;
  - compatible with OpenShift's `restricted-v2` SCC: non-root, no fixed UID, read-only root filesystem, every capability dropped.
  CI lints it and validates the rendered manifests with kubeconform.
- Add the all-in-one Docker Compose stack ([deploy/compose](deploy/compose/README.md)): Caddy as TLS front (own CA or Let's Encrypt), Keycloak with the TokenCrumb provider and an imported realm (profile `keycloak`) or any OpenID provider, the exchange, and the console with its gateway. Keys are created on first start in volumes. The exchange key is pinned for the gateway without sharing the exchange volume. An end-to-end smoke test is included (`deploy/compose/smoke/run.sh`).
- Console: `ISSUER_PUB_FILES` pins the public keys of external issuers, such as the exchange, whose mandates the gateway accepts as well as the console's own.
- Add the admin console ([console/](console/README.md)), moved from the demonstration repository without its demonstration settings. Administrators sign in with OpenID Connect (authorization code with PKCE, ID token signature, issuer, audience and nonce checks, groups mapped to the administrator and approver roles); basic authentication and no authentication require an explicit setting, and the console refuses to start without one.
- Support MCP 2026-07-28 next to `2025-06-18` and `2025-11-25` (dual-era): `mcp.spec_version` accepts a list (a single string remains valid), the era of each agent request and of each upstream (`server/discover` probe) is detected, `initialize`-era agents are translated for 2026-07-28 upstreams, and 2026-07-28 agents meeting an `initialize`-era upstream receive `UnsupportedProtocolVersion` to fall back.
- Check `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name` and `Mcp-Param-*` against the body of 2026-07-28 requests before any decision (HTTP 400, `HeaderMismatch`), and recompute them from the forwarded body, including after `upstream_tool` renames. These names are reserved for upstream credentials.
- Relay `server/discover` reduced to `tools`; mark filtered 2026-07-28 tool lists `cacheScope: "private"` with a short `ttlMs`; add `resultType` to every gateway result in 2026-07-28 mode; empty the per-request client capabilities; refuse multi round-trip requests and tasks with code −31001.
- Record unsupported `MCP-Protocol-Version`, header mismatch and tracked-client-cap (429) refusals in the signed audit log.
- Add third-party authorities: a `third_party:` policy section declares second signers and the predicates each may state, and `require_third_party` makes a tool need their endorsement, read from Biscuit third-party blocks through `trusting` checks. Undeclared signers, undelegated predicates, rules and reserved facts in those blocks refuse the mandate; denials name the missing endorsement and the audit records the endorsing authorities.
- Add third-party grants: `grant_third_party` names the one authority that owns a tool, whose signed `grant(tool, resource_prefix, expires_at)` stands in for the root `right`. A grant reaches no other tool, a grant predicate cannot also be required as an endorsement, holder-appended blocks still narrow a granted tool, and a denial names the missing grant.
- Refuse a mandate whose agent key, anchored in the authority block or resolved by the registry, is also a declared third-party key, current or previous: the agent could otherwise sign the endorsements a tool requires of a second authority. The audit reason reads `third-party key is the agent key`, whether or not the token carries a third-party block.
- Add `third-party-request`, `third-party-sign` and `third-party-append`, `keygen --type third-party`, `inspect --json` with per-block external keys and revocation ids, and `revoke --block` to revoke a token from one block on, such as a single endorsement.
- Add human approval of exact tool calls (HOLD): an `approvers:` policy section registers people and their keys, and `approval:` makes a tool require a single-use receipt signed by one of them over the call's intent hash. A call without a receipt is held — not forwarded, not charged — and answered with the intent to approve; the audit records `HOLD`, `ALLOW` with `detail.approval`, and `OUTCOME` (`ok`, `upstream_error`, `unknown`). Receipts arrive in the `approval-receipt` header and are consumed durably in the nonce database before forwarding; reservations past their lease are settled `unknown` at startup and periodically. Approver keys cannot be root, third-party or audit keys, approval tools require the attestation proofs, and warn-only mode still holds.
- Add `approve`, `inspect-receipt`, `keygen --type approver` and `client-wrap --approval-dir`, which writes held requests and attaches the matching receipt to the identical replay. Add [policy-approval.yaml](policy-approval.yaml).
- Add `dpop-proof` to generate agent-signed proofs for issuer HTTP requests.
- Accept a Biscuit embedded in an OIDC access-token response during bootstrap, verifying the Biscuit against a separately provisioned authority key. The enclosing JWT is not authenticated by this command.
- Support repeated `attenuate --tool` restrictions and trusted tool-name facts during authorization.
- Add HTTP and native HTTPS smoke checks, dependency auditing, and secret scanning in CI, including detection of the project's plaintext private-key format.
- Document a direct email contact for private vulnerability reports.
- Add first-start key initialization: `serve --data-dir <dir>` (or `TOKENCRUMB_DATA_DIR`) creates the missing authority and audit keys (`0600` in a `0700` directory, never overwriting an existing key, safe for concurrent starts), reuses them on later starts, logs each public key, and refuses to start when the directory cannot be written. A lone `authority.pub` is trusted as is, for an issuer that keeps the private key. `--authority-pub`, `--audit-key` and `--ephemeral-audit-key` take precedence; `--no-key-init` turns generation off for keys provisioned from outside. `--authority-pub` is now optional when `--data-dir` is given.

- Add `COMPATIBILITY.md`: per-component versioning convention, the shared contract between gateway, console, exchange and Keycloak provider, the tested version matrix and how each pair is checked.

### Changed

- Ignore `Mcp-Session-Id` in 2026-07-28 requests and propagate session and `Last-Event-ID` headers only to `initialize`-era upstreams.
- Answer an unsupported `MCP-Protocol-Version` with a JSON-RPC `UnsupportedProtocolVersion` error body listing the accepted revisions, instead of an empty 400.
- Reload a file-backed client capability when its file changes.
- Remove the draft-07 `$schema` declaration from tool input and output schemas returned by `tools/list`.
- Name the project **TokenCrumb - MCP Proxy**, the package `tokencrumb-mcp-proxy` and the executable `tokencrumb`, preserving the versioned attestation and registry signature domains.
- Consolidate setup, configuration, deployment, security, compatibility and contribution documentation in [README.md](README.md). Remove the roadmap and stop tracking local agent instructions.
- Provide generic configuration and container assets and document Linux and macOS support.
- Temporarily use custom `biscuit-auth` 6.0.0-tokencrumb.1 to disable unused Datalog macros and remove `biscuit-quote` and `proc-macro-error2` from the resolved dependencies. Verify the vendored source and audit both the build lockfile and Biscuit's official upstream base; see [provenance and removal criteria](README.md#temporary-biscuit-dependency).
- Disable registry publication while the custom Biscuit dependency requires a full checkout.

### Release

- Release the admin console with the gateway: the same `vX.Y.Z` tag publishes `ghcr.io/vado-innovation-tech/tokencrumb-console` (`linux/amd64`, `linux/arm64`), which bundles the `tokencrumb` binary of the release.
- Add the release workflow: on a `vX.Y.Z` tag, publish a multi-arch (`linux/amd64`, `linux/arm64`) image to `ghcr.io/vado-innovation-tech/tokencrumb-mcp-proxy` and attach Linux (glibc and static musl, x86_64 and aarch64) and macOS (arm64, x86_64) binaries with SHA-256 checksums to the GitHub release.

### Dependency updates

- Update `rustls` to 0.23.46, `rustls-webpki` to 0.103.16, `webpki-roots` to 1.0.10 and `tokio` to 1.54.1 to address RUSTSEC-2026-0346 to 0349, 0381, 0382 and 0386.
- Suppress RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5 through Biscuit's mandatory `p256` 0.13) in `.cargo/audit.toml`, with its reason and removal condition in the README; TokenCrumb signs with Ed25519 only.
- Update the resolved `time` dependency from 0.3.45 to 0.3.55 and `axum-server` from 0.7.3 to 0.8.0 to address dependency audit findings; remove `rustls-pemfile` from the resolved dependencies.
- Remove unused direct dependencies and update CI actions.
- Pin every GitHub Action to a full commit SHA, retaining its original version or branch as a comment.
- Update `rusqlite` from 0.32 to 0.41 (bundled `libsqlite3-sys` 0.39.1) to address RUSTSEC-2026-0459; this raises the minimum supported Rust version from 1.88 to 1.89.
- Update `quinn-proto` to 0.11.19, `quinn-udp` to 0.5.16, `serde_json` to 1.0.157 and `url` to 2.5.9 to address RUSTSEC-2026-0523, 0524, 0538, 0649, 0650, 0659 and 0592.
- Suppress RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3 AVX-512 backend, through Biscuit's `ed25519-dalek` 2) in `.cargo/audit.toml`: in 4.x that backend exists only in nightly builds, and TokenCrumb is built with stable Rust.
- Allowlist the synthetic Code Mode run id in `tests/code_mode.rs` for secret scanning; it is a fixed hex test value, not a credential.

## 0.3.0

- Implement the proxy, CLI, registry and security primitives in Rust.
- Verify compatibility with reference capability, policy, audit and storage fixtures.
