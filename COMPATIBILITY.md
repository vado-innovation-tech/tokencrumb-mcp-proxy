# Compatibility

TokenCrumb ships as four components that are versioned and released separately:

| Component | Repository | Artifact |
| --- | --- | --- |
| Gateway and CLI (`tokencrumb`) | `tokencrumb-mcp-proxy` | `registry.vado-innovation.tech/tokencrumb/tokencrumb-mcp-proxy`, built from the tag |
| Admin console | `tokencrumb-mcp-proxy` (`console/`) | `registry.vado-innovation.tech/tokencrumb/tokencrumb-console` |
| Exchange (OIDC JWT → Biscuit) | `tokencrumb-exchange` | `registry.vado-innovation.tech/tokencrumb-private/tokencrumb-exchange` |
| Keycloak provider | `TokenCrumb---keycloak-Plugin` | `tokencrumb-keycloak-plugin.jar` (built from the tag), `registry.vado-innovation.tech/tokencrumb/tokencrumb-keycloak` |

## Versioning convention

- Each component keeps its own [semantic version](https://semver.org/). A release of one does not force a release of the others.
- The console is released with the gateway and carries the gateway's version: it drives the `tokencrumb` CLI it is shipped with.
- What the components share is a **contract**, not a version: the authority-block vocabulary (core and reserved facts), the envelope `root_key_id` derivation, the `agent_id` derivation from an anchored key, the JSON responses and error codes of the issuance endpoints, and the cryptographic domain separators (`biscuitmcp/tools-call`, `biscuitmcp/agent-registry`). A change to any of them is made in every component at once and recorded in this matrix.
- Before 1.0, a minor version of any component may change that contract. The matrix below is the reference: a combination that is not listed has not been tested.

## Matrix

| Gateway | Console | Exchange | Keycloak provider | MCP revisions (agent and upstream) | Status |
| --- | --- | --- | --- | --- | --- |
| 0.4.0 | 0.4.0 | 0.2.0 | 0.1.2 | `2025-06-18`, `2025-11-25`, `2026-07-28` | Released 2026-12-16: first coordinated release |
| 0.3.0 | — (demo console, unversioned) | 0.1.0 | 0.1.1 | `2025-06-18`, `2025-11-25`, `2026-07-28` | Previous |

Keycloak provider 0.1.0 issues mandates that may carry `tool` as a free fact; gateways refuse such a mandate as a whole. Use 0.1.1 or later.

## How each pair is checked

| Pair | Check | Where |
| --- | --- | --- |
| Exchange → gateway | End-to-end: simulated OpenID provider, exchange, `tokencrumb serve`, MCP server; DPoP proofs, issuance refusals, gateway decisions and audit chain | `tokencrumb-exchange/tests/e2e/gateway.py --tokencrumb <binary>` |
| Keycloak provider → gateway | A mandate minted by the Java issuer is verified by the gateway: allowed in scope, denied out of scope and once the budget is spent | `cargo run -p tokencrumb-interop -- crates/tokencrumb-mcp-proxy/tests/fixtures/java_mandate.json` (CI) |
| Keycloak provider ↔ gateway | Every gateway request-context fact is reserved by the provider | `SecurityContractTest` in the provider, `token_contract.rs` here |
| Exchange ↔ Keycloak provider | Same `root_key_id` and `agent_id` derivations, pinned to shared test vectors | exchange unit tests |
| Console → gateway | The console runs the `tokencrumb` binary of the same release | release image |

Known gap in gateway 0.4.0: the exchange end-to-end test expects one audit mandate id for allowed and refused calls of the same mandate, which is pull request #2 of this repository. Every other check of that test passes against gateway 0.4.0 with exchange 0.2.0.

## Updating this file

Add a row when any component is released, after running the checks above against the versions in that row. Keep at most the last two gateway minor versions and the current `main`.
