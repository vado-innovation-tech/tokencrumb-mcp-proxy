# TokenCrumb - MCP Proxy

A Rust authorization proxy for MCP servers, using attenuable [Biscuit](https://www.biscuitsec.org/) capabilities.

TokenCrumb checks each tool call against a signed capability and a local policy before forwarding it to an existing MCP server. Agents can narrow a capability offline without gaining new permissions. Signed call attestations bind the agent, tool, arguments and token; a signed audit chain records authorization decisions.

```mermaid
flowchart LR
    Client[MCP client] --> Wrapper[TokenCrumb client wrapper]
    Wrapper --> Proxy[TokenCrumb proxy]
    Proxy --> Upstream[Existing MCP server]
    Policy[Local policy and trust anchors] --> Proxy
    Proxy --> Audit[Signed audit log]
```

## Features

- Tool and resource restrictions, expiry, audience binding and delegation limits.
- Offline attenuation of tools, resources, lifetime, upstream and call budget.
- Third-party authorities: tools that also need an endorsement signed by a second key.
- Agent key binding, argument binding and persistent replay protection.
- Multiple upstreams, with a separate MCP endpoint for each.
- Persistent budgets, signed revocation lists and verifiable audit logs.
- HTTP and stdio upstreams; a stdio client wrapper for desktop MCP clients.
- A CLI for keys, capabilities, policy updates, issuer bootstrap and audit verification.

## Contents

- [Installation](#installation)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [CLI reference](#cli-reference)
- [Deployment](#deployment)
- [Admin console](#admin-console)
- [Architecture](#architecture)
- [Security model](#security-model)
- [Reporting vulnerabilities](#reporting-vulnerabilities)
- [Compatibility and test fixtures](#compatibility-and-test-fixtures)
- [Temporary Biscuit dependency](#temporary-biscuit-dependency)
- [Development and contributions](#development-and-contributions)
- [Funding](#funding)
- [License](#license)

Release history is maintained in [CHANGELOG.md](CHANGELOG.md). Supported combinations of the gateway, console, exchange and Keycloak provider are listed in [COMPATIBILITY.md](COMPATIBILITY.md).

## Installation

Supports Linux and macOS with Rust 1.89 or newer. Windows is not supported: persistent storage uses Unix permissions and file locking. Run the following from the root of a full repository checkout:

```sh
cargo install --locked --path crates/tokencrumb-mcp-proxy
tokencrumb --help
```

The executable is `tokencrumb`; the Rust package is `tokencrumb-mcp-proxy`. Cargo's installation `bin` directory must be on `PATH` (normally `~/.cargo/bin`).

**Temporary custom dependency:** this checkout includes `biscuit-auth` **6.0.0-tokencrumb.1**, a minimally patched version of upstream 6.0.0 that allows unused macros and their unmaintained `proc-macro-error2` dependency to be disabled. We will return to the official crate as soon as a release fixes this issue and passes our compatibility and security checks. See [the patch, provenance and return-to-upstream plan](#temporary-biscuit-dependency). Install from the full checkout; crates.io publication is disabled while this local dependency is required.

## Quick start

Use an existing MCP server exposing `read_file` with an `arguments.path` field. The supplied policy permits paths under `/workspace/`; adapt it to the server's actual tools and filesystem.

The commands below are for a local demonstration on one machine. Use a new `state/` directory; `keygen` replaces existing output files. In deployment, keep the authority private key on the issuer, the agent private key on the client, and only the audit private key on the proxy.

From the repository root:

```sh
umask 077
mkdir -p state
tokencrumb keygen --type authority --out state/authority
tokencrumb keygen --type agent --out state/agent
tokencrumb keygen --type audit --out state/audit

tokencrumb forge --key state/authority.key \
  --tool read_file --operation read --agent-id reader \
  --agent-pubkey "$(cat state/agent.pub)" \
  --required-profile hardened_biscuit_anchored \
  --audience local-gateway --resource-prefix /workspace/ \
  --ttl 15m --budget 20 --out state/capability.b64

tokencrumb serve --upstream http://127.0.0.1:8080/mcp \
  --authority-pub state/authority.pub --policy policy.yaml \
  --audience local-gateway --audit-key state/audit.key \
  --audit state/audit.log --budget-state state/budget.json \
  --listen 127.0.0.1:9443
```

Leave `serve` running and configure the client below in another terminal or application. The upstream on port 8080 must already be running; TokenCrumb does not provide that filesystem server.

### Connect a client

A desktop client supporting stdio MCP servers can launch:

```json
{
  "mcpServers": {
    "workspace": {
      "command": "/absolute/path/to/tokencrumb",
      "args": [
        "client-wrap",
        "--proxy", "http://127.0.0.1:9443/mcp",
        "--token", "/absolute/path/to/state/capability.b64",
        "--agent-key", "/absolute/path/to/state/agent.key"
      ]
    }
  }
}
```

Replace every `/absolute/path/` placeholder with an actual path.

The wrapper uses newline-delimited JSON-RPC on stdin/stdout. Diagnostics go to stderr. It signs each `tools/call` and reloads a file-backed capability when that file changes. Give each configured upstream its own client entry.

A call to `read_file` with `{"path":"/workspace/notes.txt"}` can pass the sample policy. `/private/notes.txt` must be denied before reaching the upstream. The upstream still applies its own authorization and filesystem controls.

### Narrow a capability

```sh
tokencrumb attenuate --token state/capability.b64 \
  --authority-pub state/authority.pub \
  --resource /workspace/reports/ --budget 5 --ttl 5m \
  --tool read_file --out state/restricted.b64

tokencrumb inspect state/restricted.b64
```

Use `restricted.b64` in the wrapper to apply the tighter scope. Each appended block adds constraints. It cannot extend the original lifetime, restore a removed tool or reset the root capability's spent budget. Attenuate the latest token when extending an existing delegation chain.

`inspect` decodes a token for inspection; it is not a trust decision. The proxy verifies the signature against configured authority keys.

### Verify the audit

```sh
tokencrumb audit-verify --log state/audit.log --pub state/audit.pub
```

To retain an independent checkpoint:

```sh
tokencrumb audit-head --log state/audit.log --key state/audit.key \
  --out state/audit-head.json
```

Store checkpoints on a separate system the proxy cannot rewrite. An intact local chain alone does not prove completeness or protect against its own signing key holder.

## Configuration

The proxy loads a YAML policy and rejects unknown fields, duplicate mapping keys and inconsistent tool definitions. Start from [policy.yaml](policy.yaml); do not copy a policy without matching it to your upstream's actual behavior.

### Profiles and enforcement

| Setting | Behavior |
| --- | --- |
| `mode: enforce` | Refuse calls that fail authorization. |
| `mode: warn-only` | Record authorization failures while permitting otherwise dispatchable calls; unsuitable as a security boundary. |
| `min_profile: native` | Permit bearer capabilities where tool requirements allow them. |
| `min_profile: registry_backed` | Require agent call signatures with keys resolved through a trusted signed registry. |
| `min_profile: hardened_biscuit_anchored` | Require agent call signatures with the key anchored in the capability's authority block. |

The supplied policy uses `enforce` and `hardened_biscuit_anchored`. A token's own required profile cannot be downgraded by the caller. CLI `--mode` and `--min-profile` override the file and are reflected in the effective policy digest.

### Tools and facts

Each tool defines `name`, `operation`, optional `resource.from`, `allow` constraints, and `require` proofs. `resource.from: arguments.path` projects a call argument into the resource checked by Datalog. Resource prefixes are canonicalized with path-boundary checks. Mapping a field does not establish its business meaning or resolve the upstream's symlinks.

The proxy injects trusted call context such as `tool`, `operation`, `resource`, `upstream`, `arg`, `budget` and verified proof facts. Capabilities cannot declare those trusted context facts themselves. To bind a scalar argument to signed authority facts:

```yaml
tools:
  - name: get_record
    operation: read
    args:
      - from: arguments.record_id
        as: record_id
```

With the keys from the quick start, issue the corresponding capability:

```sh
tokencrumb forge --key state/authority.key \
  --tool get_record --operation read --agent-id reader \
  --agent-pubkey "$(cat state/agent.pub)" \
  --required-profile hardened_biscuit_anchored --audience local-gateway \
  --fact 'assigned_record("R-1")' --scope-arg record_id=assigned_record \
  --ttl 15m --budget 20 --out state/record-capability.b64
```

Every value of each mapped list argument must satisfy authorization; a call cannot mix an allowed identifier with a forbidden one.

### Budgets and expiry

`allow.budget` bounds each tool. `budget_total` optionally adds a policy-wide ceiling per root capability. Signed `budget_cap` facts narrow the capability budget; the tightest applicable limit wins. Attenuation descendants share the root budget identity.

`max_ttl` bounds the remaining signed lifetime at verification time. `clock_skew_seconds` and `serve --freshness` control call-attestation timestamp acceptance. Expiry, audience and governed identity facts are checked independently of arbitrary token Datalog.

The `limits` section bounds token size, Datalog facts, iterations and execution time. Tune these against real policies and retain adversarial tests; disabling limits is not supported.

### Multiple upstreams

```yaml
mode: enforce
min_profile: hardened_biscuit_anchored
upstreams:
  catalog: https://catalog.example.com/mcp
  inventory: https://inventory.example.com/mcp
tools:
  - name: search_records
    upstream: catalog
    operation: read
  - name: get_stock
    upstream: inventory
    operation: read
```

These are served at `/mcp/catalog` and `/mcp/inventory`. Do not pass `--upstream` when the policy declares `upstreams`. With multiple upstreams each tool needs an explicit target. `upstream_tool` can map a public tool name to a different upstream name; authorization and call signatures use the public name.

An audience identifies the deployment; an upstream restriction identifies a route within it. They are distinct checks. Sessions remain scoped to their endpoint; budgets and audit state are shared.

### Code Mode

`code-mode` gives a stdio client one entry for several gateway endpoints, with two tools in place of every upstream tool ([ADR 0007](docs/adr/0007-code-mode.md)):

- `search` runs JavaScript that filters `codemode.tools()`. Each tool comes with its TypeScript declaration. Nothing can be called from `search`.
- `execute` runs JavaScript that calls `await codemode.<service>_<tool>(args)`.

Only the script's return value and its `console.log` output go back to the model.

```json
{
  "mcpServers": {
    "tokencrumb": {
      "command": "/absolute/path/to/tokencrumb",
      "args": [
        "code-mode",
        "--service", "catalog=https://gateway.example.com/mcp/catalog",
        "--service", "inventory=https://gateway.example.com/mcp/inventory",
        "--token", "/absolute/path/to/state/capability.b64",
        "--agent-key", "/absolute/path/to/state/agent.key"
      ]
    }
  }
}
```

**Signing and enforcement.** Each call a script makes is an ordinary `tools/call` to the service's endpoint. It carries the same mandate and a fresh attestation signed with the agent key, exactly as with `client-wrap`. Policy, budget, approval and audit therefore apply per call, unchanged. The agent key stays outside the sandbox.

**Failures.** A refused or failed call raises an exception the script can catch. A call held for approval stops the script. The reply lists the calls already made and the request to approve; `--approval-dir` works as for `client-wrap`.

**Sandbox.** Scripts run in an embedded QuickJS engine, one runtime per script. The engine has no file system, network, timers or module loading.

**Limits.** Defaults are 64 MiB of memory, `--max-calls 50`, `--timeout-seconds 60` and `--max-output 24000` characters, with longer output truncated. A call already sent to the gateway is not interrupted: its HTTP timeouts (30 s) still apply.

**Not available.** Resources, prompts, elicitation and sampling are not available through Code Mode. Use per-service entries for them.

#### Gateway side

```yaml
tools_list: granted
flows:
  default: allow
  deny:
    - from: kdrive
      to: github
```

`tools_list: granted` makes `tools/list`, and so `search`, show only the tools the presented mandate grants. A tool counts as granted when the authority block holds its `right(tool, operation)`, or when the policy lets a third party grant it. A request without a valid mandate lists nothing. Restrictions appended in later blocks are not evaluated for the listing; they still apply to every call. The default, `declared`, lists every tool the policy maps on the endpoint.

**Flows.** `flows` governs data moving between upstreams within one script:

- Once a script has made an allowed call to an upstream, a later call in the same script to an upstream that may not receive its data is refused. The audit reason reads `flow from <from> to <to> is denied within a script`.
- `default` is `allow` or `deny`. An explicit `deny` pair wins over an `allow` pair, which wins over the default.
- An upstream always reaches itself.
- Flow refusals apply in `warn-only` mode too.
- The state lasts one script run and is kept in memory, per mandate and run, for 15 minutes at most.
- A new script starts clean. A model can still carry data from one script to the next through its own context; flows bound what a single unsupervised script can do.

**Script audit.** `code-mode` tags each call with `TokenCrumb-Script-Run`, a random run id, and `TokenCrumb-Script-Hash` (`sha256:` of the code). Before a script's first call to an endpoint, it sends a `tokencrumb/script` request with `{run, hash, code}`. The gateway:

- answers that request itself, without forwarding it;
- requires a valid mandate and checks that the hash matches the code, which may be up to 256 KiB;
- records a `SCRIPT` entry holding the full code.

Every call entry carries `detail.script` with the run id and hash. A request with only one of the two headers, or a malformed one, is refused with HTTP 400. The headers are not signed; they are trusted as far as the client holding the agent key is.

### Upstream credentials

Use environment references, not secret values on the command line:

```sh
tokencrumb serve --help
# Add to your serve invocation:
# --upstream-header catalog:X-API-Key=CATALOG_API_KEY
```

For identity-bound forwarding, `--upstream-user-credentials` takes the **path to a JSON file**, for example `state/upstream-users.json`. The file contains an array such as:

```json
[{"upstream":"catalog","issuer":"https://issuer.example.com","subject":"reader","header":"Authorization","env":"CATALOG_READER_AUTH"}]
```

Add `--upstream-user-credentials state/upstream-users.json` to `serve` and provision the referenced environment variable before starting the process. The environment variable holds the complete header value. The proxy selects it only for the verified issuer and subject. It does not turn delegation into upstream entitlement or automatically exchange upstream credentials.

### Third-party authorities

A tool can require an endorsement from a second authority, such as an approval service, in addition to the root grant. The endorsement is a Biscuit third-party block: the holder sends a request bound to the token's last signature, the third party signs a block without seeing the token, and the holder appends it. The block cannot be moved to another token.

```yaml
third_party:
  approver:
    keys: [ed25519/<current key>, ed25519/<previous key>]
    predicates: [approval]
tools:
  - name: delete_file
    operation: write
    resource:
      from: arguments.path
    require_third_party:
      - authority: approver
        predicate: approval
```

The gateway reads an endorsement only for the tools that require it, as `approval(tool, resource_prefix, expires_at)` from blocks signed by one of the authority's keys (a `trusting` check). The call must use that tool, the endorsement must not have expired, and the call's resource must start with the prefix; an empty prefix endorses only calls without a resource. The same fact in the authority block or in a holder-appended block is ignored, and an endorsement never replaces the root `right`.

A block signed by an undeclared key refuses the whole mandate. A third-party block may contain only facts of its delegated predicates, bound facts (`budget_cap`, `expires_at`, `max_delegation_depth`, where the tightest still wins) and checks, which can only restrict. Rules, identity facts and call-context facts are refused. Predicates the gateway injects or governs, proof facts and `right` cannot be delegated, and a third-party key can be neither a root authority key nor the agent's key: an agent whose key, anchored in the authority block or resolved by the registry, matches any declared third-party key, including a previous one, is refused whether or not its token carries a third-party block. A mandate carries at most eight third-party blocks; they do not count toward `max_delegation_depth`. The audit entry records the endorsing authorities under `detail.third_party`, and a denial names the missing endorsement.

```sh
tokencrumb keygen --type third-party --out state/approver
tokencrumb third-party-request --token state/capability.b64 \
  --authority-pub state/authority.pub --out state/request.b64
tokencrumb third-party-sign --key state/approver.key --request state/request.b64 \
  --tool read_file --resource-prefix /workspace/ --ttl 5m --out state/endorsement.b64
tokencrumb third-party-append --token state/capability.b64 \
  --authority-pub state/authority.pub --block state/endorsement.b64 \
  --third-party-pub state/approver.pub --out state/endorsed.b64
```

#### Third-party grants

A tool can also be **owned** by one third-party authority, such as a partner organization serving its own resources. Its grant stands in for the root `right`: the tool is allowed if the authority block grants it **or** if its owner signed `grant(tool, resource_prefix, expires_at)` for it.

```yaml
third_party:
  partner:
    keys: [ed25519/<key>]
    predicates: [grant]
tools:
  - name: share_file
    operation: write
    resource:
      from: arguments.path
    grant_third_party:
      authority: partner
      predicate: grant
```

`grant_third_party` names a single authority, so a tool has at most one owner, and a grant reaches only the tools its owner is named on: a grant for any other tool changes nothing. The grant follows the endorsement rules above (tool, resource prefix, expiry, `trusting` check, block contents), is bound to the token and does not count as a delegation step. A predicate used for grants cannot also be required as an endorsement anywhere in the policy, so an approval is never read as a grant. A granted tool still needs its other checks: required endorsements, approval, budget, profile and attestation. Holder-appended blocks still narrow it, and the same fact or a `right` in a holder-appended block is ignored. A denial names the missing grant (`third-party grant missing: partner.grant`).

The root authority no longer bounds such a tool: its owner can grant it to any holder of a valid mandate for this gateway. Declare an owner only for tools whose resources that authority controls, and protect its key like an authority key.

```sh
tokencrumb third-party-sign --key state/partner.key --request state/request.b64 \
  --predicate grant --tool share_file --resource-prefix /partner/ --ttl 1h --out state/grant.b64
```

`revoke --from-token <token> --block <index>` revokes a single endorsement: every token carrying that block, including later attenuations, is refused, while the mandate as it was before the endorsement stays valid and can be endorsed again.

### Human approval (HOLD)

A tool can require a person's approval of each exact call. The approval never grants anything: the call must pass every other check first — mandate, profile, attestation, policy, endorsements and budget. Only then does the gateway look for a **receipt**, an Ed25519 signature by a registered approver over the hash of the call's intent. Without one, the call is **held**: it is not forwarded, not charged, and the client receives the intent to approve.

```yaml
approvers:
  ops:
    members:
      - id: a.dupont
        keys: [ed25519/<current key>, ed25519/<previous key>]
      - id: b.martin
        keys: [ed25519/<key>]
tools:
  - name: delete_file
    operation: write
    resource:
      from: arguments.path
    allow:
      resource_prefix: /workspace/
      budget: 20
    require: [call_signature_valid, nonce_fresh, arguments_bound]
    approval:
      approvers: [ops]
      receipt_ttl: 5m
```

See [policy-approval.yaml](policy-approval.yaml). Each member has one to eight keys, and a key belongs to one member in the whole policy. An approver key cannot be a root authority key, a third-party authority key or the audit key: startup fails, and so does a reload. `receipt_ttl` is between one second and one hour. A tool under `approval` must require the three proofs above, since the intent contains the agent key and the arguments hash bound by the attestation. The gateway refuses to start a policy with approvals without persistent state; `serve` keeps receipts in the nonce database.

**The intent** is `{"v": 1, tool, operation, resource, arguments_hash, mandate_hash, agent_id, agent_key, audience}`: the public tool name, the policy operation, the canonical resource or `null`, the argument and mandate hashes the attestation binds, the identity from the authority block and the gateway audience. `intent_hash` is `sha256:` followed by the hex SHA-256 of its JCS form. Any change to an argument, the resource, the tool or the presented mandate changes the hash.

**The held call** is answered with a tool result marked `isError: true`. Its first text block reads `APPROVAL REQUIRED — request <request_id> · correlation_id: …`; its second, and `structuredContent`, carry `{"approval_required": {request_id, intent, intent_hash, arguments, approvers, expires_at}}`. The attestation nonce is consumed; the replay needs a new attestation. The audit records a `HOLD` entry with `request_id`, `intent_hash` and the approver groups. `request_id` and `expires_at` are informative: the gateway keeps no request state.

**The receipt** is `{v: 1, receipt_id, request_id, intent_hash, decision: "approve", approver: {id, key}, issued_at, expires_at, max_uses: 1, sig}`, signed over its JCS form without `sig`. The client sends it base64url-encoded in the `approval-receipt` header, at most 4 KiB; like every non-session header it never reaches the upstream. The gateway decodes it, checks that the key belongs to the named member of a group listed for the tool, that it is not the agent key, the signature, the intent hash recomputed from the actual call, and the dates (`issued_at` not in the future beyond `clock_skew_seconds`, not expired, lifetime within `receipt_ttl`). It then consumes `receipt_id` in a durable table under an exclusive transaction, charges the budget, records `ALLOW` with `detail.approval` and forwards. A second use, concurrent or after a restart, is refused. Refusals are recorded as `receipt malformed`, `receipt signer not registered for this tool`, `receipt signed by the agent key`, `receipt signature invalid`, `receipt intent mismatch`, `receipt issued in the future`, `receipt expired`, `receipt lifetime exceeds policy`, `receipt already used` or `receipt store full`.

**The outcome** of an approved call is recorded as an `OUTCOME` entry with its `receipt_id` and `state`: `ok` when the tool answered (an `isError` result included), `upstream_error` for a JSON-RPC or HTTP error before any result, `unknown` when no usable answer came back. A consumed receipt holds a lease for the call in flight; at startup and periodically, a row still reserved after its lease is settled `unknown`. A row whose lease still runs belongs to another live process sharing the database and is left alone. The receipt stays consumed in every case, and an unknown outcome needs a new approval.

`mode: warn-only` does not relax approval: a call to a tool under `approval` is never forwarded without a consumed receipt, and refused receipts are enforced.

```sh
tokencrumb keygen --type approver --out state/a.dupont
tokencrumb client-wrap --proxy http://127.0.0.1:9443/mcp --token state/capability.b64 \
  --agent-key state/agent.key --approval-dir state/approvals
# A held call is written to state/approvals/requests/<request_id>.json.
tokencrumb approve --request state/approvals/requests/<request_id>.json \
  --key state/a.dupont.key --approver-id a.dupont --ttl 5m \
  --out state/approvals/receipts/<request_id>.json
tokencrumb inspect-receipt --receipt state/approvals/receipts/<request_id>.json
```

`approve` refuses a request whose arguments do not match `arguments_hash` or whose intent does not match `intent_hash`, and an unknown intent version. It displays the tool, operation, resource, canonical arguments, agent, mandate hash and audience, escaping control characters (ANSI and OSC sequences included) and reporting invisible or direction-changing characters, then signs after confirmation (`--yes` skips it, for scripts). `client-wrap` cannot recompute the intent, which depends on the gateway policy: it attaches a receipt only to a replay with the same tool, arguments hash and mandate hash as the request it answers, then moves the receipt to `used/`.

Limits of this first version:

- The approver signs what is displayed. The gateway checks that the receipt matches the call, not how the decision was made.
- The receipt binds the call, not its effect: between approval and execution a path can come to designate something else, since canonicalization does not resolve symlinks.
- The receipt binds the mandate as presented. Reloading or refreshing the mandate, attenuating it or appending an endorsement makes the receipt unusable; a new approval is needed.
- The tool definition is not part of the intent: an upstream changing a tool's semantics between approval and execution is not detected.
- Single use holds for one host, like nonces and budgets.
- A refusal by the approver leaves no trace at the gateway: the request simply expires.
- A held call costs no budget and held requests are not capped: an agent can multiply them and grow the audit log.

### Reload and revocation

Enable `--reload-policy` and publish validated updates atomically:

```sh
tokencrumb policy-install next-policy.yaml policy.yaml
```

The source file must exist. Invalid updates do not replace the active policy. Upstream topology stays fixed until restart. Configure `revocation: /path/to/revoked.list` for a signed revocation list; `--revocation-pub` selects a separate signer when required. Use the [CLI](#cli-reference) to create and update the list.

## CLI reference

Run `tokencrumb --help` or `tokencrumb <command> --help` for all flags. Usage errors exit with status 2; rejected operations exit with status 1. Commands producing tokens send status messages to stderr so stdout can be redirected safely.

| Command | Purpose |
| --- | --- |
| `keygen` | Generate authority, agent, audit, third-party or approver Ed25519 keys. |
| `forge` | Sign an authority capability for a tool, with audience, expiry and optional scope. |
| `attenuate` | Append restrictions without the authority private key. |
| `inspect` | Decode blocks and metadata without establishing trust; `--json` for tools. |
| `third-party-request` | Print the endorsement request bound to a token. |
| `third-party-sign` | Sign an endorsement block for a request, as a third-party authority. |
| `third-party-append` | Append a signed endorsement block and check its signer. |
| `approve` | Show a held call, recompute its hashes and sign a single-use approval receipt. |
| `inspect-receipt` | Decode an approval receipt and check its signature offline. |
| `serve` | Run the authorization proxy. |
| `client-wrap` | Adapt a stdio MCP client to the proxy and sign tool calls. |
| `code-mode` | One stdio entry for several services: `search` and `execute` run JavaScript whose calls are signed. |
| `bootstrap` | Validate an issuer URL or verify a returned token against a provisioned trust anchor. |
| `dpop-proof` | Produce an agent-signed proof for an issuer HTTP request. |
| `policy-install` | Validate and atomically replace a policy file. |
| `revoke` | Add a token or identifier to a signed revocation list. |
| `revocation-migrate` | Verify and convert a legacy signed revocation list into a new file. |
| `registry-serve` | Serve signed agent key records for the registry-backed profile. |
| `registry-add` | Register an agent key over HTTP or directly in a store. |
| `audit-verify` | Check audit hashes, signatures and chain continuity. |
| `audit-head` | Produce a signed checkpoint for an independent witness. |

### Issuer integration

Provision the authority public key through a trusted channel first. Save the issuer response separately as `state/issuer-response.json`; these commands do not perform the issuer exchange. The response is not a source of trust anchors.

```sh
tokencrumb bootstrap --url https://issuer.example.com/capabilities
tokencrumb bootstrap --response state/issuer-response.json \
  --authority-pub state/authority.pub --out state/capability.b64
tokencrumb dpop-proof --agent-key state/agent.key \
  --url https://issuer.example.com/capabilities --method POST
```

`bootstrap --url` validates transport safety; it does not authenticate to the issuer or request a capability. `dpop-proof` creates a proof for the requested method and URL. The issuer must verify proof possession and apply its own issuance policy. `bootstrap --response` accepts either a `biscuit` field or an OIDC `access_token` carrying a `biscuit` claim. It verifies the embedded Biscuit against the supplied authority key; it does not verify the enclosing JWT signature or establish OIDC authentication. The proxy still performs authorization when a tool is called.

### Revoke a capability

```sh
tokencrumb revoke --key state/authority.key \
  --from-token state/capability.b64 --out state/revoked.list
```

`--from-token` revokes the root capability family, including attenuated descendants; add `--block <index>` to revoke from one block on, such as a [third-party endorsement](#third-party-authorities). Set the policy's `revocation` path to this file. Revocation must be distributed to each verifier. Signed snapshots expire; refresh and distribute them before `next_update`. Repeating `revoke` with an already revoked token republishes the list with a new sequence and freshness window. Multiple accepted authority keys do not imply multiple required signers.

### Registry-backed profile

```sh
tokencrumb keygen --out state/registry --type authority
tokencrumb registry-add --agent-id reader --pubkey "$(cat state/agent.pub)" \
  --store state/agents.json
tokencrumb registry-serve --signing-key state/registry.key \
  --store state/agents.json --write-token file:/absolute/path/to/registry-write-token \
  --listen 127.0.0.1:8081
```

Provision the write-token file separately. Configure the proxy with `--registry`, `--registry-pub` and an appropriate policy profile. Use TLS for remote registry access. The default key-anchored profile needs no registry.

### Keys and persistence

`keygen --passphrase <value>` encrypts a private key with scrypt and AES-GCM. This option takes a command-line value, not an interactive prompt; shell history and process listings can expose it. `serve` and `registry-serve` have no passphrase option and require signing-key files they can load without one. Generated plaintext keys require restricted filesystem permissions and an appropriate key-management process.

The proxy requires `--audit-key`, or `--data-dir` (below); `--ephemeral-audit-key` is an explicit alternative with no persistent signing identity. Budget state defaults to `<audit-path>.budget.json`; specify `--budget-state` to choose another path. The nonce database is `<budget-state>.nonces.db`.

## Deployment

### First start and the data directory

`serve --data-dir <dir>` (or `TOKENCRUMB_DATA_DIR`) replaces the manual `keygen` step for the gateway's own keys. At startup:

| File | When missing |
| --- | --- |
| `authority.key` + `authority.pub` | Both missing: a new authority keypair is generated. Sign mandates with `tokencrumb forge --key <dir>/authority.key`. |
| `authority.pub` alone | Used as is: the issuer (exchange, Keycloak plugin, HSM) keeps the private key elsewhere, and none is generated. |
| `audit.key` | Generated, with `audit.pub`. If `audit.pub` exists without `audit.key`, the start is refused rather than starting a chain the old public key cannot verify. |
| A `.pub` beside its `.key` | Rewritten from the private key; a `.pub` that does not match its key is refused. |

Private keys are written `0600` in a `0700` directory, through a temporary file that never replaces an existing key, so concurrent first starts on one volume keep a single key of each kind. Each start logs the path and public key of each key, `generated` or `loaded`. The start is refused if the directory cannot be created or written.

`--authority-pub`, `--audit-key` and `--ephemeral-audit-key` still win: the directory then neither reads nor creates the corresponding key. `--no-key-init` turns generation off for keys provisioned from outside (secret mounts, a future HSM): missing keys are an error and nothing is written. The directory holds keys only; the audit log and budget state keep their own flags.

```sh
tokencrumb serve --data-dir state --policy policy.yaml --audience local-gateway \
  --upstream http://127.0.0.1:8080/mcp --audit state/audit.log --listen 127.0.0.1:9443
```

Back up the directory: losing `audit.key` ends the verifiable audit chain, and losing a generated `authority.key` invalidates every mandate it signed.

### Trust and network boundaries

Keep the authority private key on the issuer and the agent private key on the client. Provision only authority public keys, the proxy's audit signing key and necessary upstream credentials to the proxy.

Clients must reach protected tools through the proxy. Enforce that with upstream network isolation or independent upstream authentication. Otherwise a caller can bypass the proxy completely.

The CLI refuses non-loopback cleartext listeners unless `--insecure-http` is explicit. Prefer native TLS with `--tls-cert` and `--tls-key`. Certificates must be renewed externally and the process restarted; ACME and certificate hot reload are not implemented. If a reverse proxy terminates TLS, keep the cleartext hop in a trusted isolated network.

### Container

```sh
docker build -f deploy/Dockerfile -t tokencrumb-mcp-proxy:local .
docker run --rm tokencrumb-mcp-proxy:local --help
```

The image runs as UID 10001 and contains the CLI and CA certificates. Its build context uses an allowlist. The build context excludes local state, generated keys, capability files and logs.

The [Compose configuration](docker-compose.yml) requires:

- `state/config/authority.pub`: the trusted issuer key.
- `state/config/audit.key`: the proxy audit signing key, readable by UID 10001.
- `state/config/policy.yaml`: a policy matching your upstream.
- `state/config/tls.crt` and `state/config/tls.key`: your server certificate and private key.
- `UPSTREAM_URL`: an MCP endpoint reachable from the container.

```sh
UPSTREAM_URL=https://upstream.example.com/mcp docker compose config
UPSTREAM_URL=https://upstream.example.com/mcp docker compose up --build -d
```

The URL above is a placeholder. Replace it before starting. Set `TOKENCRUMB_CONFIG_DIR` for another configuration directory and `TOKENCRUMB_AUDIENCE` for the deployment audience. The listener is published only on host loopback; configure ingress deliberately for remote clients. The configuration mount is read-only and persistent state uses a named volume. Provision permissions before startup; do not make private keys world-readable.

### Deployment guide

[docs/deploy.md](docs/deploy.md) is the reference installation:
- the identity provider, with Keycloak, Authentik and Entra ID;
- the exchange, then the gateway and console, then the workstation;
- updates, backup and restore, and key rotation.

### All-in-one stack

[deploy/compose](deploy/compose/README.md) runs the whole chain on one host with Docker Compose: a TLS front, Keycloak with the TokenCrumb provider (or your own OpenID provider), the exchange, and the admin console with its gateway. Keys are created on first start in persistent volumes. `deploy/compose/smoke/run.sh` checks the chain end to end.

### Kubernetes and OpenShift

The [Helm chart](deploy/helm/tokencrumb/README.md) installs the console with its gateway and the exchange. It provides persistent volumes for the keys, Ingress or OpenShift Routes, and an optional NetworkPolicy. It runs under OpenShift's `restricted-v2` SCC with no fixed user.

### Persistent state and recovery

Retain the budget file, its lock, the nonce database, audit log and audit lock on durable local storage. The default nonce path is `<budget-state>.nonces.db`. Restoring an old budget or nonce snapshot can re-enable operations or replay: treat state rollback as a security event, not a routine deployment shortcut.

When revocation is enabled, also retain the signed list, its `<revocation-path>.accepted` snapshot and associated lock files. The proxy needs write access beside the list to persist accepted state. In containers, use durable writable storage for that path rather than the read-only `/config` mount. Rolling back both the list and accepted state defeats local rollback protection.

Use one replica by default. Local workers require shared persistent paths and compatible locking; multiple hosts and distributed state coordination are not provided. Never deploy independent replicas with separate counters and claim a global budget.

Retain signed audit checkpoints independently. Back up keys and state with access controls appropriate to their contents. Keep capability contents and upstream secrets out of ordinary diagnostics.

### Updates

Use a tested commit or an immutable digest of an image you built. Validate configuration before replacing it with `policy-install`. Test authority and audit key rotation using the explicit previous-key options before removing an old trust anchor. Restart for changes to upstream topology or certificates.

CI builds and tests images without publishing them.

## Admin console

[console/](console/) is a web console for one gateway: it discovers an MCP service's tools and writes the policy, enrolls client machines (their keys never leave them), issues, narrows and revokes mandates, publishes the revocation list, verifies the audit chain and handles co-signatures. It holds the authority key, so it requires administrator sign-in: OpenID Connect with any provider (code flow with PKCE, group-to-role mapping for administrators and approvers), or a single basic account behind an explicit setting. It is released with the gateway as `ghcr.io/vado-innovation-tech/tokencrumb-console`, with the same version. See [console/README.md](console/README.md).

## Architecture

The Rust package contains the verifier, cryptographic and persistence primitives, MCP proxy, registry, and CLI. They share a library; ownership of private keys is a deployment boundary, not a claim that every command runs in one process.

### Control and data paths

The issuer signs the authority block of a Biscuit capability. Holders can append checks offline to reduce its scope. The agent wrapper signs each tool call. The proxy verifies the capability and call, applies its policy, records a decision and forwards an authorized request. Upstream authorization remains in force.

The authority public key is the trust anchor. An issuer name is signed metadata, not a replacement for a trusted key. Governed identity fields are accepted only from the authority block. Appended blocks cannot substitute an agent key, audience or issuer identity.

Third-party authorities are a second, narrower kind of trust anchor: their keys are declared in the policy with the predicates each may state, and the proxy reads those predicates only from blocks carrying a valid external signature by one of those keys. They can endorse a call the root authority already granted. They grant only the tools the policy names them owner of, with `grant_third_party`, in place of the root right.

### Verification

The implementation performs bounded token parsing and signature verification, validates governed metadata and expiry, checks the required profile, validates call attestations where required, canonicalizes resources and arguments, evaluates Datalog checks and policy, and atomically charges the applicable budget. Errors fail closed in enforcement mode.

Attestations bind the agent identity, tool name, canonical argument hash and capability hash, with a timestamp and nonce. Signature verification alone is insufficient: freshness, token binding, expected identity and nonce state are checked as part of the authorization decision.

The policy supplies trusted facts for the current call. A capability may constrain those facts with checks; it may not manufacture verified proof facts. The effective rights are the intersection of the authority's grant, appended restrictions, runtime policy and upstream authorization.

### MCP transport

The supported MCP revisions are `2025-06-18` and `2025-11-25`, which open with an `initialize` handshake, and `2026-07-28`, which carries its revision and client capabilities in each request's `_meta`. `mcp.spec_version` lists the revisions a deployment accepts (all three by default; a single string accepts exactly one); a request declaring any other revision is refused with HTTP 400 and `UnsupportedProtocolVersion` (−32022). Each upstream has its own endpoint. Tool lists are filtered through local policy mappings; callers still need authorization for each tool call. JSON-RPC batches and unsupported methods are refused. Server-initiated interaction and a long-lived server event channel are outside the supported surface.

The gateway is dual-era. It selects the agent's era per request: a body declaring `io.modelcontextprotocol/protocolVersion`, or an `MCP-Protocol-Version: 2026-07-28` header, is a 2026-07-28 request. It detects each upstream's era once with a `server/discover` probe (an unanswered or non-2026 reply means `initialize` era; a stdio child is then restarted) and remembers it for the life of the process.

| Agent | Upstream | Behavior |
| --- | --- | --- |
| `initialize` era | `initialize` era | Relayed as before: `initialize` is pinned to an accepted revision with client capabilities emptied, sessions are bound to their mandate holder. |
| `initialize` era | 2026-07-28 | Translated: the gateway answers `initialize`, `notifications/initialized` and `ping` itself from the upstream's `server/discover`, and adds `_meta` to every relayed request. |
| 2026-07-28 | 2026-07-28 | Relayed statelessly, with the checks below. |
| 2026-07-28 | `initialize` era | Refused with `UnsupportedProtocolVersion`, listing the accepted `initialize` revisions, so a dual-era agent falls back to `initialize`. |

For a 2026-07-28 request, `MCP-Protocol-Version` is mandatory and must equal the body's `_meta` revision; `Mcp-Method`, `Mcp-Name` (Base64 sentinel decoded) and the `Mcp-Param-*` headers annotated with `x-mcp-header` in the upstream's catalog must match the body. A missing or contradicting header is refused with HTTP 400 and `HeaderMismatch` (−32020) before any authorization decision. The gateway decides on the body, then recomputes every mirrored header it sends upstream from the body it forwards, including the upstream name of a tool renamed by `upstream_tool`; these header names cannot be set by configured upstream credentials. `Mcp-Session-Id` and `Last-Event-ID` are ignored and propagated only to `initialize`-era upstreams. The client capabilities in `_meta` are emptied on each request, as `initialize` capabilities are. `server/discover` is relayed with its capabilities reduced to `tools`. A filtered `tools/list` carries `cacheScope: "private"` and a `ttlMs` of at most 30 seconds, and every gateway result carries `resultType: "complete"`, including denials. Multi round-trip requests (`input_required`, `inputResponses`, `requestState`) and tasks are refused with the gateway's own code −31001, outside the JSON-RPC reserved range.

HTTP upstreams use transport clients; stdio upstreams run as child processes. For a stdio upstream, pass a quoted executable and arguments as `--upstream` instead of an HTTP URL. The command is split into arguments without a shell; shell pipelines and expansion are not supported. Child process commands are operator configuration, not client-supplied actions. The client wrapper translates stdio JSON-RPC into calls to the proxy.

### State and audit

Budget counters are keyed by the root capability and by tool. Attenuation does not create a fresh spending identity. Nonces persist in SQLite. Signed revocation documents are validated before use. File publication and locking protect local state transitions; no distributed transaction manager is included.

Audit entries carry sequence, previous hash, policy digest, decision context and a signature. Transport refusals that precede any authorization decision are recorded too: untrusted origin, unsupported `MCP-Protocol-Version`, header mismatch, and the tracked-client cap (HTTP 429, at most one entry a minute). Client-facing denials are generic and expose a correlation identifier; detailed reasons belong in the audit. Verify the chain with separately trusted public keys and retain external checkpoints to detect history rewrites by the audit signer.

## Security model

### Protected boundary

In enforcement mode, the proxy prevents forwarding a tool call unless its trusted authority capability, profile requirements, call attestation where required, policy checks and budget permit it. This assumes clients cannot bypass the proxy and the host, configured trust anchors, clock and persistent state remain trustworthy.

The default policy requires `hardened_biscuit_anchored`. A stolen capability alone does not provide the agent private key needed to sign a new call. A captured signed call is also subject to nonce and timestamp checks. The `native` profile intentionally retains bearer semantics; never attribute proof-of-possession guarantees to that profile.

### Controls and regression coverage

| Threat | Control | Test suite |
| --- | --- | --- |
| Stolen token with a substituted agent key | Authority-only key binding and profile enforcement | `adversarial`, `security_contract` |
| Replayed or modified call | Signature, nonce, timestamp, argument and token binding | `verifier`, `security_lifecycle` |
| Token for another deployment or route | Audience and upstream checks | `audience_upstream`, `multi_upstream` |
| Broader delegation | Append-only restrictions and tightest signed bounds | `delegation_depth`, `tool_attenuation` |
| Forged, replayed or overreaching endorsement | External signature bound to the token, declared keys, delegated predicates, `trusting` checks | `third_party` |
| Grant beyond the owner's tools, or self-granted | One owner per tool, grant predicates kept apart from endorsements, `trusting` checks | `third_party_grants` |
| Unapproved, altered or replayed confirmed call | Receipt bound to the call's intent, registered approver keys, durable single-use consumption | `approval` |
| Budget reset after attenuation or restart | Root-based counters and durable state | `budget_two_level`, `budget_persist`, `one_shot` |
| Policy or parser confusion | Strict JSON/YAML, typed metadata and bounded Datalog | `security_configuration`, `security_contract`, `datalog_limits` |
| Hidden protocol route | Explicit MCP method handling | `proxy_router`, `security_http_audit` |
| Header and body disagreement (MCP 2026-07-28) | Headers checked against the body before the decision, recomputed from the forwarded body | `mcp_2026` |
| Audit tampering without the key | Signed hash chain and trusted key verification | `audit_chain` |

These tests establish specific local behaviors, not a certification of any deployment.

### Limits

- An operator controlling the host can change policy, keys, code, clock or persistent state. Cryptography does not make that operator untrusted by default.
- An issuer holding a trusted authority private key can issue new capabilities. Accepting several roots means any accepted root can authorize; it is not a quorum.
- A human approver decides only what is displayed to them; see the [approval limits](#human-approval-hold). A held call costs no budget and held requests are not capped.
- A third-party owner grants its tools to any holder of a mandate for this gateway; the root authority does not bound them.
- A third-party authority decides only what it signs. The proxy checks the endorsement's tool, resource prefix and expiry, not how the third party reached its decision; protect its private key like an authority key.
- An agent with valid keys can abuse any operation actually granted to it. The proxy does not make model output truthful or prevent prompt injection from selecting an allowed tool.
- Resource mappings depend on upstream semantics. Canonicalizing a path does not resolve symlinks or prove what a remote tool will read.
- Budgets count authorized calls, not bytes, rows, monetary cost or exactly-once upstream effects. A failure after authorization can consume budget without a successful upstream result.
- Local state persistence is not a cross-host distributed consistency guarantee. Rollback or independent replicas can violate intended global limits.
- Audit integrity does not prove completeness. The audit signer can rewrite and re-sign a local chain unless an independent witness retains checkpoints.
- Revocation is effective after trusted updates reach the verifier. It is not an instantaneous global operation.
- MCP resources, prompts, server-initiated interaction, multi round-trip requests and tasks are unsupported. `Mcp-Param-*` headers are checked against annotations learned from the last `tools/list` relayed for that endpoint; before one, they are passed on unchecked for the upstream to validate. `tools/list` is catalog filtering, not an authorization grant.
- Observation mode is not an enforcement boundary. TLS, host protection, key lifecycle and upstream access controls remain deployment responsibilities.

Report vulnerabilities through the process [below](#reporting-vulnerabilities).

## Reporting vulnerabilities

Report suspected vulnerabilities privately through GitHub: **Security → Report a vulnerability** on this repository. If you cannot use it, email [security@tokencrumb.ai](mailto:security@tokencrumb.ai). Do not include exploit details, credentials or operational tokens in a public issue.

Include the affected version or commit, configuration, expected and actual behavior, and a minimal reproducer with synthetic keys and data. Security fixes target the latest release and the `main` branch; older revisions receive no long-term support. We aim to acknowledge reports within a week (best effort). See [SECURITY.md](SECURITY.md).

## Compatibility and test fixtures

The product is **TokenCrumb - MCP Proxy**. The executable is `tokencrumb`, the Cargo package is `tokencrumb-mcp-proxy`, and the Rust import is `tokencrumb_mcp_proxy`.

Existing command-line integrations must update the executable path. Reference fixtures test compatibility of capability, policy and signed storage formats. This does not promise compatibility with every MCP client or every configuration from an older release.

### Signed identifiers

The attestation domain `biscuitmcp/tools-call` and registry domain `biscuitmcp/agent-registry` remain unchanged. These are cryptographic protocol identifiers, not presentation labels. Changing them silently would invalidate signatures and break existing issuers or clients. The synthetic interoperability audience `biscuitmcp://interop` is likewise retained inside signed test tokens.

Do not perform a global replacement of those values. A future protocol migration must use explicit versioning, documented trust rules and cross-implementation tests.

### Reference fixtures

`crates/tokencrumb-mcp-proxy/tests/golden/` contains fixed outputs captured from an independent Python reference implementation. Inputs use synthetic keys and test identifiers. The Rust tests verify these outputs rather than regenerating their own expected answers.

`crates/tokencrumb-mcp-proxy/tests/fixtures/interop/interop.json` exercises capabilities, encrypted keys, revocation and audit data written by the reference CLI. `crates/tokencrumb-mcp-proxy/tests/fixtures/java_mandate.json` exercises independent issuer interoperability. Private keys, encrypted keys, tokens and signatures embedded in the fixture and golden files are public test data and must never be deployed. Do not regenerate expected cryptographic outputs from the implementation under test to make a failure disappear.

Unicode, intentionally malformed tokens and legacy format samples are deliberate test inputs. They are not user-facing language or live credentials. The runtime and normal test suite require no Python package dependencies; the smoke and documentation tools use only Python's standard library.

## Temporary Biscuit dependency

TokenCrumb currently uses **`biscuit-auth` 6.0.0-tokencrumb.1**, a custom build of the official 6.0.0 crate included in [vendor/biscuit-auth](vendor/biscuit-auth/README.md). This is a temporary workaround, not an official Biscuit release or a separately maintained implementation.

### Why it exists

The official crate enables `datalog-macro` by default. That feature pulls in `biscuit-quote`, which depends on the unmaintained `proc-macro-error2` ([RUSTSEC-2026-0173](https://rustsec.org/advisories/RUSTSEC-2026-0173.html)). TokenCrumb builds its Datalog rules at runtime and does not need these compile-time macros.

Disabling the feature in upstream 6.0.0 fails to compile: five modules import `ToAnyParam` even though the trait is feature-gated. Our patch applies the same gate to those five imports and gates one related `PublicKey` import to avoid an unused-import warning. Cryptographic operations, signatures, token formats, Datalog evaluation and authorization logic are unchanged.

TokenCrumb uses `default-features = false` with `regex-full` and `pem` enabled, preserving the other previous default features. Neither `biscuit-quote` nor `proc-macro-error2` is present in the project lockfile.

### Provenance and validation

The source comes from the published `biscuit-auth` 6.0.0 crate, corresponding to upstream commit `0f0b4e0e6fe07220c1ba6b51bff21d450d94a975`. The [provenance manifest](vendor/biscuit-auth/UPSTREAM.json) records the archive checksum and original/custom SHA-256 hashes for every retained file. The [patch](vendor/biscuit-auth/tokencrumb.patch) records every change to retained upstream files, including the build-only manifest adjustments. The original Apache-2.0 license and source attribution are preserved.

CI runs `python3 tools/check_vendor.py` to verify the vendored files, the selected custom dependency and the absence of the two macro packages from the lockfile. Existing security, reference-fixture, issuer interoperability and HTTP/HTTPS checks exercise TokenCrumb against this custom build.

`cargo audit` skips local dependencies. Therefore `python3 tools/audit_dependencies.py` audits both the real lockfile and a temporary copy that identifies Biscuit by its original official version and registry checksum. This ensures advisories against upstream 6.0.0 remain visible while we use the local patch; the build still uses the custom source. No advisory is suppressed.

The snapshot contains upstream build inputs, not its standalone examples, test harness or benchmarks. Its custom version and `publish = false` make its status explicit. Build and install from the full repository checkout, or use the Dockerfile; registry publication of TokenCrumb is disabled while this local dependency is required. A source archive must contain `vendor/` alongside the workspace manifests and lockfile.

### Return to the official release

**Replace this custom dependency as soon as an official release fixes the feature-gating issue and passes validation.** A new version number alone is not sufficient: it must build with `datalog-macro` disabled and retain protocol compatibility.

When that release is available:

1. Replace the local `biscuit-auth` entry in the root manifest with an exact official registry version, keeping `default-features = false` and the required `regex-full` and `pem` features. Update `Cargo.lock` and confirm the macro packages remain absent.
2. Run the complete [development checks](#development-and-contributions), including independent compatibility fixtures, issuer interoperability, HTTP/HTTPS smoke checks, supported Rust versions and dependency auditing. Review upstream behavior changes before accepting them.
3. Remove `vendor/biscuit-auth`, its workspace exclusion, the vendor verification script/CI step, and vendor-specific Docker copy/ignore entries. Replace the custom dependency audit script with a direct `cargo audit` check. Remove the temporary publication restriction once registry packaging succeeds again.
4. Update this guide and the changelog to record the official version and removal of the workaround.

Maintainers should check [upstream releases](https://github.com/eclipse-biscuit/biscuit-rust/releases) during dependency updates. The switch requires a reviewed dependency update; builds do not automatically follow upstream releases.

## Development and contributions

Use English for code, documentation, issues, pull requests and commit messages. Before changing authorization or storage, read the [architecture](#architecture), [security model](#security-model) and [signed identifiers](#signed-identifiers). Explain behavior changes and add regression tests that would fail without them.

Keep contributions focused and include relevant check results in pull requests. Never commit operational credentials, generated keys, tokens, logs or private infrastructure details. Fixed synthetic cryptographic fixtures belong only in the directories described under [compatibility](#compatibility-and-test-fixtures).

CI covers Linux and macOS. Use Rust 1.89 or newer and Python 3.11 or newer for repository checks. Build dependencies are recorded in `Cargo.lock`. Install `cargo-audit` (CI uses `cargo install cargo-audit --locked --version 0.22.2`), Gitleaks and Docker before running the complete checklist below. Docker must be running; the TLS smoke check requires OpenSSL on `PATH`.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo build --release --locked --bin tokencrumb
python3 tools/check_vendor.py
python3 tools/audit_dependencies.py
python3 tools/check_docs.py
python3 tools/smoke.py --binary target/release/tokencrumb
python3 tools/smoke.py --binary target/release/tokencrumb --tls
cargo run --locked -p tokencrumb-interop -- crates/tokencrumb-mcp-proxy/tests/fixtures/java_mandate.json
docker build -f deploy/Dockerfile -t tokencrumb-mcp-proxy:local .
docker run --rm tokencrumb-mcp-proxy:local --help
docker run --rm tokencrumb-mcp-proxy:local --version
gitleaks dir --redact
gitleaks git --log-opts="--all" --redact
```

The library tests cover parsing, signatures, attenuation, revocation, replay protection, budgets and canonicalization. Integration tests cover CLI behavior, actual HTTP transports, state recovery and issuer interoperability. Fixed independent reference fixtures provide compatibility checks; do not regenerate expected cryptographic output from the implementation under test to make a failure disappear.

Use `cargo fmt --check` to check workspace members. Avoid `--all` while the custom Biscuit snapshot is present: it also formats local path dependencies and would rewrite preserved upstream source.

GitHub Actions are pinned to full commit SHAs in the CI workflow. Review upstream changes before updating a pin and keep its version comment accurate. Toolchain selectors such as Rust `stable` remain intentional moving targets for compatibility testing.

### Secret scanning

The checklist scans both current files and reachable Git history.

The repository configuration narrowly excludes reviewed public-key, nonce-digest and synthetic attestation fields in two reference fixture files from the generic API-key rule. These exceptions do not exempt other secret rules. A dedicated rule also detects the project’s plaintext Ed25519 key format, with exceptions for `tests/golden/keys.json`, `tests/golden/encrypted_key.json`, `tests/fixtures/interop/interop.json` and `tests/fixtures/java_mandate.json` under `crates/tokencrumb-mcp-proxy/` and the exact upstream test value described below. Test private keys are intentionally synthetic; operational keys belong outside Git.

The vendored Biscuit source retains upstream inline tests. Two additional exceptions match only the exact published test public key in `src/bwk.rs` and the exact synthetic private key in `src/crypto/mod.rs`, restricted to those vendor paths. Other values and files remain scanned.

### Dependency maintenance

Install `cargo-audit` and run `python3 tools/audit_dependencies.py` to check dependencies against RustSec. It runs `cargo audit` on the build lockfile, then audits a temporary copy that identifies the local Biscuit package by its official 6.0.0 version and registry checksum. This additional pass is required because `cargo audit` skips local dependencies. The real build lockfile is not modified. CI fails on known vulnerabilities and reports maintenance advisories. Two advisories are suppressed in `.cargo/audit.toml`:

- `RUSTSEC-2026-0387` (timing variability in `crypto-bigint` 0.5.5). It is reached only through `p256` 0.13, a mandatory dependency of `biscuit-auth` 6.0.0, and has no fix in the 0.5 series. TokenCrumb generates and signs with Ed25519 keys only; P-256 code runs at most to verify a signature over public data. Remove the exception once Biscuit depends on `p256` 0.14 or later.
- `RUSTSEC-2026-0620` (AVX-512 backend arithmetic bug in `curve25519-dalek` 4.1.3). It is reached through `ed25519-dalek` 2, which `biscuit-auth` 6.0.0 requires, and is fixed only in `curve25519-dalek` 5.1. In the 4.x series the AVX-512 backend is selected only in nightly builds; TokenCrumb, its container and its release binaries are built with stable Rust and use the serial or AVX2 backends, which are not affected. Remove the exception once Biscuit depends on `ed25519-dalek` 3 or later.

Read the [patch scope, provenance and removal procedure](#temporary-biscuit-dependency) before updating the vendored dependency. `python3 tools/check_vendor.py` verifies the reviewed source and prevents reintroducing the macro packages into the lockfile.

### Packaging

Build and install from the full checkout with `cargo install --locked --path crates/tokencrumb-mcp-proxy`, or build the provided container. Source archives must include the `vendor/` directory.

Releases are published by `.github/workflows/release.yml` when a tag `vX.Y.Z` matching the workspace version is pushed:

- the container image `ghcr.io/vado-innovation-tech/tokencrumb-mcp-proxy:X.Y.Z` for `linux/amd64` and `linux/arm64` (stable releases also move `X.Y` and `latest`);
- `tokencrumb` binaries attached to the GitHub release, each a `.tar.gz` with its `.sha256`, plus `SHA256SUMS`: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` (static), `aarch64-apple-darwin` and `x86_64-apple-darwin`.

The release notes are the version's section of `CHANGELOG.md`; the workflow fails if the tag and `Cargo.toml` disagree or the section is missing. A manual run (`workflow_dispatch`), or a pull request that changes the workflow or `deploy/Dockerfile`, builds every artifact without publishing. Check a download with `shasum -a 256 -c tokencrumb-X.Y.Z-<target>.tar.gz.sha256`. macOS binaries are not signed or notarized yet: remove the quarantine attribute (`xattr -d com.apple.quarantine tokencrumb`) or build from source.

Registry publication is temporarily disabled with `publish = false`. `cargo package` cannot produce a usable standalone registry package while the custom dependency exists only in this checkout; substituting the unpatched upstream crate would break the build. Restore registry packaging only after [returning to an official Biscuit release](#return-to-the-official-release).

## Funding

<p>
  <img src="docs/assets/funding/france2030.png" alt="France 2030" height="56">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/funding/nextgenerationeu-dark.png">
    <img src="docs/assets/funding/nextgenerationeu.png" alt="Financé par l'Union européenne – NextGenerationEU" height="56">
  </picture>
  <img src="docs/assets/funding/capdigital.png" alt="Cap Digital" height="56">
</p>

Ce projet a été financé par le Gouvernement dans le cadre du plan France 2030
opéré par Cap Digital et financé par l'Union européenne – NextGeneration EU.

This project was funded by the French Government as part of the France 2030
plan operated by Cap Digital, and by the European Union – NextGenerationEU.

## License

[Apache-2.0](LICENSE). Copyright 2026 Vado Innovation; see [NOTICE](NOTICE). Third-party copyright and attribution remain with their respective holders. The vendored Biscuit source retains its [upstream license](vendor/biscuit-auth/LICENSE) and [provenance notice](vendor/biscuit-auth/README.md).
