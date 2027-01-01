# Architecture and Ecosystem Boundaries

`agent-credential-broker` is a standalone, local-first capability for **authorization-scoped credential use** by human-authorized agent applications. It is designed to work without CueMesh, Desktop, or any specific agent runtime.

## Ownership Matrix

| Repository / Component | Responsibility | Explicitly Does Not Own |
| --- | --- | --- |
| `agent-credential-broker` (this repo) | Opaque `CredentialRef` validation, purpose/account/target/session-bound grants, monotonic revocation, non-secret `OutcomeReceipt`, sanitized error boundary, and (later phases) OS-backed vault and audited provider adapters. | Agent loops, task schedulers, connector catalogs, product policy, approval UI, plaintext export, arbitrary command secret injection. |
| `cuemesh` | Runtime orchestration, task authorization, `HarnessKernel::verify_provider_binding`, `DeploymentContract`, `cuemesh.connector-provider.v1` wire contract, receipt persistence (`connector_receipts`), and event deduplication. | Standalone cross-product credential broker SDK. |
| `agent-connectors` | Provider-neutral app connector manifests, typed capability discovery, account-scoped event handling, and adapter implementations (GitHub, Outlook, Gmail, custom MCP/Skill/CLI). | Credential vault storage, authorization broker, scheduler, approval UI. |
| `personal-agent` | Product-level policy (goals, memory provenance, preferences, proactive follow-up rules). | Raw credential handling, token store, second scheduler. |
| `dcc-mcp-desktop` / `dcc-skydive` | Human-facing unlock, consent, approval, and revocation UI. | Credential storage internals, broker policy bypass. |

## Non-Duplication Verification

Prior to bootstrapping this crate, existing ecosystem implementations were audited:

- **`cuemesh` `crates/cuemesh-core/src/connector_contract.rs` (`cuemesh.connector-provider.v1`)**: Accepts only opaque `credentialRef` strings (`vault:...`, `env:...`, `ref:...`) and explicitly rejects raw secret keys/prefixes. It does not implement an OS-backed vault, grant store, or credential-use broker.
- **`cuemesh` `crates/cuemesh-server/src/personal/vault.rs`**: Implements an in-process AES-256-CBC + HMAC-SHA256 helper backed by an environment variable or `_vault.key` file for CueMesh Personal Agent's own channel tokens. It is not a standalone, reusable, purpose/account/target-bound authorization broker with portable SDKs or session/tenant isolation. Any future migration from `personal::vault` to this broker is a **separate, independently reviewed follow-up**.
- **`cuemesh` `crates/cuemesh-server/src/personal/github.rs`**: Contains a `vault -> env -> gh CLI` fallback chain for legacy personal routes. **Neither `agent-credential-broker` nor new `agent-connectors` adapters may reuse that fallback.** Denied/expired/revoked calls must fail closed.
- **`agent-connectors` (`main`)**: Currently synthetic-only with zero runtime dependencies and explicitly delegates credential storage and authorization to the owning host.

## Dependency Direction

```mermaid
flowchart TD
    UI["Approval UI (Desktop / Skydive)"] -->|consent and revoke| Broker["agent-credential-broker"]
    PA["personal-agent (product policy)"] -->|opaque grant ref| CM["cuemesh (orchestration and receipts)"]
    AC["agent-connectors (app adapters)"] -->|scoped invocation| Broker
    CM -->|verify binding and opaque ref| Broker
```

No reverse dependency is permitted from `agent-credential-broker` to `cuemesh`, `agent-connectors`, `personal-agent`, or any UI package.

## Phased Delivery Gates

### Phase 1 (current)
- Standard Rust/VX workspace, shared CI planner (lightweight docs-only path, opt-in macOS), `SECURITY.md`, and threat model.
- Minimal typed authorization contract with `#![forbid(unsafe_code)]`, zero runtime dependencies, `publish = false`, and synthetic-only provider tests.
- Explicit non-secret receipt and error redaction guarantees verified with generated dummy values.

### Phase 2 (gated on isolation design + independent security review)
- Mature, audited OS credential/key service backends (explicit user-controlled unlock and recovery; no invented cryptography).
- Optional authorized OAuth/official connector adapters behind explicit feature flags.
- Two independent consumers verified against the same published contract.
- Separate scoped acceptance for real credentials, cross-surface consumers, and any migration of existing CueMesh token storage.

### Later Follow-Ups
- Stable C ABI, Node.js, and Python SDKs only after the Rust contract stabilizes.
- Optional local service or narrowly scoped MCP interface (never treating MCP itself as a trust boundary).
