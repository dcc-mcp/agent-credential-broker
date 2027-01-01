# Threat Model (Phase 1 Baseline)

This document defines the initial trust boundaries, assets, threats, mitigations, and explicit limitations for `agent-credential-broker`. It governs Phase 1 (synthetic contract) and sets the entry gate for Phase 2 (real OS-backed credential storage and authorized integrations).

## Assets

1. **Stored credential values** (synthetic dummy bytes in Phase 1; real tokens/keys only in approved Phase 2+).
2. **Authorization grants** binding `(tenant_id, session_id, account_id, target_id, purpose_id, action, credential_ref, expires_at)`.
3. **Audit/outcome receipts** proving whether an action was approved, denied, expired, revoked, cancelled, unsupported, or failed without leaking secret values.
4. **Opaque credential references** (`CredentialRef`) passed outside the trusted boundary.

## Trust Boundaries

- **Untrusted / Caller Zone**: Agent prompts, model context, tool outputs, memory stores, telemetry pipelines, logs, recordings, and consumer code holding only opaque `CredentialRef`s and `GrantId`s.
- **Trusted Broker Boundary**: Inside `Broker::execute`, grant admission checks, internal provider secret lookup, and action execution occur without returning secret material to the caller.
- **External / Host Boundary (future Phase 2)**: OS credential/keychain service, user-controlled unlock/approval UI, and isolated process/account boundary.

### Explicit Honesty Statement on Process Isolation

> **An unlocked, unrestricted process running under the same OS user is NOT a security boundary.**

If an agent can execute arbitrary shell commands, inspect process memory, or read the same user's unlocked vault files directly, an in-process Rust library cannot prevent secret theft. Real protection in Phase 2 requires OS-level isolation (separate service account/process, OS keychain ACLs, constrained sandbox, or hardware-backed passkey/approval prompts) and must be independently reviewed before claiming protection.

## Threat Analysis (STRIDE Summary)

| Category | Threat | Phase 1 Mitigation | Phase 2 Requirement |
| --- | --- | --- | --- |
| **Spoofing** | Caller passes raw token or spoofed `env:` reference as `CredentialRef`. | `CredentialRef::new` enforces allowlisted opaque prefixes (`vault:`, `ref:`, `broker:`) and rejects known raw token prefixes, `Bearer`/`Basic`, and JWT-shaped strings. | Authenticate caller identity via OS IPC peer credentials / signed capability tokens. |
| **Tampering** | Expired or revoked grant is re-used or reactivated via refresh/restart. | Status transitions are monotonic (`Revoked` / `Cancelled` cannot return to `Active`). `now >= expires_at` fails closed. Restart clears ephemeral grants. | Persist revocation tombstones with authenticated integrity checks in OS-protected storage. |
| **Repudiation** | Disputed or silent credential use without traceable outcome. | Accepted `grant` / `revoke` / `cancel_session` transitions, broker restarts, and every `execute` attempt append a non-secret `AuditRecord` containing IDs, timestamp, action, and outcome status; rejected admission requests are not audited. | Tamper-evident audit sink protected outside agent write access. |
| **Information Disclosure** | Dummy/real secret leaks via return value, `Debug`/`Display`, error text, logs, memory, or telemetry. | No plaintext retrieval API exists. `SecretBuffer`'s `Debug` implementation always emits `[REDACTED]`. `SanitizedError` scrubs tokens via `redact_sensitive`. Contract tests scan all outputs for dummy secrets. | Memory zeroization (`zeroize`), structured log allowlists, OS crash-dump controls, and dependency advisory audit (`cargo audit` / `cargo deny`). |
| **Elevation of Privilege** | Cross-tenant, cross-session, wrong-account, wrong-target, or wrong-purpose reuse. | `Grant` checks exact match on `tenant_id`, `session_id`, `account_id`, `target_id`, `purpose_id`, and `action`; metadata lookup and revocation require matching `tenant_id`. | Enforce separate OS principals or container/VM boundaries per tenant/trust level. |
| **Denial of Service / Fallback Abuse** | Failed lookup falls back to ambient `env` vars or CLI tokens (e.g., `gh`), bypassing revocation. | Explicit fail-closed semantics; no env, disk, keyring, or CLI access anywhere in the crate. | Rate limits, bounded grant counts, explicit timeout/cancellation semantics without silent fallback. |

## Explicit Unsupported Operations

The following operations are permanently out of scope and must be rejected if requested:

- Plaintext secret export or agent-facing credential retrieval.
- Arbitrary shell/command execution with injected secrets.
- Browser cookie, localStorage, or session extraction.
- Forwarding credentials to arbitrary user/model-supplied destinations.
- Silent fallback across accounts, sessions, providers, or ambient CLI logins.

## Supported Platforms and Limitations

- **Phase 1**: Pure Rust (`edition = "2021"`, `rust-version = "1.88"`, zero unsafe code, zero runtime dependencies). Verified in CI on Linux (`ubuntu-latest`) and Windows (`windows-latest`); macOS lane is opt-in via `ci:macos` label or `workflow_dispatch`.
- **Phase 2 platform claims**: Must pass native OS-backend tests on each claimed OS (Linux/Windows/macOS) before declaring support.
- **No absolute non-leakage claim**: Threat model reduces risk within defined boundaries; it does not claim immunity to a compromised host OS, kernel, or unrestricted same-user code execution.

## Exit Gate from Phase 1 to Phase 2

1. Independent security review approves this threat model and OS isolation design.
2. Dependency license and security advisory checks (`cargo deny` / `cargo audit`) are enabled once external dependencies are introduced.
3. Scoped human approval authorizes any real OS credential store or official OAuth/app integration.
4. Two independent consumers pass the published contract suite before any release tag or crate publication.
