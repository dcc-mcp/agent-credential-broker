# Security Policy

## Phase 1 Scope Notice

`agent-credential-broker` is currently a **pre-release (`publish = false`) contract baseline** using **synthetic dummy credentials only**. It does **not** yet store, read, transmit, or inject real user credentials, OAuth tokens, OS keychain entries, or browser sessions.

Do **not** deploy Phase 1 code to protect real secrets.

## Security Invariants

1. **No plaintext retrieval**: No public or agent-facing API returns raw secret material.
2. **Opaque references only**: External envelopes carry opaque `CredentialRef` identifiers (`vault:...`, `ref:...`, `broker:...`), never raw secrets or `env:` references.
3. **Fail-closed authorization**: Every execution requires an active, non-expired, non-revoked, non-cancelled grant matching exact `tenant_id`, `session_id`, `account_id`, `target_id`, `purpose_id`, and `action`.
4. **Monotonic revocation and lock-on-restart**: Revoked grants cannot be re-activated. Simulated restarts clear ephemeral grants and require explicit re-authorization.
5. **No silent fallback**: Denied, expired, or revoked requests never fall back to environment variables, CLI credentials, or another account/session.
6. **Redacted errors and receipts**: `OutcomeReceipt`, `SanitizedError`, `Debug`/`Display` formatting, and audit records exclude secret values.
7. **Explicit isolation honesty**: An unrestricted process running under the same OS user is **not** a security boundary. See [docs/threat-model.md](docs/threat-model.md) for full trust boundaries and platform limitations.

## Unsupported Operations

- General-purpose secret reading or plaintext export.
- Injecting secrets into arbitrary shell commands or child processes.
- Browser cookie/session extraction or scraping.
- Unaudited/custom cryptography.

## Reporting a Vulnerability

Please report security concerns privately via GitHub Security Advisories for `dcc-mcp/agent-credential-broker` rather than opening a public issue containing exploit details or sensitive data. Include:

- Affected commit or version
- Reproduction steps using synthetic/dummy values only
- Expected vs. actual boundary behavior

Never send real passwords, tokens, account IDs, or private logs in vulnerability reports.
