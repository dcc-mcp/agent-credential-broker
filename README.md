# agent-credential-broker

Local-first, authorization-scoped credential use for human-authorized agent applications, with portable SDKs and provider-neutral storage.

## Status (Phase 1 — Contract and Security Baseline)

This repository is currently at **Phase 1**:

- Standalone Rust/VX workspace with `#![forbid(unsafe_code)]`, `publish = false`, and zero runtime dependencies.
- Minimal typed authorization contract and **synthetic-only** provider for deterministic contract testing.
- Non-secret `OutcomeReceipt`, structured error redaction (`SanitizedError` / `redact_sensitive`), opaque `CredentialRef` validation, and strict tenant/session/purpose/account/target isolation.
- Security policy ([SECURITY.md](SECURITY.md)), threat model ([docs/threat-model.md](docs/threat-model.md)), and ecosystem boundary map ([docs/architecture.md](docs/architecture.md)).

Real OS credential stores, OAuth/official connector integrations, C ABI, Node/Python SDKs, and local service/MCP boundaries are **explicitly deferred** until the isolation design and independent security review pass.

## Explicit Non-Goals and Unsupported Operations

- No plaintext secret retrieval or export API for agents.
- No arbitrary shell/command execution with injected secrets.
- No browser session/cookie extraction or unofficial login automation.
- No silent fallback to environment variables or ambient CLI credentials (for example `gh`).
- No product scheduler, event bus, approval UI, or cloud connector catalog inside this repository.

## Development

Requirements: `vx` (reads `vx.toml`) and `rustup` (reads `rust-toolchain.toml`).

```sh
vx just check
```

Available recipes in `justfile`:

- `vx just fmt` — verify `cargo fmt`
- `vx just lint` — run `cargo clippy --workspace --locked --all-targets -- -D warnings`
- `vx just test` — run unit and synthetic contract tests
- `vx just doc` — build rustdoc with warnings denied
- `vx just contract-check` — run only the synthetic contract test suite

## Ecosystem Boundaries

See [docs/architecture.md](docs/architecture.md) for how this crate relates to `cuemesh`, `agent-connectors`, `personal-agent`, and approval UI hosts (`dcc-mcp-desktop` / `dcc-skydive`).
