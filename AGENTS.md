# AGENTS.md

- Keep `agent-credential-broker` standalone, local-first, and independent of CueMesh, Desktop, or any specific agent runtime.
- Never add plaintext secret-retrieval APIs, arbitrary shell/command secret injection, browser session extraction, or implicit fallback to environment variables or CLI logins (such as `gh` CLI).
- Credential values must never appear in agent-facing responses, prompts, memory, receipts, errors, logs, recordings, or telemetry.
- Use mature, audited cryptography and OS credential stores when real storage is introduced in later phases; never invent custom cryptography.
- Phase 1 is strictly synthetic-only (`publish = false`, zero runtime dependencies, `#![forbid(unsafe_code)]`). Do not add real OS vault backends, OAuth flows, or credential filling until the isolation design and independent security review are approved.
- Keep `vx.toml` version-only (no `[scripts]` duplicating `justfile`, and leave `rust` pinned in `rust-toolchain.toml`). Use lowercase `justfile` as the single task runner (`vx just check`).
- Keep the repository root limited to contract files; place architecture notes and threat models under `docs/`.
- Never commit real credentials, private account data, captured logs, build artifacts, or machine-dependent paths.
- Keep CI lightweight: docs-only changes skip Rust builds via `dcc-mcp/.github` `ci-scope-plan.yml`; macOS native lanes remain opt-in (`ci:macos` label or `workflow_dispatch`).
- Release preparation is manual draft-only. Do not publish crates, create tags, or migrate product token stores before all acceptance and independent security review gates pass.
