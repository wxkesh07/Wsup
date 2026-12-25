# Skill: Rust systems engineering

- **Trigger:** any Rust code change in `crates/`.
- **Inputs:** `AGENTS.md`, neighbouring module style, MSRV (workspace `rust-version`).
- **Procedure:** smallest change fitting existing patterns; typed errors (`thiserror`); no `unsafe` without documented justification + review; bounded channels/queues; avoid holding locks across `.await`; secrets in zeroizing wrapper types.
- **Deliverables:** compiling code, `cargo fmt`, updated tests.
- **Validation:** `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- **Failure conditions:** clippy warnings, panics on untrusted input, unbounded allocation from wire data → stop and fix before proceeding.
