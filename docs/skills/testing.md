# Skill: Testing

- **Trigger:** every change; new behaviour needs a test first or with it.
- **Inputs:** scenario list in FINAL report (≥20: normal/negative/failure); PROTOCOL.md §§6–8.
- **Procedure:** unit (encoding), protocol scenarios (tamper/replay/reflection/downgrade/wrong-recipient/restart/double-handshake), store (roundtrip/tamper/wrong passphrase/no-seed-on-disk), relay (auth/opacity/spoof/oversize), e2e (two ClientStates over real relay); deterministic fixtures only; test keys in-memory/temp only.
- **Deliverables:** tests in the owning crate; exact counts in FINAL report.
- **Validation:** `cargo test --workspace` green; skipped checks reported, never silently green.
- **Failure conditions:** test asserting implementation-matching-code instead of spec, or a scenario claimed without a test → add/fix test.
