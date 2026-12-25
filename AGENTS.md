# WSUP — agent instructions

WSUP is an **experimental local research prototype** for post-quantum
end-to-end encrypted messaging over an untrusted relay. It is **not**
production-grade, not audited, and must never be described as
"quantum-proof". Passing tests do not establish security.

## Hard rules

- Work only inside this `WSUP/` directory. Preserve user changes.
  Do not commit, push, deploy, or install system-wide tools without
  explicit approval.
- Crypto runs only in Rust (`wsup-crypto` / `wsup-client`). Never put
  cryptographic operations in browser JavaScript.
- Never invent primitives. Use the exact suite in `docs/PROTOCOL.md`.
  Any algorithm/protocol change requires a new entry in
  `docs/DECISIONS.md` and a protocol design review note first.
- Never claim forward secrecy / post-compromise security beyond what
  `docs/PROTOCOL.md` §9 actually establishes.
- No secrets, private keys, passphrases or plaintext payloads in logs,
  fixtures, or source. Tests use in-memory or temp-store test keys only.
- Fail closed: unverified identity changes, bad signatures, replay,
  downgrade, malformed input, and AEAD failures abort the operation.
- Relay is untrusted: it forwards opaque envelopes only and must never
  receive private keys or plaintext.

## Layout

- `crates/wsup-core` — canonical encoding, limits, wire types (no crypto)
- `crates/wsup-crypto` — ML-KEM/ML-DSA/AES-GCM/HKDF adapters, handshake
- `crates/wsup-relay` — opaque-envelope WebSocket relay (loopback default)
- `crates/wsup-client` — client state, encrypted identity store, CLI + UI
- `docs/` — protocol, threat model, decisions, plan, progress, issues, skills

## Skill playbooks (apply, don't just read)

`docs/skills/` — one playbook per discipline (trigger / inputs /
procedure / deliverables / validation / failure conditions).
Start from the playbook matching the task before changing code:

rust-systems · applied-cryptography · protocol-engineering ·
threat-modelling · identity-trust · network-engineering ·
secure-storage · backend-engineering · client-engineering · ui-ux ·
privacy-engineering · testing · fuzzing · performance · supply-chain ·
devsecops · research · technical-writing · independent-review

## Verify before claiming done

```
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
```

Report skipped/unavailable checks honestly (e.g. `cargo audit`,
`cargo deny`, `cargo fuzz` if not installed).

## Documents to keep current

`docs/PLAN.md`, `docs/PROGRESS.md`, `docs/DECISIONS.md`,
`docs/THREAT_MODEL.md`, `docs/KNOWN_ISSUES.md`, `docs/PROTOCOL.md`,
and finally `docs/FINAL_DEVELOPMENT_REPORT.md`.
