# WSUP progress log

## 2026-12-25 — Baseline + P0
- Inspected workspace: session dir `projects/` (not a git repo, no WSUP
  checkout; contains unrelated projects PROBE/GLYPH/etc. — preserved).
- Toolchain: rustc/cargo 1.100.1 stable-msvc, git 2.56, node 22/26 present;
  `cargo audit|deny|fuzz` NOT installed; MSYS2 dlltool present off-PATH.
- Created `WSUP/` project; wrote AGENTS.md, PROTOCOL.md (design gate first),
  THREAT_MODEL.md, DECISIONS.md, 19 skill playbooks under `docs/skills/`.
- User supplied repo `github.com/wxkesh07/Wsup.git`; verified remote is
  README+Apache LICENSE only; linked as origin (no commit/push).

## 2026-12-25 — P1/P2 core + crypto
- `wsup-core`: canonical encoding, strict decoders, limits, routing IDs.
- `wsup-crypto`: ML-KEM-768 + ML-DSA-65 adapters (RustCrypto), AES-256-GCM,
  HKDF/HMAC, fingerprints; fixed-seed ML-KEM regression pin.
- Handshake state machines per PROTOCOL.md (4 flights, Finished MACs).

## 2026-12-25 — P3/P4 relay + client + e2e
- `wsup-relay` (Axum WS, token auth, bounded queues/mailboxes, rate limit,
  metadata-only logs) + `wsup-client` (encrypted store, trust glue, transport
  driver, CLI + loopback UI). Crypto stays in Rust; UI JS does no crypto.
- Tests: 45 green (28 handshake scenarios, 8 encoding, 4 relay, 3 store,
  2 e2e over real relay). fmt + clippy -D warnings clean. Release build OK.
- Live demo (`scripts/demo.ps1`) PASSED with release binaries: handshake,
  unverified→verified transition, encrypted text both directions, relay log
  metadata-only.
- Benchmarks recorded (release): full local handshake p50 ≈ 6.7 ms.

## 2026-12-25 — Published
- User approved commit+push. Published as one commit on top of `2e8669f`
  (history-preserving, no force-push) to `origin/main`.

## Resume point
- Awaiting: (1) independent cryptographic review (PROTOCOL.md §11);
  (2) optional `cargo audit/deny/fuzz` runs once tooling is approved/installed;
  (3) official NIST ACVP KAT vectors; (4) OS-keyring storage.
