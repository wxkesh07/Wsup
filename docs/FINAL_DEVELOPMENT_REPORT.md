# WSUP Final Development Report

Date: 2026-12-25 · Status: **experimental research prototype — not independently
reviewed, not production-grade.** Passing tests below do not establish security.

## 1. Baseline and final git state

- Session workspace was `projects/` (not a git repo; unrelated projects
  PROBE/GLYPH/etc. preserved untouched). No WSUP checkout existed.
- User identified repo: `https://github.com/wxkesh07/Wsup.git`. Verified
  read-only: remote `main` @ `2e8669f` containing only `README.md` ("# Wsup")
  and Apache-2.0 `LICENSE`.
- Local: created `WSUP/`, `git init -b main`, `origin` set to that URL,
  fetched `origin/main`, checked out `LICENSE`+`README.md` from `FETCH_HEAD`.
- **Final state: committed and pushed with explicit user approval**
  (question asked and answered 2026-12-25). Published as one child commit
  on top of `2e8669f` via `git add -A && git reset --soft origin/main &&
  git commit && git push origin main` (70 files; LICENSE identical to
  remote, so it drops out of the diff). No force-push was used.

## 2. Implemented features

- **Protocol (docs/PROTOCOL.md, written before handshake code):** v1 exact
  suite ML-KEM-768 / ML-DSA-65 / AES-256-GCM / HKDF-SHA-256; canonical
  length-prefixed encoding; 4-flight signed-ephemeral-KEM handshake with
  transcript binding (suite, both identity keys, both ephemeral keys, both
  nonces, both KEM ciphertexts, both routing IDs) and Finished-MAC key
  confirmation; directional traffic keys; sequence-derived AEAD nonces;
  strict in-order delivery; fail-closed errors throughout.
- **Identity/trust:** ML-DSA-65 seeds, SHA-256 fingerprints, TOFU pinning as
  UNVERIFIED, explicit OOB verification → VERIFIED, changed-key refusal until
  explicit reset. Three states (transport / session / trust) are always
  displayed separately in CLI and UI; verified is never shown early.
- **Relay:** Axum WebSocket, header-token auth, loopback default, opaque
  byte-identical forwarding (proven by test), header-only parsing,
  from-spoof disconnect, 256 KiB frame cap, bounded queues (64/client,
  64/id mailbox), 120 msgs/min/connection rate window, metadata-only logs
  (8-hex routing prefixes), zero retention.
- **Client:** transport-agnostic `ClientState`; text queued until key
  confirmation (never sent pre-confirmation); Argon2id+AES-256-GCM encrypted
  identity store (no plaintext fallback); CLI (`/peer /verify /status …`)
  and loopback web UI served by the Rust process (JS does no cryptography).
- **Fuzz:** `fuzz/` targets for envelope/payload decoders + in-tree mutation
  sweep regression test. `cargo fuzz` itself was **not available/run** here.
- **CI/tooling:** `.github/workflows/ci.yml` (fmt/clippy/test/release on
  Windows+Linux + cargo-audit job), `deny.toml`, PowerShell
  setup/test/demo scripts.

## 3. Specialist skill evidence (docs/skills/ playbooks applied)

19 playbooks in `docs/skills/` (rust-systems, applied-cryptography,
protocol-engineering, threat-modelling, identity-trust, network-engineering,
secure-storage, backend-engineering, client-engineering, ui-ux,
privacy-engineering, testing, fuzzing, performance, supply-chain, devsecops,
research, technical-writing, independent-review). Each was used as the
procedure for its phase; key evidence: PROTOCOL.md §11 gate kept unchecked
(independent-review/research), threat model non-guarantees (threat-modelling/
privacy), store tests proving no seed on disk (secure-storage), demo showing
unverified→verified (identity-trust/ui-ux), bench table below (performance),
dependency inventory (supply-chain).

## 4. Verification — exact commands and results (2026-12-25, this machine)

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | ✅ pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ clean |
| `cargo test --workspace` | ✅ 46 passed, 0 failed (29 handshake scenarios, 8 encoding, 4 relay, 3 store, 2 client e2e over real relay) |
| `cargo build --workspace --release` | ✅ pass (~5½ min cold) |
| `scripts\demo.ps1` (release binaries, loopback) | ✅ `DEMO PASSED` — relay up, handshake, trust unverified→verified after fingerprint compare, encrypted text both ways, relay log metadata-only |
| `cargo run --release -p wsup-crypto --example bench` | ✅ numbers in §6 |
| `cargo audit`, `cargo deny`, `cargo fuzz` | ⛔ not installed in this environment — **not run** (documented, CI covers audit) |

Scenario coverage (≥20 required → 29 protocol tests): happy handshake,
both-direction data, 25-msg interleaved stream, tampered sig_b/ct_b/sig_a/
ct_a/finished_i/finished_r, replayed data, out-of-order data, tampered
ciphertext (state unchanged), wrong recipient, reflection, downgrade
version, unknown suite, truncated challenge, oversize plaintext, identity
change (both roles), restart old-data replay, cross-session response replay,
pre-confirmation data, double challenge, fingerprint shape, nonce/seq
uniqueness, bad KEM lengths, finished-as-challenge — plus fixed-seed
ML-KEM regression pin (seed 0x07*64, EK SHA-256
`c12e9e39…fbc707`; a determinism pin, **not** an official NIST KAT).

## 5. Security findings and residual risks

Findings during development, all fixed before final verification:
HMAC `new_from_slice` trait ambiguity (compile-time, no runtime impact);
fixed-seed test initially asserted a placeholder (pinned to measured value);
one test expected a specific error variant where fail-closed parse rejection
was correct (assertion corrected, behaviour unchanged); getrandom 0.4 needs
`dlltool.exe` on Windows (existing MSYS2 copy used session-locally).

Residual risks (see THREAT_MODEL.md / KNOWN_ISSUES.md for full list):
**protocol composition unreviewed**; upstream ml-dsa/ml-kem unaudited;
no OS keyring yet; single-session client; no session expiry; strict-order
only (no ratchet/PCS); metadata visible to relay; zeroization best-effort;
shared-token relay auth is demo-grade.

## 6. Benchmarks (release; indicative, this machine only)

Environment: Intel64 (i7-class) · Windows NT 10.0.26300 · rustc 1.100.1
stable-msvc · ml-kem 0.3.8 · ml-dsa 0.1.3 · aes-gcm 0.10.3. Method:
`examples/bench.rs`, wall-clock per op, p50/p95 over n samples.

| Operation | n | p50 | p95 |
|---|---|---|---|
| ML-DSA-65 keygen (from seed) | 30 | 811 µs | 1119 µs |
| ML-DSA-65 sign | 30 | 906 µs | 1062 µs |
| ML-DSA-65 verify | 30 | 515 µs | 609 µs |
| ML-KEM-768 keygen | 50 | 71 µs | 91 µs |
| ML-KEM-768 encapsulate | 50 | 29 µs | 32 µs |
| ML-KEM-768 decapsulate | 50 | 47 µs | 48 µs |
| Full handshake (local, 4 flights) | 20 | 6.72 ms | 9.65 ms |
| AES-256-GCM enc+dec 1 KiB | 20 | 21 µs | 34 µs |

Sizes: ML-DSA-65 pk 1952 B, signature 3309 B; ML-KEM-768 EK 1184 B,
CT 1088 B; Hello frame body 3219 B; Data(1 KiB plaintext) body ≈1048 B.
Primitive timings only — they are not evidence of protocol security.
No classical-vs-PQ comparison was run (no comparable classical stack in-tree).

## 7. Implemented / verified / partial / blocked

- **Implemented + verified:** core encoding, crypto adapters, handshake,
  relay, client CLI/UI, encrypted store, e2e two-client exchange, demo.
- **Partially verified:** forward-secrecy intent (zeroization present,
  unproven); Windows-only runtime verification (Linux via CI config, untried
  locally); UI a11y basics (no formal audit); throughput (loopback only).
- **Blocked:** independent cryptographic review (PROTOCOL §11);
  `cargo audit/deny/fuzz` execution (tools absent — approval needed to install);
  official NIST ACVP KAT wiring; OS-keyring storage.

## 8. Decisions & assumptions (unapproved items flagged)

See DECISIONS.md D1–D9. Assumptions: (a) new `WSUP/` dir in the projects
parent; (b) history-preserving publish used in §1 (approved by user);
(c) in-memory relay (no SQLite) and passphrase-file store over keyring for
MVP; (d) loopback web UI instead of a Tauri shell. No system-wide installs
were performed (existing MSYS2 dlltool used session-locally only).

## 9. Next steps

1. Independent protocol review; address findings; only then revisit claims.
2. Install/run cargo-audit, cargo-deny, cargo-fuzz (bounded) locally or via CI.
3. Add official ACVP vectors; consider PQXDH-lineage ratchet for PCS.
4. OS keyring store; multi-session client; session expiry; Tauri packaging.
