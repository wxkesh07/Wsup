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

---

# v0.2.0-alpha supplement (2026-12-25)

Supersedes §9 items 2–4 above (all locally achievable work done; item 1
remains open). Target release: **WSUP v0.2.0-alpha**. Previous verified
commit: `b701d78`. This supplement was written before any v0.2 commit;
no commit/push without approval.

## Phase 1 — Cryptographic verification

- Official NIST ACVP vectors obtained from usnistgov/ACVP-Server
  v1.1.0.42 (`internalProjection.json`), extracted to lean fixtures by
  `scripts/extract_acvp_subset.py` (ML-KEM-768/ML-DSA-65 groups, tcIds
  preserved). KAT suites pass: ML-KEM-768 keyGen 25, encap 25,
  decap incl. implicit rejection 10, ekCheck 10, dkCheck 10;
  ML-DSA-65 keyGen 25, sigGen 90 (det+randomized × external-pure/internal-µ/
  internal, byte-exact), sigVer 30. Skipped with in-test counts:
  HashML-DSA preHash (45) and internal-pure sigVer (15) — ml-dsa 0.1.3
  public-API limits. AES-256-GCM: Wycheproof subset 66/66. HKDF: RFC 5869
  cases 1–3. Exact results: `crates/wsup-crypto/tests/acvp_vectors.rs`,
  `kat_standard.rs`; table in `docs/CRYPTO_REVIEW_V02.md`.
- Internal protocol security review (`docs/CRYPTO_REVIEW_V02.md`,
  findings R1–R16): no critical/high defect confirmed. Two low hardening
  notes (responder state overwrite unreachable via client layer; IdentityKey
  Clone exposure). FS intended-but-unproven and PCS absent — stated
  precisely, no stronger claim.

## Phase 2 — Security tooling

- Installed (user-level `~/.cargo/bin`, approved): cargo-audit 0.23.0,
  cargo-deny 0.22.3, cargo-fuzz 0.13.2 (nightly-2025-09-01; current nightly
  breaks `is_terminal_polyfill`).
- `cargo audit`: **exit 0** on root lock (173 deps) and desktop lock
  (476 deps) — no vulnerabilities.
- `cargo deny check`: **exit 0** ("advisories ok, bans ok, licenses ok,
  sources ok") after migrating `deny.toml` to the 0.22 schema
  (deny-by-default licenses; `allow-wildcard-paths` for workspace deps).
  Duplicate-version warnings only (transitive crypto-stack duplicates).
- Fuzz: **BLOCKED on this toolchain** after three documented attempts
  (ASan unsupported for MSVC and GNU targets; sanitizer-none build-std
  sysroot E0463). Fuzz targets compile-checked by cargo-fuzz's own build
  attempt; in-tree mutation sweep in `cargo test` is the executed evidence.
  Re-run on Linux/CI where libFuzzer+ASan are supported.

## Phase 3 — OS keyring

- `KeyringStore` (v2 file format): random wrapping key only in the OS
  credential store via the `keyring` crate with platform-native features
  (Windows Credential Manager verified live; macOS Keychain/Linux Secret
  Service use the same code paths, unverified on this Windows host).
  Diagnosed en route: without platform features the crate silently uses an
  in-memory mock — now explicitly enabled.
- Argon2id passphrase file (v1) preserved as explicit fallback; mode is
  detected from file magic, mismatches fail closed, no silent downgrade.
  Bidirectional migration (`migrate_passphrase_to_keyring` /
  `migrate_keyring_to_passphrase`) writes via temp+rename and verifies by
  reloading through the target path; CLI flags `--store-mode`,
  `--migrate-to-keyring`, `--migrate-to-passphrase`.
- Account-derivation bug found+fixed (canonicalize parent, not file).
  Tests: roundtrip, no-seed-on-disk, both migrations, missing-entry
  fail-closed — green against real Credential Manager.

## Phase 4 — Tauri desktop application

- `apps/desktop`: Tauri 2 + React 18 + TypeScript + Vite. Screens:
  onboarding (create: keyring/passphrase) + unlock; identity card
  (routing ID, grouped fingerprint, copy); three distinct security-state
  indicators (transport / encrypted session / identity trust);
  relay connect/disconnect (token session-only); contacts with
  VERIFIED/UNVERIFIED pills, fingerprint verification form, per-contact
  trust reset; chat with pending-until-confirmed semantics; changed-key
  security banner; settings incl. storage migration and session reset.
  Dark, responsive, keyboard-operable, labelled inputs, aria-live messages.
- All crypto/private keys stay in Rust: webview calls 15 allowlisted
  commands (`src-tauri/src/main.rs`) over the existing `ClientState` +
  transport driver; change events (`wsup-changed`) + polling refresh.
- Restrictive posture: CSP `default-src 'self'` (+ ipc/ws localhost for
  dev HMR), capabilities = core window/event listen only — no shell, fs,
  network, dialog, or clipboard plugins. Icons generated by
  `scripts/gen_icon.py`.
- Two compile defects found+fixed (borrowed MutexGuard tail expressions).
  Frontend production build passes; backend `cargo check` clean.

## Phase 5 — Windows packaging

- `scripts/build_desktop.ps1`: frontend build + `tauri build` →
  `wsup.exe` + MSI (3,264,512 B, sha256
  `0026c5ebce4ecfe72c5528ae77436640abaf787f5574467b5e287fecd9da0b62`) +
  NSIS setup (2,258,833 B, sha256
  `01654f6c7173be98441828716af30bf085090c7603b1ece92d86c97b7938e542`),
  each with a `.sha256` sidecar. Bundle version is `0.2.0` because WiX
  rejects semver prerelease identifiers (`0.2.0-alpha`); alpha status is
  documented in release notes/UI.
- **Unsigned**: no code-signing certificate in this environment;
  SmartScreen warnings expected. Verify via shipped SHA-256.
- `scripts/verify_install.ps1` executed: MSI silent install exit 1603
  (per-machine scope needs elevation; session unelevated — documented),
  NSIS per-user fallback: install exit 0 → launch (window title "WSUP",
  screenshot `docs/screenshots/desktop-onboarding.png` via PrintWindow) →
  graceful close → NSIS uninstall exit 0 → exe verified removed.
  **INSTALL VERIFICATION PASSED (via nsis).**
- Two-client communication: engine-level e2e test + live demo PASSED on
  current release binaries (same ClientState/drive code the GUI calls).
  Two simultaneous GUI instances are BLOCKED by the shared per-app data
  directory (single-profile app) — recorded as a limitation, not hidden.

## Phase 6 — Final verification (exact results)

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` (+ src-tauri) | ✅ clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ clean (after --fix on new test code) |
| `cargo test --workspace` | ✅ **55 passed, 0 failed** (29 handshake, 8 encoding, 6 ACVP, 2 standard KAT, 4 relay, 3 store, 1 keyring, 2 e2e) |
| `cargo build --workspace --release` | ✅ |
| `cargo audit` (root + desktop locks) | ✅ exit 0 / exit 0 |
| `cargo deny check` | ✅ exit 0 (duplicate-version warnings only) |
| Fuzz campaigns | 🚧 BLOCKED (toolchain ASan/build-std limits above; mutation sweep executed in cargo test) |
| Frontend production build | ✅ |
| Tauri production build | ✅ exe + MSI + NSIS + checksums |
| PowerShell demo (`scripts/demo.ps1`) | ✅ DEMO PASSED (relay metadata-only log) |
| Desktop-to-desktop | ◐ engine-level PASS (e2e+demo); two-GUI BLOCKED (single-profile data dir) |

Benchmarks refreshed (release, same machine class; variance under parallel
build load): handshake p50 3.3 ms / p95 8.4 ms (n=20) in the latest run vs
p50 6.7 ms earlier — primitive timings only, not security evidence.

## Phase 7 — Reviews and delivery

Separate internal reviews were performed as documented work products:
cryptography (`CRYPTO_REVIEW_V02.md`), plus the phase evidence above for
Rust correctness (clippy/test matrix), security (audit/deny/review gates),
desktop functionality (install/launch/uninstall + screenshot), UI/UX
(onboarding screenshot + states), performance (bench example), and release
engineering (this supplement + `docs/RELEASE_GATES.md`). External
cryptographic review remains BLOCKED — reviewer package ready at
`docs/REVIEW_PACKAGE.md`; no production-grade claim is made.

Release gates: `docs/RELEASE_GATES.md` (24 rows: PASS except #6 external
review BLOCKED, #9 fuzz BLOCKED, #24 production claim BLOCKED/not claimed;
#16 MSI elevation and #18 two-GUI caveats noted inline).
Release notes: `docs/RELEASE_NOTES_V02_ALPHA.md`.

### Proposed commit structure (not created)

1. `test(crypto): NIST ACVP + standard KATs for ML-KEM/ML-DSA/AES-GCM/HKDF` — acvp/kat tests, fixtures, extraction scripts
2. `feat(client): OS keyring identity store with passphrase migration` — store v2, CLI modes, keyring tests
3. `feat(desktop): Tauri 2 desktop application` — apps/desktop (React frontend + Rust backend commands)
4. `build(release): Windows installers, checksums, install verification` — scripts + screenshots
5. `docs(release): v0.2.0-alpha gates, crypto review, reviewer package` — docs/RELEASE_GATES.md, CRYPTO_REVIEW_V02.md, REVIEW_PACKAGE.md, release notes, report supplement

No commit or push was made for v0.2 work; approval required.
