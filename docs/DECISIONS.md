# WSUP design decisions

## D1 — Workspace location & repo linkage (2026-12-25)
- The session workspace was the `projects/` parent (no WSUP checkout, not a
  git repo). Created `WSUP/` as a new project there; all sibling projects
  (PROBE, GLYPH, etc.) untouched.
- User identified `https://github.com/wxkesh07/Wsup.git` as the project repo.
  Verified read-only: remote contains only `README.md` ("# Wsup") and
  Apache-2.0 `LICENSE` on `main` @ `2e8669f`.
- Linked local repo: `git init -b main`, `origin` = that URL, fetched
  `origin/main`, checked out `LICENSE`+`README.md` from FETCH_HEAD so remote
  history is preserved. Later published with explicit user approval as one
  child commit on top of `2e8669f` (no force-push).

## D2 — Cryptographic suite (gate before code)
- ML-KEM-768 (FIPS 203, final 2024-08-13), ML-DSA-65 (FIPS 204, final
  2024-08-13), AES-256-GCM (SP 800-38D), HKDF/HMAC-SHA-256 (RFC 5869/2104).
  Verified via NIST CSRC pages (docs.rs/NIST search, Dec 2026); CSRC carries
  errata planning notes (2025-11 for FIPS 203, 2026-07 for FIPS 204) —
  re-check before release.
- Libraries: RustCrypto `ml-kem` 0.3.8, `ml-dsa` 0.1.3. Upstream ml-dsa
  explicitly warns it has never been independently audited. No FIPS-validation
  claim is made for these crates.
- Handshake = signed ephemeral-KEM pattern (TLS-1.3-shaped, 4 flights with
  Finished MACs). **Experimental, not peer-reviewed** — PROTOCOL.md §11 gate.

## D3 — No version negotiation in v1
Single suite byte-string, exact match or reject. Removes downgrade surface;
future suites require a version bump + new spec section.

## D4 — Strict in-order data plane
Per-direction sequence numbers, receiver requires exact next seq. Reorder/
loss breaks the session (fresh handshake). Simpler replay story; transport
is TCP-ordered WebSocket in the MVP. Documented limitation.

## D5 — Relay storage: in-memory zero-retention (deviation from SQLite suggestion)
Relay keeps registrations + bounded mailboxes in RAM only; nothing persists
across restart. Rationale: privacy (no metadata DB to leak), MVP scale.
SQLite remains a future option if relay durability is ever required.

## D6 — Identity storage: passphrase-encrypted file (no OS keyring yet)
Argon2id + AES-256-GCM encrypted store file; no plaintext fallback.
OS-keyring integration (`keyring` crate) deferred — tracked in KNOWN_ISSUES
as the preferred production direction. Passphrase via env var only.

## D7 — Client UI: loopback HTTP UI served by the Rust client (not Tauri)
No existing Tauri app/toolchain in the workspace; a Rust-served loopback UI
keeps all crypto in Rust (JS does no cryptography) with far less toolchain
risk. Tauri remains a future packaging option over the same ClientState core.

## D8 — Windows build requires dlltool on PATH
`getrandom 0.4` (pulled by ml-kem 0.3.8's kem stack) needs `dlltool.exe` on
Windows-msvc. Found existing `C:\msys64\mingw64\bin\dlltool.exe`; scripts add
it session-locally when present. No software was installed.

## D9 — Manual benchmark example instead of Criterion
`crates/wsup-crypto/examples/bench.rs` (std timing, p50/p95, n stated).
Rationale: zero extra dependencies, same evidentiary value for a prototype;
Criterion can replace it without protocol impact.

## D10 — ACVP vectors vendored as extracted subsets (2026-12-25)
Official vectors from usnistgov/ACVP-Server v1.1.0.42 internalProjection
files, extracted to ML-KEM-768/ML-DSA-65-only fixtures by
`scripts/extract_acvp_subset.py` (tcIds preserved; raw downloads not
committed). Wycheproof AES-GCM subset similarly extracted. Skipped groups
(HashML-DSA preHash, internal-pure sigVer) are counted in-test, not dropped
silently. KAT pass = primitive-conformance evidence, not an audit.

## D11 — Keyring wrapping-key design (2026-12-25)
v2 store file encrypts the same Persisted JSON under a random wrapping key
held only in the OS credential store (`keyring` crate, platform-native
features explicitly enabled — without them it silently uses an in-memory
mock). v1 Argon2id passphrase mode remains an explicit alternative;
migration is bidirectional, temp+rename, verified by reload; mode is
detected from file magic and mismatches fail closed (no silent downgrade).
Keyring account derives from canonical-parent+filename hash (stable
before/after first creation).

## D12 — Desktop shell: Tauri 2 + React, bundle version 0.2.0 (2026-12-25)
Tauri app reuses `wsup-client` ClientState + transport drive; webview has
no crypto and minimal capabilities/CSP. Bundle version set to `0.2.0`
because WiX rejects semver prerelease identifiers for MSI; alpha status
is carried by docs/UI/package metadata. Installers unsigned (no cert).

## D13 — Security tooling installs are user-level only (2026-12-25)
cargo-audit 0.23.0, cargo-deny 0.22.3, cargo-fuzz 0.13.2 installed under
~/.cargo/bin with nightly-2025-09-01 (current nightly breaks
is_terminal_polyfill). cargo-fuzz campaigns remain BLOCKED on Windows
(ASan unsupported MSVC/GNU; build-std sysroot failure) — recorded, with
in-tree mutation sweep as executed fallback. deny.toml migrated to the
0.22 deny-by-default schema.
