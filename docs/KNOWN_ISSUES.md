# WSUP known issues & limitations

Severity: C=critical for security claims, M=medium, L=low.

1. **[C] Protocol not independently reviewed.** The signed-ephemeral-KEM
   composition in PROTOCOL.md has no external cryptographer sign-off
   (PROTOCOL.md §11 unchecked). Local-only experimental use only.
2. **[C] Upstream crypto crates unaudited.** RustCrypto `ml-dsa` 0.1.x states
   it has never been independently audited; `ml-kem` 0.3.x likewise carries
   no FIPS validation claim. Pin versions via Cargo.lock; re-assess on upgrade.
3. **[M] OS credential store: Windows verified, macOS/Linux unverified here.**
   Resolved for Windows in v0.2: wrapping key in OS credential store (v2
   format), Argon2id passphrase file (v1) as explicit fallback, verified
   bidirectional migration, no silent downgrade. macOS Keychain/Linux
   Secret Service go through the same `keyring` crate paths but were not
   executed on this Windows host. File deletion does not guarantee
   forensic erasure.
4. **[M] ACVP coverage gaps (vectors otherwise wired in v0.2).** ML-KEM-768,
   ML-DSA-65 (det+randomized sigGen), AES-256-GCM (Wycheproof) and HKDF
   (RFC 5869) KATs pass. Skipped with in-test counts: HashML-DSA preHash
   groups and internal-pure ML-DSA sigVer (ml-dsa 0.1.3 public API limits).
5. **[M] Single-session client.** `ClientState` holds one peer session at a
   time; concurrent handshakes are refused. Multi-contact needs a session map.
6. **[M] Strict-order delivery only.** Reordering/loss breaks the session;
   fresh handshake required. No ratchet / post-compromise security.
7. **[M] Session expiry not implemented** (no idle/absolute timeout);
   sessions end on disconnect/reset/process exit.
8. **[L] cargo-fuzz campaigns BLOCKED on this Windows toolchain** (v0.2):
   cargo-fuzz 0.13.2 installed on nightly-2025-09-01, but ASan is unsupported
   for both MSVC and GNU targets here and sanitizer-none build-std fails
   (E0463). cargo-audit (clean, both locks) and cargo-deny (pass) DID run.
   In-tree mutation sweep in `cargo test` is the executed fallback evidence;
   re-run cargo-fuzz on Linux/CI.
9. **[L] Windows build needs dlltool on PATH** for getrandom 0.4 (existing
   MSYS2 dlltool used session-locally; scripts handle it when present).
10. **[L] Relay auth is a shared token** (demo-grade), relay is loopback-first;
    no per-user accounts, no TLS profile defined for non-loopback binds.
11. **[L] Zeroization is best-effort** — Rust memory copies/allocator artefacts
    cannot be fully wiped; FS property is intended, not proven here.
12. **[L] No file transfer, groups, voice/video** (explicitly out of MVP scope).
13. **[L] Desktop app is single-profile**: two GUI instances share one Tauri
    app-data directory/identity; two-client verification is at the engine
    level (e2e test + CLI demo), not two simultaneous GUI windows.
14. **[L] MSI install requires elevation** (per-machine WiX scope): silent
    install from a non-elevated shell fails with exit 1603 (documented);
    the NSIS per-user installer works unelevated. Installers are unsigned.
