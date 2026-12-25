# WSUP known issues & limitations

Severity: C=critical for security claims, M=medium, L=low.

1. **[C] Protocol not independently reviewed.** The signed-ephemeral-KEM
   composition in PROTOCOL.md has no external cryptographer sign-off
   (PROTOCOL.md §11 unchecked). Local-only experimental use only.
2. **[C] Upstream crypto crates unaudited.** RustCrypto `ml-dsa` 0.1.x states
   it has never been independently audited; `ml-kem` 0.3.x likewise carries
   no FIPS validation claim. Pin versions via Cargo.lock; re-assess on upgrade.
3. **[M] No OS credential store.** Identity seeds live in an
   Argon2id+AES-GCM file (passphrase via env). Preferred production path is
   the OS keyring; not integrated in MVP. File deletion does not guarantee
   forensic erasure.
4. **[M] No official KAT vectors yet.** ML-KEM determinism is regression-pinned
   (seed 0x07*64 → EK SHA-256 in tests) but NIST ACVP vectors are not wired in.
5. **[M] Single-session client.** `ClientState` holds one peer session at a
   time; concurrent handshakes are refused. Multi-contact needs a session map.
6. **[M] Strict-order delivery only.** Reordering/loss breaks the session;
   fresh handshake required. No ratchet / post-compromise security.
7. **[M] Session expiry not implemented** (no idle/absolute timeout);
   sessions end on disconnect/reset/process exit.
8. **[L] No cargo audit/deny/fuzz runs locally** — tools not installed in this
   environment (install requires approval); CI + deny.toml provided instead.
   Fuzz targets exist but have not been executed with cargo-fuzz.
9. **[L] Windows build needs dlltool on PATH** for getrandom 0.4 (existing
   MSYS2 dlltool used session-locally; scripts handle it when present).
10. **[L] Relay auth is a shared token** (demo-grade), relay is loopback-first;
    no per-user accounts, no TLS profile defined for non-loopback binds.
11. **[L] Zeroization is best-effort** — Rust memory copies/allocator artefacts
    cannot be fully wiped; FS property is intended, not proven here.
12. **[L] No file transfer, groups, voice/video** (explicitly out of MVP scope).
