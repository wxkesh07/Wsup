# WSUP v0.2.0-alpha — release notes (draft, pending final verification)

**Experimental research prototype. Not independently audited. Not
production-grade. Do not use for sensitive communications.**

## Highlights since v0.1.0

- **Tauri 2 desktop application** (`apps/desktop`): identity onboarding
  and unlock, contacts with fingerprint verification, chat over the
  relay, connection management, storage-mode migration, distinct
  transport/session/trust indicators, changed-identity warnings.
  All cryptography remains in Rust; the webview performs no crypto.
  Restrictive CSP and minimal Tauri capabilities (no shell/fs/network
  plugins).
- **OS credential store support**: identity seed file encrypted under a
  wrapping key held in Windows Credential Manager / macOS Keychain /
  Linux Secret Service. Argon2id passphrase mode remains as an explicit
  fallback; migrations between modes are explicit, verified, and never
  silent. Existing passphrase stores keep working unchanged.
- **Official KATs**: NIST ACVP vectors for ML-KEM-768 and ML-DSA-65
  (keyGen/encap/decap/sigGen/sigVer incl. implicit rejection), Wycheproof
  AES-256-GCM subset, RFC 5869 HKDF cases — all green in CI-scale test runs.
- **Security tooling**: cargo-audit and cargo-deny gates; cargo-fuzz
  campaigns over the wire decoders.
- **Windows packaging**: MSI + NSIS installers with SHA-256 checksums.
  Installers are **unsigned** (no code-signing certificate); SmartScreen
  warnings are expected — verify checksums.

## Known limitations (unchanged in substance)

Protocol composition not externally reviewed; no post-compromise
security/ratchet; forward secrecy intended but unproven; single-session
client; strict-order delivery; metadata visible to relay; no anonymity.
See `docs/KNOWN_ISSUES.md` and `docs/CRYPTO_REVIEW_V02.md`.

## Upgrade notes

- Existing v0.1 passphrase stores open unchanged (mode auto-detected).
- New desktop identities default to OS keyring where available;
  passphrase mode can be chosen at creation or migrated later from
  Settings (requires reconnecting to the relay afterwards).
- CLI (`wsup-client`) gains `--store-mode` and `--migrate-to-*` flags;
  demo scripts unchanged.

## Verification

See `docs/FINAL_DEVELOPMENT_REPORT.md` (v0.2 supplement) for the full
release-gate table with PASS/FAIL/BLOCKED per requirement and exact
command outputs. Do not upgrade trust based on these notes alone.
