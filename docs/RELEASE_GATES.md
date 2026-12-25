# WSUP v0.2.0-alpha release gates — measured 2026-12-25

PASS = verified this session on this machine · FAIL = attempted, not met ·
BLOCKED = cannot be verified in this environment (reason stated).
Targets are goals, not assumptions. Recommendation at the end is derived
from this table — nothing is rounded up.

| # | Requirement | Gate | Evidence |
|---|---|---|---|
| 1 | ML-KEM-768 KATs (ACVP) | **PASS** | 80 vectors: keyGen 25, encap 25, decap incl. implicit rejection 10, ekCheck 10, dkCheck 10 — `acvp_vectors.rs` |
| 2 | ML-DSA-65 KATs (ACVP) | **PASS**¹ | keyGen 25, sigGen 90 (det+randomized × ext-pure/internal-µ/internal), sigVer 30 — ¹preHash (45) + internal-pure sigVer (15) skipped: ml-dsa 0.1.3 API limits, counted in-test |
| 3 | AES-256-GCM KATs | **PASS** | Wycheproof subset 66 cases (valid byte-exact + invalid rejected) |
| 4 | HKDF-SHA-256 KATs | **PASS** | RFC 5869 cases 1–3 OKM byte-exact |
| 5 | Internal protocol security review | **PASS** | `docs/CRYPTO_REVIEW_V02.md` (R1–R16; no critical/high confirmed) |
| 6 | Independent external crypto review | **BLOCKED** | Awaits external reviewer; package ready (`docs/REVIEW_PACKAGE.md`). Not locally claimable |
| 7 | cargo audit | **PASS** | Root lock (173 deps) exit 0; desktop lock (476 deps) exit 0 |
| 8 | cargo deny check | **PASS** | advisories/bans/licenses/sources ok; duplicate-version warnings only (transitive crypto-stack duplicates) |
| 9 | Fuzz campaigns (cargo-fuzz) | **BLOCKED** | cargo-fuzz 0.13.2 installed (nightly-2025-09-01); MSVC+GNU ASan unsupported on this toolchain, sanitizer-none build-std sysroot fails (E0463). In-tree mutation sweep (executed in `cargo test`) is the fallback evidence |
| 10 | OS keyring store | **PASS**² | Windows Credential Manager roundtrip+migrations green — ²macOS/Linux paths compile via same crate, unverified on this Windows host |
| 11 | Passphrase fallback + migration, no silent downgrade | **PASS** | v1/v2 magic detection, fail-closed mismatch, verified migrations both ways |
| 12 | Frontend production build | **PASS** | `npm run build` (tsc + vite) |
| 13 | Tauri production build | **PASS** | `wsup.exe` built (bundle version 0.2.0; see MSI note) |
| 14 | Windows installer + SHA-256 | **PASS** | MSI `WSUP_0.2.0_x64_en-US.msi` (3,264,512 B, sha256 `0026c5eb…da0b62`); NSIS `WSUP_0.2.0_x64-setup.exe` (2,258,833 B, sha256 `01654f6c…8e542`) |
| 15 | Unsigned installer documented | **PASS** | Release notes + build script output; SmartScreen warning expected |
| 16 | Clean install + startup | **PASS**³ | NSIS silent install → launch (window "WSUP") → graceful close — ³MSI silent install BLOCKED here: exit 1603, per-machine scope needs elevation (session not elevated); MSI itself builds and checksums |
| 17 | Uninstall behaviour | **PASS** | NSIS uninstall exit 0, exe verified removed |
| 18 | Two clients via relay | **PASS**⁴ | Engine-level e2e (`wsup-client/tests/e2e.rs`) + live demo PASSED on current binaries — ⁴two simultaneous GUI instances BLOCKED by shared per-app data dir (single-profile desktop app); GUI launch smoke verified separately |
| 19 | Identity persistence across restart | **PASS** | Store roundtrip tests (passphrase + keyring reload; demo stores reused across runs with stable routing/fingerprint) |
| 20 | fmt / clippy / test / release matrix | **PASS** | fmt clean (both workspaces), clippy `-D warnings` clean, **55 tests passed 0 failed**, release build ok |
| 21 | Screenshots | **PASS** | `docs/screenshots/desktop-onboarding.png` (installed app, PrintWindow capture) |
| 22 | No plaintext secrets in logs/fixtures | **PASS** | Grep audit over sources/docs/scripts clean (demo script holds only labelled throwaway test passphrases); store tests assert no seed bytes on disk |
| 23 | No critical/high unresolved vulns | **PASS** | cargo-audit exit 0 (both locks); internal review confirmed none in reviewed paths |
| 24 | Production-grade security claim | **BLOCKED** | Requires #6. Explicitly **not claimed** anywhere |

## Recommendation

**Ship as v0.2.0-alpha (experimental) with the BLOCKED rows stated
prominently.** Rows 6, 9, 24 block any stronger claim; row 16-MSI and
row 18-GUI are environment/single-profile limitations, not product
defects found in code. If external review (row 6) completes with no
critical findings and fuzzing succeeds on a supported platform (row 9),
revisit toward a beta gate.
