# WSUP development plan — status

Legend: ✅ done · ◐ partial · ⬜ not done · 🚧 blocked (see KNOWN_ISSUES)

| Phase | Scope | Status |
|---|---|---|
| P0 | Audit workspace/toolchain; threat model; protocol design; dependency matrix | ✅ |
| P1 | Cargo workspace, typed config, redacted logging, CI, canonical encoding + strict validation | ✅ (CI defined, not yet run on GitHub) |
| P2 | Crypto adapters (ML-KEM/ML-DSA/AES-GCM/HKDF), identity fingerprints, encrypted store | ✅ (seed fixture pinned; official ACVP KATs ⬜) |
| P3 | Authenticated handshake state machines + negative tests (tamper/replay/reflection/downgrade/restart) | ✅ local tests; 🚧 independent crypto review |
| P4 | Relay (opaque, bounded, authed) + client lifecycle; two-client demo over relay | ✅ live demo PASSED |
| P5 | Desktop experience: onboarding/fingerprint/verify/conversation/status/warnings | ◐ loopback web UI + CLI (no Tauri shell; a11y basics done, full audit ⬜) |
| P6 | Security/reliability review, property/mutation tests, fuzz targets, dependency checks | ◐ mutation sweep + fuzz targets done; `cargo fuzz/audit/deny` unavailable locally 🚧 |
| P7 | Evaluation: latency/throughput/sizes, ≥20 scenarios | ✅ bench example + 45 tests; throughput over network ◐ (loopback demo only) |
| P8 | Docs/release prep: README/report/demo script/scripts/CI; no auto commit/push | ✅ docs+scripts; commit/push ⬜ awaiting approval |

Resume point: see `docs/PROGRESS.md` and `docs/KNOWN_ISSUES.md`.
