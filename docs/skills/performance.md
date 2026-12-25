# Skill: Performance

- **Trigger:** algorithm/parameter choices, size/latency questions, release measurements.
- **Inputs:** bench example `crates/wsup-crypto/examples/bench.rs`; FINAL report environment block.
- **Procedure:** measure in release mode on the target machine; report n, p50/p95, hardware/OS/compiler/crate versions; record key/signature/ciphertext/wire sizes from constants+observed frames; compare primitives only like-for-like and label primitive numbers as not-security-evidence.
- **Deliverables:** bench output table in FINAL report; reproducible command.
- **Validation:** re-run command reproduces numbers within noise; no fabricated figures.
- **Failure conditions:** quoting debug timings as representative, or cherry-picked single runs → re-measure with samples.
