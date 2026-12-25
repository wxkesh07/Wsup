# Skill: Fuzzing

- **Trigger:** parser/decoder/state-input changes.
- **Inputs:** `fuzz/fuzz_targets/` (decode_envelope, decode_payload); core mutation-sweep test.
- **Procedure:** keep all decoders panic-free and length-capped (1 MiB working bound = MAX_FRAME via Reader limits); run `cargo fuzz` bounded when the tool is installed; land crashers as regression tests (mutation sweep in `wsup-core/tests/encoding.rs`).
- **Deliverables:** fuzz targets (excluded from workspace), corpus notes in FINAL report.
- **Validation:** mutation sweep passes; if `cargo fuzz` unavailable, say so explicitly (current status) — never claim fuzzing ran.
- **Failure conditions:** panic/abort/OOM on malformed input → fix + regression test before merge.
