# Skill: Supply chain

- **Trigger:** dependency additions/upgrades, releases.
- **Inputs:** `Cargo.lock`, `deny.toml`, docs/DEPENDENCIES.md (cargo tree inventory).
- **Procedure:** pin via lockfile; prefer maintained RustCrypto/IETF crates; assess audit status honestly (ml-dsa unaudited warning); run `cargo audit`/`cargo deny` when available, record unavailability otherwise; keep licence inventory; reproducible build = locked deps + documented toolchain (incl. Windows dlltool note for getrandom 0.4).
- **Deliverables:** lockfile, deny.toml, dependency inventory.
- **Validation:** `cargo tree` diff reviewed on upgrades; CI audit job where configured.
- **Failure conditions:** unpinned/git deps without review, known-vuln advisories ignored → block release.
