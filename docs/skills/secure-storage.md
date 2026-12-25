# Skill: Secure storage

- **Trigger:** identity/contact persistence changes.
- **Inputs:** `wsup-client/src/store.rs`; KNOWN_ISSUES (keyring status).
- **Procedure:** private seed only inside AES-256-GCM ciphertext under Argon2id key (m=19MiB,t=2,p=1), fresh salt+nonce per save, magic+AD binding; no plaintext fallback (wrong passphrase/corruption fails closed); zeroize plaintext JSON and derived keys; never embed secrets in fixtures/logs; document that file deletion cannot guarantee media erasure.
- **Deliverables:** store roundtrip/tamper/wrong-passphrase tests, no-seed-on-disk assertion.
- **Validation:** `wsup-client/tests/store.rs` green.
- **Failure conditions:** seed bytes found in file/logs, embedded fallback key, password on CLI args → blocker. OS keyring integration is tracked as open work, not silently assumed.
