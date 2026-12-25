# Skill: Applied cryptography

- **Trigger:** key generation, KEM, signatures, AEAD, KDF, randomness, nonce handling.
- **Inputs:** `docs/PROTOCOL.md` suite table; FIPS 203/204 (final 2024-08-13, check CSRC errata); library docs.
- **Procedure:** use maintained libraries only, never invent primitives; domain-separate every key/MAC/signature use; CSPRNG from the OS (`getrandom`); constant-time MAC/tag compares via library `verify_slice`; zeroize shared/ephemeral secrets on drop (best effort, document limits); record audit-status caveats (e.g. ml-dsa "never independently audited").
- **Deliverables:** narrow adapter APIs in `wsup-crypto`, deterministic seed fixtures, decisions entry.
- **Validation:** known-answer/regression pins, tamper tests, handshake negative suite.
- **Failure conditions:** nonce reuse risk, predictable randomness, unauthenticated plaintext path, silent downgrade → abort design, open `KNOWN_ISSUES` entry.
