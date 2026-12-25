# WSUP external cryptographic reviewer package (v0.2.0-alpha)

Purpose: everything an independent cryptographer needs to review the
WSUP v1 protocol composition and implementation. **No independent review
has occurred yet; this package exists to make one possible.** Nothing
here should be read as a security endorsement.

## Read in this order

1. `docs/PROTOCOL.md` — spec §§1–11. §9 lists intended vs not-provided
   properties; §11 is the (unchecked) design-review gate.
2. `docs/THREAT_MODEL.md` — assets, boundaries, explicit non-guarantees.
3. `docs/CRYPTO_REVIEW_V02.md` — internal review: primitive evidence
   table, 16 findings (R1–R16), forward-secrecy limits, PCS non-goal.
4. `docs/KNOWN_ISSUES.md` — residual risks with severities.

## Code map (security-relevant)

| File | Review focus |
|---|---|
| `crates/wsup-core/src/message.rs` | canonical encoding, fixed sizes, strict decode |
| `crates/wsup-core/src/encoding.rs` | length caps, no trailing bytes, panic-freedom |
| `crates/wsup-crypto/src/session.rs` | handshake state machines, transcript, KDF labels, Finished MACs, seq/nonces |
| `crates/wsup-crypto/src/kem.rs` | ML-KEM adapter, implicit-rejection handling, secret zeroization |
| `crates/wsup-crypto/src/identity.rs` | ML-DSA-65 identity, fingerprint domain separation |
| `crates/wsup-client/src/state.rs` | trust pinning, fail-closed aborts, pending flush only after confirmation |
| `crates/wsup-client/src/store.rs` | Argon2id passphrase file (v1) + OS-keyring wrapping key (v2), migration atomicity, no-silent-downgrade |
| `crates/wsup-relay/src/lib.rs` | header-only parsing, opacity, bounds (relay is untrusted by design) |

## Evidence already produced

- NIST ACVP KATs (FIPS 203 ML-KEM-768: keyGen/encap/decap incl.
  implicit rejection/ekCheck/dkCheck; FIPS 204 ML-DSA-65:
  keyGen/sigGen det+randomized/sigVer) — `crates/wsup-crypto/tests/acvp_vectors.rs`,
  fixtures from usnistgov/ACVP-Server v1.1.0.42 via `scripts/extract_acvp_subset.py`.
  Documented skips: HashML-DSA preHash groups and internal-pure sigVer
  (ml-dsa 0.1.3 API limits), counted in-test.
- AES-256-GCM Wycheproof subset (66 cases) and HKDF-SHA-256 RFC 5869
  cases 1–3 — `crates/wsup-crypto/tests/kat_standard.rs`.
- 29 protocol scenario tests (tamper/replay/reflection/downgrade/
  wrong-recipient/restart/pre-confirmation/identity-change) —
  `crates/wsup-crypto/tests/handshake.rs`.
- Fuzz targets + mutation sweep; cargo-audit/deny results in the final
  development report.

## Questions for the reviewer (non-exhaustive)

1. Is the signed-ephemeral-KEM composition (§§4–5) sound as specified,
   including HKDF salt=transcript_hash and IKM ordering (ss_r‖ss_i)?
2. Are Finished MACs + signatures sufficient key confirmation given
   ML-KEM implicit rejection?
3. Does strict in-order seq + AD binding fully exclude replay/reflection
   under a malicious relay that can drop/delay/reorder?
4. Forward-secrecy claim scope given best-effort zeroization (CRYPTO_REVIEW
   §FS) — what evidence would you require?
5. Identity bootstrap (TOFU pinning + OOB fingerprint) — acceptable for a
   research prototype, and what must change before any wider release?
6. Should v2 adopt a reviewed PQ ratchet (e.g. PQXDH lineage) instead of
   extending this handshake?

## Reviewer independence note

Please record: reviewer identity/qualifications, scope reviewed, findings
with severity, and whether the FS statement in PROTOCOL.md §9 / CRYPTO_REVIEW
is accurate as written. Until such a review exists, WSUP must be described
exactly as the README describes it: experimental, unaudited, local-only.
