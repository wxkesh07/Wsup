# WSUP v0.2.0-alpha cryptographic review (internal)

Scope: PROTOCOL.md v1 as implemented in `wsup-core`, `wsup-crypto`,
`wsup-client` at commit `b701d78` plus v0.2 changes (ACVP KATs, keyring
store). This is an **internal** review by the implementing team. It is not
an independent external audit and does not establish production-grade
security. Primitive correctness is now evidenced against official vectors;
protocol composition remains unreviewed by external cryptographers.

## Primitive evidence (Phase 1 KATs, `crates/wsup-crypto/tests/`)

| Primitive | Source | Coverage | Result |
|---|---|---|---|
| ML-KEM-768 keyGen | NIST ACVP FIPS 203 (usnistgov/ACVP-Server v1.1.0.42) | 25 vectors (d,z)→ek byte-exact, seed roundtrip | ✅ |
| ML-KEM-768 encap | ACVP FIPS 203 | 25 deterministic (ek,m)→(c,k) byte-exact | ✅ |
| ML-KEM-768 decap | ACVP FIPS 203 | 10 incl. modified-ciphertext implicit rejection byte-exact | ✅ |
| ML-KEM-768 ekCheck/dkCheck | ACVP FIPS 203 VAL | 10+10 accept/reject matches `testPassed` | ✅ |
| ML-DSA-65 keyGen | ACVP FIPS 204 | 25 seed→pk byte-exact | ✅ |
| ML-DSA-65 sigGen | ACVP FIPS 204 | 90: deterministic+randomized × external-pure/internal-mu/internal-pure, byte-exact | ✅ (preHash 30 skipped: crate has no prehash API) |
| ML-DSA-65 sigVer | ACVP FIPS 204 | 30 external-pure/external-mu accept+reject matches | ✅ (preHash 15 + internal-pure 15 skipped: internal-mu construction not exposed by ml-dsa 0.1.3) |
| AES-256-GCM | C2SP Wycheproof (Apache-2.0) subset | 66 cases IV=96/tag=128: valid encrypt byte-exact + decrypt; invalid decrypt rejected | ✅ |
| HKDF-SHA-256 | RFC 5869 App. A cases 1–3 | PRK/OKM constants; OKM byte-exact (incl. empty salt case) | ✅ |

Skipped ACVP groups are counted and asserted in the tests (not silently
dropped). The protocol uses empty-context external Sign/Verify and KEM
encapsulate/decapsulate — exactly the interfaces covered above.

## Protocol review findings

Method: line-by-line review of `session.rs`, `identity.rs`, `kem.rs`,
`message.rs`/`encoding.rs`, `state.rs`, `store.rs`, relay header handling,
against PROTOCOL.md §§4–10; each property mapped to a test.

| # | Area | Finding | Severity | Evidence |
|---|---|---|---|---|
| R1 | Transcript binding | Suite, both identity pks, both ephemeral eks, both nonces, both CTs, both routing IDs bound before traffic keys; role-separated signature domains | OK | tamper tests (sig/ct/finished) all reject |
| R2 | Key confirmation | Finished MACs both directions, HMAC verify_slice (constant-time) | OK | tampered finished_i/r tests |
| R3 | Replay/reorder | Strict per-direction seq; replay, reorder, cross-session and restart replay rejected; old-session data fails under new keys | OK | handshake.rs scenarios 11,12,22,23 |
| R4 | Reflection | Kind+role domain separation; Finished-as-Challenge and Challenge-to-responder rejected | OK | scenarios 15, 28 |
| R5 | Downgrade | Exact version+suite match; no negotiation exists | OK | scenarios 16, 17 |
| R6 | Wrong recipient | AEAD AD binds session_id, seq, from, to; routing mismatch rejected pre-decrypt | OK | scenario 14 |
| R7 | Identity change | Pinned-key mismatch fails closed (both roles, client layer clears session) | OK | scenarios 20, 21 + store tests |
| R8 | Nonce uniqueness | Per-session directional keys; nonce = 0‖seq, seq monotonic, never reused within a session key; restart = new keys | OK | scenario 26 (same plaintext → different ct) |
| R9 | Pre-confirmation data | Neither side encrypts/decrypts before Finished verification | OK | scenario 24 |
| R10 | Failure atomicity | Handshake auth failure aborts client session; AEAD failure does not advance recv_seq | OK | state.rs abort paths; scenario 13 |
| R11 | Finished replay (info) | A replayed Finished to an already-confirmed initiator re-verifies and is a no-op. No state change, no key reuse. | Info | session.rs handle_finished |
| R12 | Responder state overwrite (low) | `ResponderSession::handle_hello` called twice directly would replace ephemeral state; the client layer refuses a second session, so this is unreachable via the app API. Defence-in-depth: session types could consume self on first use. | Low | state.rs single-session guard |
| R13 | Secret lifetimes | Shared secrets & traffic/finished keys zeroize on drop; ML-KEM dk zeroize-on-drop enabled; store plaintext JSON + derived keys zeroized on save. Ephemeral dk held only until use. Best-effort only (allocator copies may persist) — see FS below. | OK w/ limits | kem.rs, session.rs SecretKey, store.rs |
| R14 | IdentityKey cloning | `IdentityKey` derives `Clone`; ClientState clones it per handshake, duplicating expanded signing key in memory. Not secret-leaking outside process, but widens exposure. | Low | identity.rs |
| R15 | HKDF usage | Extract salt = public transcript hash (acceptable: HKDF salt need not be secret; IKM is 64 B of KEM secrets); expand labels domain-separate each key and re-bind transcript hash | OK | PROTOCOL §5; RFC 5869 KATs |
| R16 | Implicit rejection | Tampered KEM CT yields wrong secret (not error); detection via signature + Finished MAC is mandatory in flow and tested | OK | PROTOCOL §5; scenarios 6, 8 |

No critical or high-severity defect was confirmed. R12/R14 are hardening
opportunities, recorded in KNOWN_ISSUES; fixing R12 (consume-once responder)
is planned only if it does not destabilise the frozen protocol behaviour —
the client-layer guard already prevents the path.

## Forward secrecy — precise statement

Intended and implemented: ephemeral ML-KEM decapsulation keys are
single-use, dropped immediately after decapsulation, shared secrets are
zeroized after derivation, traffic keys exist only in memory for the
session, and nothing session-related is persisted. Identity keys are
signing-only and cannot decrypt recorded sessions.

Limits: zeroization is best-effort in a managed runtime (compiler/allocator
copies may persist); a process crash/core dump during a session can expose
live keys; the peer's ephemeral dk exists until its decapsulation point.
FS is therefore a design property with supporting implementation hygiene,
**not** a proven guarantee. Independent review should assess memory
handling on each platform.

## Post-compromise security — explicit non-goal in v1

There is no ratchet. Compromise of a session's traffic keys exposes that
session (strict seq limits replay but not decryption of recorded frames
from that session). Compromise of an identity key enables impersonation
until the contact re-pairs with a verified new key (changed-key alarm is
the detection mechanism). A fresh handshake restores confidentiality for
new sessions only if the identity key itself is clean. Any PCS claim
requires a ratcheting protocol change (e.g. PQXDH-lineage) and re-review.

## Residual risks carried forward

Unaudited upstream crates (mitigated for primitive correctness by ACVP
KATs above, not eliminated); unreviewed protocol composition; best-effort
zeroization; single-session client; no session expiry; strict-order
delivery. See KNOWN_ISSUES.md and the external reviewer package
(`docs/REVIEW_PACKAGE.md`).
