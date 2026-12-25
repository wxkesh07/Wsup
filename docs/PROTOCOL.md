# WSUP Protocol Specification v1 — EXPERIMENTAL

**Status: experimental research design. Not independently reviewed.
Not for production use. Local loopback demonstration only.**

This document was written *before* the handshake code, per the design
gate. The construction follows the well-known signed ephemeral-KEM
pattern (the same shape as TLS 1.3's authenticated key exchange:
ephemeral key establishment + long-term identity signatures over the
full transcript + Finished key confirmation), instantiated with NIST
post-quantum primitives. It is **not** a reviewed protocol: no
independent cryptographer has approved this composition. Treat every
security statement below as a *design intent to be verified*, not a
proven property. Independent expert review is required before any
stronger claim.

## 1. Suite and algorithm binding (no negotiation)

Exactly one suite exists in v1. There is no negotiation and therefore
no downgrade surface to negotiate down: any other version/suite byte
string is rejected.

| Item | Choice | Source |
|---|---|---|
| KEM | ML-KEM-768 (category 3) | FIPS 203 (final, 2024-08-13) |
| Signatures (identity) | ML-DSA-65 (category 3) | FIPS 204 (final, 2024-08-13) |
| AEAD | AES-256-GCM, 96-bit nonce, 128-bit tag | NIST SP 800-38D |
| KDF / MAC | HKDF-SHA-256 (RFC 5869), HMAC-SHA-256 (RFC 2104) | IETF RFCs |
| Hash | SHA-256 | FIPS 180-4 |

Suite identifier (bound into every transcript):
`WSUP1-MLKEM768-MLDSA65-AES256GCM-HKDFSHA256`
Protocol version byte: `1`. FIPS 203/204 pages carried errata planning
notes in 2025–2026 (NIST CSRC); implementers must re-check errata
before any release. Library: RustCrypto `ml-kem` 0.3.x and `ml-dsa`
0.1.x — the ml-dsa crate itself warns it has never been independently
audited. Library use ≠ FIPS validation.

ML-KEM only establishes shared secrets; it authenticates nobody.
ML-DSA signatures authenticate only if the signer's public key is
already trusted (see §8). TLS between client and relay, if used, is
transport protection only and is **not** E2EE.

## 2. Roles, keys, identifiers

- Each endpoint has a long-term **identity key**: ML-DSA-65 keypair.
  The 32-byte FIPS 204 seed ξ is the stored secret; the 1952-byte raw
  public key is the identity public key.
- Each endpoint has a random 16-byte **routing ID**, unrelated to its
  identity key (relay-visible pseudonym; rotated only by re-pairing).
- Per handshake, each side generates an **ephemeral** ML-KEM-768
  keypair (1184-byte encapsulation key, 1088-byte ciphertext, 32-byte
  shared secret). Ephemeral decapsulation keys are secrets, used once.
- **Session ID**: 128 bits derived from the master secret (§5).
  Routing IDs and session ID are bound into transcripts and AEAD AD.

Size constants: identity PK 1952 B, signature 3309 B, KEM EK 1184 B,
KEM CT 1088 B, nonce 32 B, finished MAC 32 B, session ID 16 B.

## 3. Wire format (canonical)

All integers big-endian. `bytes(x)` = u32 length prefix + x.
Fixed-size fields (§2 sizes) are length-checked exactly.

Envelope (relay-visible header + opaque body):

```
u8 version=1 | u8 kind | routing_id from(16) | routing_id to(16) | bytes(body)
kind: 1=Hello 2=Challenge 3=Response 4=Finished 5=Data
```

Bodies:

```
Hello:     bytes(suite_id) | bytes(initiator identity PK) | ek_a(1184) | nonce_a(32)
Challenge: bytes(suite_id) | bytes(responder identity PK) | ek_b(1184) | ct_b(1088)
           | nonce_b(32) | sig_b(3309)
Response:  ct_a(1088) | sig_a(3309) | finished_i(32)
Finished:  finished_r(32)
Data:      u64 seq | ciphertext||tag        (AES-GCM output, tag appended)
```

Limits: max frame 256 KiB, max plaintext 16 KiB per Data message.
Decoders must reject over-length, truncated, trailing bytes, wrong
sizes and unknown version/kind (fail closed, no partial parse).

## 4. Handshake (4 flights)

Notation: `i` = initiator, `r` = responder. `H(x)=SHA256(x)`.
Labels are ASCII domain separators, always prefixed by `WSUP1`.

1. **i → r Hello.** i generates ephemeral (dk_a, ek_a) and
   `nonce_a ←$ 32B`. Sends Hello{suite, pk_i, ek_a, nonce_a}.
2. **r → i Challenge.** r checks suite/version, (client layer) checks
   pk_i against trust store (§8). r generates (dk_b, ek_b),
   `nonce_b ←$ 32B`, encapsulates to ek_a → (ct_b, ss_r).
   Transcript T2 (see §5). `sig_b = Sign_r("WSUP1 sig responder v1" || T2)`.
   Sends Challenge{suite, pk_r, ek_b, ct_b, nonce_b, sig_b}.
3. **i → r Response.** i checks suite/version and pk_r against trust
   store, verifies sig_b over T2, decapsulates ct_b → ss_r.
   i encapsulates to ek_b → (ct_a, ss_i). Transcript T3 = T2||ct_a.
   `sig_a = Sign_i("WSUP1 sig initiator v1" || T3)`.
   Derives keys (§5), `finished_i = HMAC(fin_key_i, T3)`.
   Sends Response{ct_a, sig_a, finished_i}. i is now key-established
   but not yet *confirmed-established* on its side.
4. **r → i Finished.** r verifies sig_a over T3, decapsulates ct_a →
   ss_i, derives same keys, verifies finished_i (constant-time).
   r computes `finished_r = HMAC(fin_key_r, T3)` and sends Finished.
   r is Established. i verifies finished_r; i is Established.

Any deviation (bad sig, bad MAC, wrong kind for state, wrong routing
IDs, identity-key change, unknown version/suite) aborts the handshake
and zeroizes ephemeral/shared secrets. No retry with weaker settings
exists.

## 5. Transcript and key derivation

Transcript is the canonical concatenation (each `bytes()` length-prefixed):

```
T1 = "WSUP1 transcript v1" || suite || pk_i || pk_r? (pk_r unknown at step1)
```

Precisely, incrementally:

```
T1 = dom("transcript") || bytes(suite) || bytes(pk_i) || ek_a || nonce_a
     || routing_i || routing_r
T2 = T1 || bytes(pk_r) || ek_b || ct_b || nonce_b
T3 = T2 || ct_a
transcript_hash = H(T3)          (32B)
```

Note pk_r enters at T2; signatures at step 2 cover T2, at step 3 cover
T3. Both identity keys, both ephemeral keys, both nonces, both
ciphertexts, both routing IDs and the suite are thus bound before any
traffic key is used. Role labels ("initiator"/"responder") in the two
signature domains and in directional key labels prevent reflection:
a Challenge cannot be replayed as a Response (different kind, sizes
and signature domain).

Key derivation (HKDF-SHA-256):

```
PRK = HKDF-Extract(salt=transcript_hash,
                   IKM = ss_r || ss_i)     (responder's ss first, fixed order)
K(label) = HKDF-Expand(PRK, label || transcript_hash, 32)
session_id = K("WSUP1 session id v1")[0..16]
key_i2r    = K("WSUP1 traffic initiator v1")
key_r2i    = K("WSUP1 traffic responder v1")
fin_key_i  = K("WSUP1 finished initiator v1")
fin_key_r  = K("WSUP1 finished responder v1")
```

ML-KEM decapsulation with a tampered ciphertext yields a *wrong*
secret (implicit rejection), not an error — detection happens via
sig/finished verification, which is why both are mandatory.

## 6. Data plane

- Directional AES-256-GCM keys (§5). Each direction has its own seq.
- Nonce = `0x00000000 || u64be(seq)`, seq starts at 0, increments by 1
  per message, sender-side only. Keys are per-session and sessions are
  never resumed, so (key, nonce) reuse cannot occur in-protocol.
  Seq overflow (2⁶⁴) is unreachable before key rotation policy (§7).
- AD = `"WSUP1 data v1" || session_id || u64be(seq) || from || to`.
- **Strict in-order delivery**: receiver requires seq == expected,
  else rejects (replay, reorder, loss all fail closed). A rejected
  Data message does not advance state; repeated failure requires a
  fresh handshake. This trades availability for simplicity and is a
  documented MVP limitation (TCP-ordered WebSocket transport makes
  in-order the common case).
- Empty plaintext, >16 KiB plaintext, and tag failures are rejected.

## 7. Replay, restart, rotation, expiry

- Handshake replay: old Hello/Challenge/Response replayed into a new
  session fails signature/transcript verification (fresh nonces and
  ephemeral keys change T2/T3) or derives different keys whose
  Finished MACs fail.
- Data replay across restart: new session ⇒ new keys + session_id ⇒
  AEAD verification fails. Within a session: strict seq ⇒ replay fails.
- Restart = new handshake always. No session resumption, no persisted
  traffic keys, no persisted seq state (hence no nonce-reuse window).
- Key rotation: new handshake replaces all traffic keys. Identity keys
  rotate only via explicit re-pairing (§8). No automatic rotation.
- Expiry: sessions live until disconnect/process exit in the MVP.
  A deployment profile should add idle/absolute expiry; recorded as a
  known limitation, not silently assumed.

## 8. Identity trust bootstrap (explicit, fail-closed)

Signatures prove possession of the private key matching a presented
public key — nothing more. Trust is a client-layer decision:

- **Fingerprint** = SHA-256(`"WSUP1 identity fingerprint v1" || pk`),
  displayed as 64 hex chars in groups of 4.
- First contact: presented pk is *pinned* as **Unverified** (TOFU).
  The UI/CLI must never show "verified" for this state, and must warn
  that first-contact trust is impersonation-vulnerable (an active
  relay/attacker on first contact can substitute their own key).
- **Verified**: user compares fingerprints out-of-band (in person,
  voice, secondary channel) and explicitly marks the contact verified.
- **Changed**: if a pinned pk differs from a later presented pk for
  the same routing ID, the handshake is refused until the user
  explicitly resets trust for that contact. No silent acceptance.

Revocation in the MVP = delete/replace the identity store entry and
re-pair; there is no transparency log or revocation list (limitation).

## 9. Security properties: intended vs established

Intended by design (pending independent review):
mutual authentication conditional on §8 trust; confidentiality and
integrity of Data against a malicious relay/network (AEAD + signed
transcript); replay/reorder/reflection/downgrade rejection (§§4–7).

Forward secrecy: *intended* for completed sessions — ephemeral
decapsulation keys and shared secrets are single-use and zeroized on
use (zeroization is best-effort; see THREAT_MODEL on memory limits).
Static identity keys are signing-only and never decrypt traffic, so
later identity-key compromise does not by itself decrypt recorded
past sessions *iff* ephemeral secrets were actually erased. This must
not be marketed as proven FS until reviewed and tested on the target
platform.

**Not provided:** post-compromise security / ratcheting (no DH ratchet;
healing only via a fresh handshake, and a compromised identity key
still permits impersonation until re-pairing); anonymity/metadata
protection (relay sees routing IDs, timing, sizes, IP addresses);
availability against a malicious relay (it can drop/delay); group
messaging; file transfer.

## 10. Failure handling

All parse/auth failures return typed errors, abort the operation, and
zeroize transient secrets. No plaintext is released on partial
verification. Unexpected message kind for current state is an error.
Errors surfaced to users are generic ("message rejected") with detail
in local redacted logs only.

## 11. Design-review gate

☐ Independent cryptographer review of §§4–6 composition
☐ Interop/KAT vectors for ML-KEM-768 / ML-DSA-65 from official sources
☐ Side-channel & zeroization assessment on target platforms
☐ Decision: adopt a reviewed PQ ratchet (e.g. PQXDH lineage) or justify

Until checked, this protocol stays local-only experimental code.
