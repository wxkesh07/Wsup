# WSUP Threat Model

Scope: the v1 Rust prototype (two clients + loopback relay) described in
PROTOCOL.md. This is a research prototype; this document states what is
*designed* to hold and what is explicitly **not** guaranteed.

## Assets

- Identity private seeds (ML-DSA ξ) — long-term, highest value.
- Ephemeral ML-KEM decapsulation keys + shared secrets — per-session.
- Session/traffic keys — per-session.
- Plaintext messages (endpoints only).
- Contact trust state (pinned keys, verified flags).
- Availability of the relay/session.

## Trust boundaries

1. **Endpoint ↔ relay:** relay is *untrusted*. It sees routing IDs,
   timing, frame sizes, connection IPs. It must never see plaintext or
   private keys (it forwards opaque bodies; verified by relay tests).
2. **Endpoint ↔ OS/user:** the local process + OS credential storage are
   trusted. A compromised endpoint voids all guarantees.
3. **Endpoint ↔ storage:** identity store file is untrusted at rest;
   protected by Argon2id + AES-256-GCM. File-system attackers without
   the passphrase get ciphertext only (offline brute-force limited by
   passphrase strength + Argon2 parameters).
4. **Human ↔ fingerprint channel:** out-of-band comparison is the root
   of peer trust. This channel is assumed authentic but inconvenient.

## Attackers

| Attacker | Capabilities | Primary defences | Residual risk |
|---|---|---|---|
| Malicious relay | drop/delay/reorder/replay, substitute ciphertexts/keys, harvest metadata | signed transcript, AEAD, strict seq, Finished MACs | availability loss; metadata exposure |
| Network MITM | same as relay (relay link is ⊥ E2EE) | same as above; TLS optional transport only | metadata |
| Impersonator (first contact) | present own identity key at pairing | fingerprint warning; UNVERIFIED state | **accepted until user verifies OOB** |
| Malicious peer | malformed frames, replay, reflection, downgrade attempts | strict decoders, state machines, fail-closed | session DoS (own session only) |
| Malformed-input attacker | oversized/truncated frames | MAX_FRAME, length caps, panic-free decoders | CPU/log spam bounded by rate limit |
| Stolen device | read disk, run client as user | encrypted store; passphrase required | unlocked/running session exposes plaintext+keys; deletion ≠ forensic erasure |
| Supply-chain attacker | compromised crate | lockfile, deny/audit in CI (when available), minimal deps | ml-dsa/ml-kem unaudited upstream — see KNOWN_ISSUES |

## STRIDE highlights

- **Spoofing:** identity signatures over transcript (needs §8 trust);
  relay `from`-spoofing rejected by connection binding.
- **Tampering:** ML-DSA signatures + AEAD tags + AD binding; any flip fails.
- **Repudiation:** signatures exist, but MVP has no third-party-verifiable
  logging; not a goal.
- **Information disclosure:** E2EE for content; **metadata is disclosed**
  (routing pair, timing, sizes) — no anonymity claim.
- **DoS:** frame/queue/mailbox/rate bounds; malicious relay can always drop.
- **Elevation:** relay token is a shared demo secret, not per-user auth;
  UI server binds loopback only and must never be exposed remotely.

## Explicit non-guarantees

- No anonymity / traffic-analysis resistance.
- No endpoint-compromise or unlocked-device protection.
- No availability against the relay.
- No post-compromise security (no ratchet); a compromised identity key
  enables impersonation until explicit re-pairing.
- Forward secrecy is *intended* via single-use ephemeral keys +
  zeroization, but zeroization in managed memory is best-effort
  (copies may persist in allocator artefacts) — unproven until reviewed.
- First-contact trust without fingerprint comparison is impersonable.
