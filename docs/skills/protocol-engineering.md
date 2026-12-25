# Skill: Protocol engineering

- **Trigger:** wire format, handshake, state machine, versioning changes.
- **Inputs:** `docs/PROTOCOL.md` (§§3–7), existing tests in `wsup-crypto/tests/handshake.rs`.
- **Procedure:** spec first, code second; canonical length-prefixed encoding; bind suite+version+transcript+roles into every signature/MAC; explicit state transitions; reject unexpected kinds for the current state; no negotiation in v1 (exact suite match only); replay policy via fresh nonces + strict sequence numbers.
- **Deliverables:** PROTOCOL.md diff, state-machine tests (tamper/replay/reflection/downgrade/wrong-recipient/restart).
- **Validation:** full scenario suite passes; cross-session replay demonstrably fails.
- **Failure conditions:** any segment of transcript not bound, claim of FS/PCS beyond §9, missing key confirmation → design gate (independent review) before merging.
