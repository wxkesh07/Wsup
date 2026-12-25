# Skill: Identity and trust

- **Trigger:** identity keys, fingerprints, contact pinning, verification UX.
- **Inputs:** PROTOCOL.md §8; `wsup-client/src/store.rs` + `state.rs`.
- **Procedure:** fingerprint = SHA-256(domain‖pk), shown grouped; first-seen key pinned UNVERIFIED (TOFU) with impersonation warning; VERIFIED only after explicit out-of-band fingerprint comparison; changed key for a pinned routing id fails closed until explicit reset; never render a verified badge for unverified/changed states.
- **Deliverables:** trust-state logic + tests (pin/change/verify/reset), UI distinctions.
- **Validation:** tests for changed-key refusal and wrong-fingerprint rejection; demo shows unverified→verified transition.
- **Failure conditions:** auto-accepting a changed key, or TOFU presented as trust → release blocker.
