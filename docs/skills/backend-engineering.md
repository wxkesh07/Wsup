# Skill: Backend engineering

- **Trigger:** relay/world-facing service changes (Axum).
- **Inputs:** relay module structure; privacy rules (no payload retention).
- **Procedure:** typed routing header parsing only (opaque body); explicit error→status mapping; disconnect cleanup of registrations; in-memory bounded mailbox (MVP: zero retention, documented deviation from a SQLite design); structured metadata-only logging via stderr.
- **Deliverables:** relay service + behaviour tests.
- **Validation:** opacity byte-equality test, auth/spoof/oversize tests, demo log review.
- **Failure conditions:** relay gains ability to decrypt or persist payloads, unbounded growth → redesign.
