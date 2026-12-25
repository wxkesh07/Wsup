# Skill: Privacy engineering

- **Trigger:** logging, persistence, relay metadata, telemetry proposals.
- **Inputs:** THREAT_MODEL metadata section; relay/store logging code.
- **Procedure:** metadata minimisation — relay logs only 8-hex routing prefixes + event types + sizes; never payloads/ciphertext/keys; relay retention zero (in-memory); routing IDs are random pseudonyms unrelated to identity keys; state plainly what remains visible (timing, sizes, IPs, routing pairs) — no anonymity claims; any telemetry proposal needs an explicit opt-in decision.
- **Deliverables:** redacted logs verified in demo output; retention notes in docs.
- **Validation:** grep logs/fixtures for secrets; demo relay log review.
- **Failure conditions:** plaintext/ciphertext in logs, persistent relay copies → blocker.
