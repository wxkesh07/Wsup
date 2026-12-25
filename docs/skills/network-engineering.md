# Skill: Network engineering

- **Trigger:** relay transport, reconnect/backpressure/rate-limit changes.
- **Inputs:** PROTOCOL.md §3 limits; relay code in `wsup-relay`.
- **Procedure:** loopback default; token auth before WS upgrade (header, not query); cap frame size at both WebSocket and app layer; bounded per-client queues and mailboxes; per-connection rate window; spoofed `from` = disconnect; reconnect always means a fresh handshake (no session resumption); TLS if ever added is transport-only, never a substitute for E2EE.
- **Deliverables:** relay behaviour + tests (auth, opacity, spoof, rate/size).
- **Validation:** relay test suite; demo relay log contains only routing-prefix metadata.
- **Failure conditions:** unbounded queues, payload logging, trusting relay-supplied headers → fix before demo.
