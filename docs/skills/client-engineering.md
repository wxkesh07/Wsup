# Skill: Client engineering

- **Trigger:** session glue, CLI/UI behaviour.
- **Inputs:** `wsup-client/src/state.rs` (transport-agnostic core), `transport.rs` driver.
- **Procedure:** keep state machine transport-free (bytes in, frames out) so tests need no sockets; buffer outgoing text until key confirmation (never send pre-confirmation); abort session state on handshake auth failure; IPC = loopback HTTP API to the local Rust process only (allowlisted endpoints, no shell/remote content).
- **Deliverables:** ClientState + CLI + UI sharing one driver; e2e test over real relay.
- **Validation:** `wsup-client/tests/e2e.rs`, live demo script.
- **Failure conditions:** crypto logic duplicated in JS, plaintext sent before confirmation → blocker.
