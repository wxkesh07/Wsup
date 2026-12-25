# Wsup

**Experimental local research prototype** — post-quantum end-to-end
encrypted messaging between two desktop clients through an untrusted relay,
using ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), AES-256-GCM and
HKDF-SHA-256.

> ⚠️ Not audited, not production-grade, **not "quantum-proof"**. The
> handshake composition in `docs/PROTOCOL.md` has not had independent
> cryptographic review (see PROTOCOL.md §11). Local loopback use only.

## What works today

- Two independent clients establish an authenticated, encrypted session
  and exchange text through a relay that only ever sees opaque envelopes
  (plus routing/timing/size metadata — no anonymity is claimed).
- Identity fingerprints with explicit **Unverified → Verified** states;
  changed peer keys fail closed until you re-verify out-of-band.
- Tampered, replayed, reordered, wrong-recipient and cross-session
  messages are rejected (55 automated tests incl. official NIST ACVP
  known-answer vectors for ML-KEM-768/ML-DSA-65, two real clients over
  the real relay, and OS-keyring store tests).
- Relay: token-authenticated WebSocket, bounded queues/mailboxes,
  rate-limited, metadata-only logging, zero retention.
- Clients: **Tauri desktop app** (`apps/desktop`, Windows MSI/NSIS
  installers), CLI, and a loopback web UI — all cryptography in Rust;
  the webview performs no cryptography. Identity keys live in the OS
  credential store (Windows Credential Manager verified) with an
  explicit Argon2id passphrase-file fallback and verified migration
  between the two.

## Quick start (Windows / PowerShell)

Prerequisite: Rust stable. On Windows, `getrandom 0.4` needs
`dlltool.exe` on PATH (an existing MSYS2 install works; the scripts add
`C:\msys64\mingw64\bin` session-locally when present — nothing is installed).

```powershell
.\scripts\setup.ps1        # toolchain check + release build
$env:WSUP_RELAY_TOKEN = "pick-a-random-token-16plus-chars"
cargo run --release -p wsup-relay
```

In a second terminal (Alice, UI mode):

```powershell
$env:WSUP_RELAY_TOKEN = "pick-a-random-token-16plus-chars"   # same token
$env:WSUP_PASSPHRASE  = "alice-long-passphrase"
cargo run --release -p wsup-client -- --ui 127.0.0.1:8791 --store .wsup\alice.store
```

In a third terminal (Bob) on port 8792 with a different passphrase/store,
then open both UIs, exchange routing IDs, connect, compare fingerprints
**out-of-band** (voice/in person), mark verified, and chat.

Fully automated version of exactly that flow: `.\scripts\demo.ps1`
(prints `DEMO PASSED`).

CLI mode: run `wsup-client` without `--ui`; commands are `/help`,
`/status`, `/peer <routing-hex>`, `/verify <fingerprint>`, `/reset-trust`,
`/reset-session`, `/quit`. Plain lines are sent as messages (queued until
the encrypted session confirms). Add `--store-mode keyring` for a new
keyring-backed store, or `--migrate-to-keyring` / `--migrate-to-passphrase`
to migrate an existing store explicitly (never silently).

Desktop app (Windows): `.\scripts\build_desktop.ps1` builds the frontend,
the Tauri exe, MSI + NSIS installers and SHA-256 checksums (unsigned —
no code-signing cert; SmartScreen will warn). `.\scripts\verify_install.ps1`
installs, launches, screenshots, and uninstalls to prove the package.
See `docs/RELEASE_GATES.md` for the v0.2.0-alpha gate table (including
what remains BLOCKED: external crypto review, cargo-fuzz on this
toolchain, production claims).

## Verify

```powershell
.\scripts\test.ps1   # fmt --check, clippy -D warnings, cargo test, release build
cargo run --release -p wsup-crypto --example bench   # primitive/handshake timings
```

## Layout

| Path | What |
|---|---|
| `crates/wsup-core` | canonical wire encoding, limits, routing IDs (no crypto) |
| `crates/wsup-crypto` | ML-KEM/ML-DSA/AES-GCM/HKDF adapters, handshake state machines |
| `crates/wsup-relay` | opaque-envelope WebSocket relay (loopback default) |
| `crates/wsup-client` | client state/trust, encrypted identity store, CLI + UI |
| `docs/PROTOCOL.md` | wire protocol spec (read §9/§11 before trusting anything) |
| `docs/THREAT_MODEL.md` | assets, boundaries, explicit non-guarantees |
| `docs/FINAL_DEVELOPMENT_REPORT.md` | results, benchmarks, limitations |
| `docs/skills/` | per-discipline working playbooks used by agents/developers |
| `fuzz/` | cargo-fuzz targets (not run in this environment; see KNOWN_ISSUES) |

## Security model in one paragraph

Identity = long-term ML-DSA-65 key; fingerprint = SHA-256(domain‖pk)
compared out-of-band. Sessions = ephemeral ML-KEM-768 both ways, identity
signatures over the full transcript, Finished MACs for key confirmation,
directional AES-256-GCM keys with sequence-derived nonces and strict
in-order delivery. The relay is assumed malicious; TLS (if added later)
would be transport-only and never a substitute for this E2EE layer.
Forward secrecy is *intended* by single-use ephemeral keys + zeroization
but is **unproven until independently reviewed**; there is no ratchet /
post-compromise security in v1.

## License

Apache-2.0 (see `LICENSE`). Workspace crates declare `MIT OR Apache-2.0`;
the repository LICENSE file is Apache-2.0 — pick per-crate as declared.
