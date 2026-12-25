import { useCallback, useEffect, useRef, useState } from "react";
import { api, onChanged } from "./api";
import type { ContactDto, ReceivedMessage, StatusDto, StoreMode } from "./types";

function Pill({ label, tone }: { label: string; tone: "ok" | "warn" | "bad" | "neutral" }) {
  return <span className={`pill ${tone}`}>{label}</span>;
}

export default function App() {
  const [status, setStatus] = useState<StatusDto | null>(null);
  const [contacts, setContacts] = useState<ContactDto[]>([]);
  const [messages, setMessages] = useState<ReceivedMessage[]>([]);
  const [events, setEvents] = useState<string[]>([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  // onboarding / unlock
  const [createMode, setCreateMode] = useState<StoreMode>("keyring");
  const [createPass, setCreatePass] = useState("");
  const [unlockPass, setUnlockPass] = useState("");

  // relay + chat
  const [relayUrl, setRelayUrl] = useState("ws://127.0.0.1:8788/ws");
  const [relayToken, setRelayToken] = useState("");
  const [peerHex, setPeerHex] = useState("");
  const [messageText, setMessageText] = useState("");

  // verification
  const [verifyPeer, setVerifyPeer] = useState("");
  const [verifyFp, setVerifyFp] = useState("");

  // migration
  const [migratePass, setMigratePass] = useState("");

  const refresh = useCallback(async () => {
    try {
      const s = await api.appStatus();
      setStatus(s);
      if (s.unlocked) {
        const [c, m, e] = await Promise.all([
          api.listContacts().catch(() => [] as ContactDto[]),
          api.listMessages().catch(() => [] as ReceivedMessage[]),
          api.listEvents().catch(() => [] as string[]),
        ]);
        setContacts(c);
        setMessages(m);
        setEvents(e);
        if (s.peer_routing_hex && !peerHex) setPeerHex(s.peer_routing_hex);
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 1500);
    let unlisten: (() => void) | undefined;
    void onChanged(() => void refresh()).then((fn) => {
      unlisten = fn;
    });
    return () => {
      window.clearInterval(timer);
      unlisten?.();
    };
  }, [refresh]);

  async function act(label: string, fn: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await fn();
      setNotice(label);
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  }

  async function copyText(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setNotice("Copied to clipboard.");
    } catch {
      setNotice("Clipboard unavailable — select the text manually.");
    }
  }

  const messagesEndRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages]);

  if (!status) {
    return (
      <main className="center">
        <p className="muted">Starting WSUP…</p>
        {error && <p role="alert" className="error">{error}</p>}
      </main>
    );
  }

  if (!status.unlocked) {
    return (
      <main className="center">
        <div className="card narrow">
          <h1>WSUP</h1>
          <p className="muted">
            Experimental post-quantum messaging research prototype. Not audited,
            not production-grade. Keys never leave this device's Rust process.
          </p>
          {error && <p role="alert" className="error">{error}</p>}
          {notice && <p role="status" className="notice">{notice}</p>}

          <h2>Create a new identity</h2>
          <div role="radiogroup" aria-label="Storage mode" className="segmented">
            <label>
              <input
                type="radio"
                name="mode"
                value="keyring"
                checked={createMode === "keyring"}
                onChange={() => setCreateMode("keyring")}
              />
              OS keyring (recommended)
            </label>
            <label>
              <input
                type="radio"
                name="mode"
                value="passphrase"
                checked={createMode === "passphrase"}
                onChange={() => setCreateMode("passphrase")}
              />
              Passphrase-encrypted file
            </label>
          </div>
          <p className="muted small">
            {createMode === "keyring"
              ? "A random wrapping key is stored in your OS credential store (Windows Credential Manager / macOS Keychain / Linux Secret Service). Your identity seed file stays encrypted; no passphrase to type."
              : "Your identity seed is encrypted with a key derived from your passphrase (Argon2id). You will need it at every unlock."}
          </p>
          {createMode === "passphrase" && (
            <label>
              New passphrase
              <input
                type="password"
                value={createPass}
                autoComplete="new-password"
                onChange={(e) => setCreatePass(e.target.value)}
                placeholder="At least 8 characters — use a long one"
              />
            </label>
          )}
          <button
            type="button"
            disabled={busy || (createMode === "passphrase" && createPass.length < 8)}
            onClick={() =>
              void act("Identity created.", () =>
                api.createIdentity(createMode, createMode === "passphrase" ? createPass : undefined),
              )
            }
          >
            Create identity
          </button>

          <h2>Unlock existing identity</h2>
          <label>
            Passphrase (only for passphrase-mode stores)
            <input
              type="password"
              value={unlockPass}
              autoComplete="current-password"
              onChange={(e) => setUnlockPass(e.target.value)}
              placeholder="Leave blank for keyring stores"
            />
          </label>
          <button
            type="button"
            disabled={busy}
            onClick={() => void act("Unlocked.", () => api.unlockIdentity(unlockPass || undefined))}
          >
            Unlock
          </button>
        </div>
      </main>
    );
  }

  const transportTone = status.transport_connected ? "ok" : "bad";
  const sessionTone = status.session_state === "established" ? "ok" : status.session_state === "handshaking" ? "warn" : "neutral";
  const trustTone = status.peer_trust === "verified" ? "ok" : status.peer_trust === "unverified" ? "warn" : "neutral";
  const changedWarning = events.some((e) => e.includes("identity key changed"));

  return (
    <main className="shell">
      <header className="topbar">
        <div>
          <h1>WSUP</h1>
          <p className="muted small">v0.2.0-alpha · experimental · not independently audited</p>
        </div>
        <div className="pills" aria-label="Security status">
          <Pill label={status.transport_connected ? "Transport: relay connected" : "Transport: disconnected"} tone={transportTone} />
          <Pill label={`Encrypted session: ${status.session_state}`} tone={sessionTone} />
          <Pill label={`Identity trust: ${status.peer_trust}`} tone={trustTone} />
        </div>
      </header>

      {changedWarning && (
        <p role="alert" className="error">
          SECURITY WARNING: a peer identity key has changed. Handshakes with that peer are refused
          until you re-verify their fingerprint out-of-band and use Reset trust.
        </p>
      )}
      {error && <p role="alert" className="error">{error}</p>}
      {notice && <p role="status" className="notice">{notice}</p>}

      <div className="grid">
        <aside className="column">
          <section className="card" aria-labelledby="id-h">
            <h2 id="id-h">Your identity</h2>
            <label>Routing ID — give this to your peer</label>
            <div className="row">
              <code className="mono grow">{status.routing_hex}</code>
              <button type="button" className="secondary" onClick={() => void copyText(status.routing_hex ?? "")}>Copy</button>
            </div>
            <label>Fingerprint — read this out-of-band (voice / in person)</label>
            <div className="fingerprint">{status.fingerprint_display}</div>
            <div className="row">
              <button type="button" className="secondary" onClick={() => void copyText(status.fingerprint ?? "")}>Copy fingerprint</button>
            </div>
            <p className="muted small">Store mode: {status.store_mode ?? "unknown"}. Session: {status.session_id_hex ? status.session_id_hex : "—"}</p>
          </section>

          <section className="card" aria-labelledby="relay-h">
            <h2 id="relay-h">Relay connection</h2>
            <label htmlFor="relay-url">Relay WebSocket URL</label>
            <input id="relay-url" type="text" value={relayUrl} onChange={(e) => setRelayUrl(e.target.value)} />
            <label htmlFor="relay-token">Relay token (session only — never saved)</label>
            <input id="relay-token" type="password" value={relayToken} autoComplete="off" onChange={(e) => setRelayToken(e.target.value)} />
            {status.transport_connected ? (
              <button type="button" className="secondary" disabled={busy} onClick={() => void act("Disconnected.", () => api.disconnect())}>
                Disconnect
              </button>
            ) : (
              <button type="button" disabled={busy || !relayToken} onClick={() => void act("Connecting to relay…", () => api.connectRelay(relayUrl, relayToken))}>
                Connect
              </button>
            )}
            <p className="muted small">The relay is untrusted: it forwards opaque envelopes only and sees routing IDs, timing, and sizes.</p>
          </section>

          <section className="card" aria-labelledby="settings-h">
            <h2 id="settings-h">Settings &amp; privacy</h2>
            <p className="muted small">
              Relay token is kept in memory for this session only. Traffic keys are never persisted.
              Migrating storage mode ends the current session; your identity and contacts are preserved.
            </p>
            <label htmlFor="migrate-pass">Passphrase for migration</label>
            <input id="migrate-pass" type="password" value={migratePass} autoComplete="off" onChange={(e) => setMigratePass(e.target.value)} />
            {status.store_mode === "keyring" ? (
              <button type="button" className="secondary" disabled={busy || migratePass.length < 8} onClick={() => void act("Migrated to passphrase mode. Reconnect to the relay.", () => api.migrateToPassphrase(migratePass))}>
                Migrate to passphrase file…
              </button>
            ) : (
              <button type="button" className="secondary" disabled={busy} onClick={() => void act("Migrated to OS keyring mode. Reconnect to the relay.", () => api.migrateToKeyring(migratePass))}>
                Migrate to OS keyring…
              </button>
            )}
            <button type="button" className="secondary" disabled={busy} onClick={() => void act("Session reset.", () => api.resetSession())}>
              Reset session
            </button>
          </section>
        </aside>

        <div className="column">
          <section className="card" aria-labelledby="contacts-h">
            <h2 id="contacts-h">Contacts &amp; verification</h2>
            {contacts.length === 0 ? (
              <p className="muted">No contacts yet. Connect to a relay, enter a peer routing ID below, and start a handshake — the peer is pinned as <strong>UNVERIFIED</strong> until you compare fingerprints out-of-band.</p>
            ) : (
              <ul className="contacts">
                {contacts.map((c) => (
                  <li key={c.routing_hex}>
                    <code className="mono">{c.routing_hex.slice(0, 12)}…</code>{" "}
                    <Pill label={c.verified ? "VERIFIED" : "UNVERIFIED"} tone={c.verified ? "ok" : "warn"} />
                    <span className="muted small">FP {c.fingerprint.slice(0, 8)}…</span>
                    <button type="button" className="secondary compact" onClick={() => { setPeerHex(c.routing_hex); setVerifyPeer(c.routing_hex); }}>
                      Select
                    </button>
                    <button
                      type="button"
                      className="secondary compact danger"
                      onClick={() => void act("Trust reset — next handshake pins anew as UNVERIFIED.", () => api.resetTrust(c.routing_hex))}
                    >
                      Reset trust
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void act("Peer marked VERIFIED.", () => api.markVerified(verifyPeer || peerHex, verifyFp));
              }}
            >
              <label htmlFor="verify-peer">Peer routing ID to verify</label>
              <input id="verify-peer" type="text" value={verifyPeer} onChange={(e) => setVerifyPeer(e.target.value)} placeholder="32 hex chars" />
              <label htmlFor="verify-fp">Fingerprint they read to you (out-of-band)</label>
              <input id="verify-fp" type="text" value={verifyFp} onChange={(e) => setVerifyFp(e.target.value)} placeholder="64 hex chars — spaces ignored" />
              <button type="submit" disabled={busy || !verifyFp.trim()}>Mark verified (fingerprint must match)</button>
            </form>
          </section>

          <section className="card chat" aria-labelledby="chat-h">
            <h2 id="chat-h">Conversation</h2>
            <p className="muted small">
              Peer trust for the current session: <strong>{status.peer_trust}</strong>
              {status.peer_trust === "unverified" && " — a malicious relay could impersonate this peer; verify the fingerprint first."}
              {status.pending_count > 0 && ` · ${status.pending_count} message(s) queued until key confirmation.`}
            </p>
            <div className="messages" aria-live="polite">
              {messages.length === 0 ? (
                <p className="muted">No messages yet.</p>
              ) : (
                messages.map((m, i) => (
                  <div className="msg" key={i}>
                    <div className="msg-from">from <code>{m.from_hex.slice(0, 8)}…</code></div>
                    <div>{m.text}</div>
                  </div>
                ))
              )}
              <div ref={messagesEndRef} />
            </div>
            <form
              className="send-row"
              onSubmit={(e) => {
                e.preventDefault();
                if (!messageText.trim()) return;
                const text = messageText;
                setMessageText("");
                void act("Sent (or queued until session confirms).", () => api.sendMessage(text));
              }}
            >
              <label className="sr-only" htmlFor="msg">Message</label>
              <input id="msg" type="text" value={messageText} onChange={(e) => setMessageText(e.target.value)} placeholder="Type a message — never sent in plaintext" />
              <button type="submit" disabled={busy || !messageText.trim()}>Send</button>
            </form>
            <label htmlFor="peer">Peer routing ID (handshake)</label>
            <div className="row">
              <input id="peer" type="text" value={peerHex} onChange={(e) => setPeerHex(e.target.value)} placeholder="32 hex chars" />
              <button
                type="button"
                className="secondary"
                disabled={busy || !status.transport_connected || peerHex.trim().length !== 32}
                onClick={() => void act("Handshake started.", () => api.startHandshake(peerHex.trim()))}
              >
                Start handshake
              </button>
            </div>
            {events.length > 0 && (
              <>
                <h3>Client events</h3>
                <ul className="events">
                  {events.slice(-8).map((e, i) => (
                    <li key={i}>{e}</li>
                  ))}
                </ul>
              </>
            )}
          </section>
        </div>
      </div>
    </main>
  );
}
