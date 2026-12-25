//! Client session/trust glue. Transport-agnostic: bytes in, frames out.
//! All cryptography happens in `wsup-crypto`; this layer owns trust
//! policy (PROTOCOL.md §8) and pending-message buffering.

use crate::error::ClientError;
use crate::store::{IdentityStore, TrustOutcome};
use serde::Serialize;
use wsup_core::{Envelope, Kind, MAX_PLAINTEXT_BYTES, Payload, RoutingId};
use wsup_crypto::identity::{fingerprint_display, fingerprint_of};
use wsup_crypto::{IdentityKey, InitiatorSession, ResponderSession};

#[derive(Debug, Clone, Serialize)]
pub struct ReceivedMessage {
    pub from_hex: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub routing_hex: String,
    pub fingerprint: String,
    pub fingerprint_display: String,
    pub transport_connected: bool,
    pub peer_routing_hex: Option<String>,
    /// "unverified" | "verified" | "changed" | "unknown"
    pub peer_trust: String,
    /// "none" | "handshaking" | "established"
    pub session_state: String,
    pub session_id_hex: Option<String>,
    pub pending_count: usize,
}

enum Session {
    Initiator(Box<InitiatorSession>),
    Responder(Box<ResponderSession>),
}

impl Session {
    fn is_confirmed(&self) -> bool {
        match self {
            Session::Initiator(s) => s.is_confirmed(),
            Session::Responder(s) => s.is_confirmed(),
        }
    }
    fn encrypt(&mut self, pt: &[u8]) -> Result<Envelope, ClientError> {
        match self {
            Session::Initiator(s) => Ok(s.encrypt(pt)?),
            Session::Responder(s) => Ok(s.encrypt(pt)?),
        }
    }
    fn decrypt(&mut self, env: &Envelope) -> Result<Vec<u8>, ClientError> {
        match self {
            Session::Initiator(s) => Ok(s.decrypt(env)?),
            Session::Responder(s) => Ok(s.decrypt(env)?),
        }
    }
    fn session_id_hex(&self) -> Option<String> {
        let est = match self {
            Session::Initiator(s) => s.established(),
            Session::Responder(s) => s.established(),
        };
        est.map(|e| wsup_core::hex_encode(e.session_id()))
    }
}

pub struct ClientState {
    store: Box<dyn IdentityStore>,
    identity: IdentityKey,
    transport_connected: bool,
    session: Option<Session>,
    peer_routing: Option<RoutingId>,
    pending: Vec<String>,
    pub received: Vec<ReceivedMessage>,
    pub events: Vec<String>,
}

impl ClientState {
    pub fn new(store: Box<dyn IdentityStore>) -> Result<Self, ClientError> {
        let identity = IdentityKey::from_seed(&store.data().seed).map_err(ClientError::Crypto)?;
        Ok(Self {
            store,
            identity,
            transport_connected: false,
            session: None,
            peer_routing: None,
            pending: Vec::new(),
            received: Vec::new(),
            events: Vec::new(),
        })
    }

    pub fn routing(&self) -> RoutingId {
        self.store.data().routing
    }
    pub fn fingerprint(&self) -> String {
        self.identity.fingerprint()
    }
    pub fn fingerprint_display(&self) -> String {
        fingerprint_display(self.identity.public_key_bytes())
    }
    pub fn set_transport_connected(&mut self, v: bool) {
        self.transport_connected = v;
    }
    pub fn record_event(&mut self, msg: impl Into<String>) {
        self.events.push(msg.into());
        if self.events.len() > 100 {
            let drop_n = self.events.len() - 100;
            self.events.drain(..drop_n);
        }
    }

    fn expected_peer_pk(&self, peer: &RoutingId) -> Option<Vec<u8>> {
        self.store.contact(peer).map(|c| c.public_key.clone())
    }

    /// Pin/check a presented peer key. Changed keys fail closed and
    /// abort any session with that peer.
    fn check_trust(
        &mut self,
        peer: RoutingId,
        presented_pk: &[u8],
    ) -> Result<TrustOutcome, ClientError> {
        let outcome = self.store.pin_contact(peer, presented_pk)?;
        if outcome == TrustOutcome::Changed {
            self.session = None;
            self.record_event("SECURITY: peer identity key changed — handshake refused; use /reset-trust only if you re-verified out-of-band");
            return Err(ClientError::IdentityChanged);
        }
        if outcome == TrustOutcome::NewlyPinnedUnverified {
            self.record_event(format!(
                "new contact pinned UNVERIFIED ({}); compare fingerprints out-of-band before trusting",
                peer.log_prefix()
            ));
        }
        self.peer_routing = Some(peer);
        Ok(outcome)
    }

    /// Begin initiator handshake with `peer` (no-op frames if one is
    /// already running/confirmed with the same peer).
    pub fn start_session(&mut self, peer: RoutingId) -> Result<Vec<Vec<u8>>, ClientError> {
        if self.session.is_some() && self.peer_routing == Some(peer) {
            return Ok(Vec::new());
        }
        self.session = None;
        self.peer_routing = Some(peer);
        let expected = self.expected_peer_pk(&peer);
        let (session, hello) =
            InitiatorSession::new(self.identity.clone(), self.routing(), peer, expected)
                .map_err(ClientError::Crypto)?;
        self.session = Some(Session::Initiator(Box::new(session)));
        self.record_event("handshake started (initiator)");
        Ok(vec![hello.encode()])
    }

    pub fn reset_session(&mut self) {
        self.session = None;
        self.pending.clear();
        self.record_event("session reset");
    }

    /// Queue/send a text message. If no confirmed session exists the
    /// handshake is started (or awaited) and the text is buffered
    /// until key confirmation completes — never sent in plaintext.
    pub fn send_text(&mut self, text: &str) -> Result<Vec<Vec<u8>>, ClientError> {
        if text.len() > MAX_PLAINTEXT_BYTES {
            return Err(ClientError::InvalidInput("message too long".into()));
        }
        if self
            .session
            .as_ref()
            .map(|s| s.is_confirmed())
            .unwrap_or(false)
        {
            let env = self.session.as_mut().unwrap().encrypt(text.as_bytes())?;
            return Ok(vec![env.encode()]);
        }
        self.pending.push(text.to_string());
        match &self.session {
            None => {
                let peer = self.peer_routing.ok_or(ClientError::NoPeer)?;
                self.start_session(peer)
            }
            Some(_) => Ok(Vec::new()),
        }
    }

    fn flush_pending(&mut self) -> Result<Vec<Vec<u8>>, ClientError> {
        let mut frames = Vec::new();
        if !self
            .session
            .as_ref()
            .map(|s| s.is_confirmed())
            .unwrap_or(false)
        {
            return Ok(frames);
        }
        let pending = std::mem::take(&mut self.pending);
        for text in pending {
            let env = self.session.as_mut().unwrap().encrypt(text.as_bytes())?;
            frames.push(env.encode());
        }
        Ok(frames)
    }

    /// Process one inbound frame. Returns outbound frames to relay.
    /// Protocol failures abort the session and return Err; the caller
    /// (transport) records the event and keeps running fail-closed.
    pub fn handle_frame(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, ClientError> {
        let env = Envelope::decode(bytes).map_err(ClientError::Wire)?;
        if env.to != self.routing() {
            self.record_event("rejected frame addressed to another routing id");
            return Err(ClientError::Crypto(
                wsup_crypto::CryptoError::RoutingMismatch,
            ));
        }
        match env.kind {
            Kind::Hello => {
                let Payload::Hello { initiator_pk, .. } = env.payload()? else {
                    return Err(ClientError::Crypto(
                        wsup_crypto::CryptoError::UnexpectedMessage,
                    ));
                };
                self.check_trust(env.from, &initiator_pk)?;
                if self.session.is_some() {
                    // Single-session MVP: refuse concurrent handshakes.
                    self.record_event("rejected: session already in progress");
                    return Err(ClientError::Crypto(
                        wsup_crypto::CryptoError::UnexpectedMessage,
                    ));
                }
                let expected = self.expected_peer_pk(&env.from);
                let mut responder = ResponderSession::new(self.identity.clone(), self.routing());
                let challenge = responder
                    .handle_hello(&env, expected.as_deref())
                    .map_err(ClientError::Crypto)?;
                self.session = Some(Session::Responder(Box::new(responder)));
                self.record_event("handshake in progress (responder)");
                Ok(vec![challenge.encode()])
            }
            Kind::Challenge => {
                let Payload::Challenge { responder_pk, .. } = env.payload()? else {
                    return Err(ClientError::Crypto(
                        wsup_crypto::CryptoError::UnexpectedMessage,
                    ));
                };
                self.check_trust(env.from, &responder_pk)?;
                let result = match &mut self.session {
                    Some(Session::Initiator(initiator)) => initiator
                        .handle_challenge(&env)
                        .map_err(ClientError::Crypto),
                    _ => Err(ClientError::Crypto(
                        wsup_crypto::CryptoError::UnexpectedMessage,
                    )),
                };
                match result {
                    Ok(response) => {
                        self.record_event("awaiting responder key confirmation");
                        Ok(vec![response.encode()])
                    }
                    Err(e) => {
                        self.session = None; // fail closed: abort handshake
                        Err(e)
                    }
                }
            }
            Kind::Response => {
                let result = match &mut self.session {
                    Some(Session::Responder(responder)) => {
                        responder.handle_response(&env).map_err(ClientError::Crypto)
                    }
                    _ => Err(ClientError::Crypto(
                        wsup_crypto::CryptoError::UnexpectedMessage,
                    )),
                };
                match result {
                    Ok(finished) => {
                        self.record_event(
                            "session established (responder); peer authenticated by signature",
                        );
                        let mut frames = vec![finished.encode()];
                        frames.extend(self.flush_pending()?);
                        Ok(frames)
                    }
                    Err(e) => {
                        self.session = None; // fail closed: abort handshake
                        Err(e)
                    }
                }
            }
            Kind::Finished => {
                let result = match &mut self.session {
                    Some(Session::Initiator(initiator)) => {
                        initiator.handle_finished(&env).map_err(ClientError::Crypto)
                    }
                    _ => Err(ClientError::Crypto(
                        wsup_crypto::CryptoError::UnexpectedMessage,
                    )),
                };
                match result {
                    Ok(()) => {
                        self.record_event(
                            "session established (initiator); peer authenticated by signature",
                        );
                        self.flush_pending()
                    }
                    Err(e) => {
                        self.session = None; // fail closed: abort handshake
                        Err(e)
                    }
                }
            }
            Kind::Data => {
                let Some(session) = &mut self.session else {
                    self.record_event("rejected data with no session");
                    return Err(ClientError::Crypto(
                        wsup_crypto::CryptoError::UnexpectedMessage,
                    ));
                };
                let pt = session.decrypt(&env)?;
                let text = String::from_utf8(pt)
                    .map_err(|_| ClientError::InvalidInput("non-utf8 message".into()))?;
                self.received.push(ReceivedMessage {
                    from_hex: env.from.to_hex(),
                    text,
                });
                Ok(Vec::new())
            }
        }
    }

    /// Mark the pinned contact verified after the user compares
    /// fingerprints out-of-band. `provided` is the hex fingerprint the
    /// user saw on the other device (spaces/case-insensitive).
    pub fn mark_peer_verified(
        &mut self,
        peer: RoutingId,
        provided: &str,
    ) -> Result<(), ClientError> {
        let contact = self
            .store
            .contact(&peer)
            .ok_or_else(|| ClientError::InvalidInput("unknown contact".into()))?;
        let expected = fingerprint_of(&contact.public_key);
        let normalized: String = provided
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if normalized != expected {
            return Err(ClientError::FingerprintMismatch);
        }
        self.store.mark_verified(&peer)?;
        self.record_event("contact marked VERIFIED after fingerprint comparison");
        Ok(())
    }

    pub fn reset_trust(&mut self, peer: RoutingId) -> Result<(), ClientError> {
        self.store.reset_contact(&peer)?;
        if self.peer_routing == Some(peer) {
            self.session = None;
            self.pending.clear();
        }
        self.record_event("trust for contact reset (next handshake pins anew as UNVERIFIED)");
        Ok(())
    }

    pub fn peer_trust_label(&self) -> String {
        match self.peer_routing {
            None => "unknown".to_string(),
            Some(peer) => match self.store.contact(&peer) {
                Some(c) if c.verified => "verified".to_string(),
                Some(_) => "unverified".to_string(),
                None => "unknown".to_string(),
            },
        }
    }

    pub fn status(&self) -> Status {
        let (state, sid) = match &self.session {
            None => ("none", None),
            Some(s) if s.is_confirmed() => ("established", s.session_id_hex()),
            Some(_) => ("handshaking", None),
        };
        Status {
            routing_hex: self.routing().to_hex(),
            fingerprint: self.fingerprint(),
            fingerprint_display: self.fingerprint_display(),
            transport_connected: self.transport_connected,
            peer_routing_hex: self.peer_routing.map(|r| r.to_hex()),
            peer_trust: self.peer_trust_label(),
            session_state: state.to_string(),
            session_id_hex: sid,
            pending_count: self.pending.len(),
        }
    }

    pub fn store(&self) -> &dyn IdentityStore {
        &*self.store
    }
}
