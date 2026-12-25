//! Experimental handshake state machines (PROTOCOL.md §§4–6).
//!
//! DESIGN GATE: this composition is unreviewed research code. Do not
//! describe it as secure beyond the properties/protocol caveats in
//! PROTOCOL.md §9/§11.

use crate::error::CryptoError;
use crate::identity::{IdentityKey, verify};
use crate::kem::{
    KemDecapsulationKey, SharedSecret, decapsulate, encapsulate, generate_keypair,
    parse_encapsulation_key,
};
use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use wsup_core::{
    AEAD_NONCE_BYTES, DOM_DATA_AD, DOM_FINISHED_INITIATOR, DOM_FINISHED_RESPONDER, DOM_SESSION_ID,
    DOM_SIG_INITIATOR, DOM_SIG_RESPONDER, DOM_TRAFFIC_INITIATOR, DOM_TRAFFIC_RESPONDER,
    DOM_TRANSCRIPT, Envelope, Kind, MAX_PLAINTEXT_BYTES, Payload, RoutingId, SESSION_ID_BYTES,
    SUITE_ID, Writer,
};
use zeroize::Zeroize;

/// A traffic/finished key that zeroizes on drop (best effort).
#[derive(Clone)]
pub struct SecretKey(pub [u8; 32]);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(redacted)")
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn random_bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| CryptoError::Randomness)?;
    Ok(b)
}

fn transcript_t1(
    initiator_pk: &[u8],
    ek_a: &[u8],
    nonce_a: &[u8],
    routing_i: &RoutingId,
    routing_r: &RoutingId,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_fixed(DOM_TRANSCRIPT);
    w.put_bytes(SUITE_ID);
    w.put_bytes(initiator_pk);
    w.put_fixed(ek_a);
    w.put_fixed(nonce_a);
    w.put_fixed(&routing_i.0);
    w.put_fixed(&routing_r.0);
    w.bytes()
}

fn transcript_t2(
    t1: &[u8],
    responder_pk: &[u8],
    ek_b: &[u8],
    ct_b: &[u8],
    nonce_b: &[u8],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_fixed(t1);
    w.put_bytes(responder_pk);
    w.put_fixed(ek_b);
    w.put_fixed(ct_b);
    w.put_fixed(nonce_b);
    w.bytes()
}

fn transcript_t3(t2: &[u8], ct_a: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(t2.len() + ct_a.len());
    v.extend_from_slice(t2);
    v.extend_from_slice(ct_a);
    v
}

pub struct DerivedKeys {
    pub session_id: [u8; SESSION_ID_BYTES],
    pub key_i2r: SecretKey,
    pub key_r2i: SecretKey,
    pub fin_key_i: SecretKey,
    pub fin_key_r: SecretKey,
}

fn expand_key(
    hk: &Hkdf<Sha256>,
    label: &[u8],
    transcript_hash: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let mut info = Vec::with_capacity(label.len() + 32);
    info.extend_from_slice(label);
    info.extend_from_slice(transcript_hash);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out)
        .map_err(|_| CryptoError::Internal)?;
    Ok(out)
}

/// PROTOCOL.md §5: PRK = Extract(salt=transcript_hash, IKM=ss_r||ss_i).
fn derive_keys(
    ss_r: &SharedSecret,
    ss_i: &SharedSecret,
    transcript_hash: &[u8; 32],
) -> Result<DerivedKeys, CryptoError> {
    let mut ikm = Vec::with_capacity(64);
    ikm.extend_from_slice(ss_r.as_bytes());
    ikm.extend_from_slice(ss_i.as_bytes());
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), &ikm);
    ikm.zeroize();
    let sid_full = expand_key(&hk, DOM_SESSION_ID, transcript_hash)?;
    let mut session_id = [0u8; SESSION_ID_BYTES];
    session_id.copy_from_slice(&sid_full[..SESSION_ID_BYTES]);
    Ok(DerivedKeys {
        session_id,
        key_i2r: SecretKey(expand_key(&hk, DOM_TRAFFIC_INITIATOR, transcript_hash)?),
        key_r2i: SecretKey(expand_key(&hk, DOM_TRAFFIC_RESPONDER, transcript_hash)?),
        fin_key_i: SecretKey(expand_key(&hk, DOM_FINISHED_INITIATOR, transcript_hash)?),
        fin_key_r: SecretKey(expand_key(&hk, DOM_FINISHED_RESPONDER, transcript_hash)?),
    })
}

fn finished_mac(key: &[u8; 32], transcript_hash: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| CryptoError::Internal)?;
    mac.update(transcript_hash);
    Ok(mac.finalize().into_bytes().into())
}

fn verify_finished(
    key: &[u8; 32],
    transcript_hash: &[u8; 32],
    presented: &[u8],
) -> Result<(), CryptoError> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| CryptoError::Internal)?;
    mac.update(transcript_hash);
    mac.verify_slice(presented)
        .map_err(|_| CryptoError::BadFinished)
}

fn data_ad(
    session_id: &[u8; SESSION_ID_BYTES],
    seq: u64,
    from: &RoutingId,
    to: &RoutingId,
) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_fixed(DOM_DATA_AD);
    w.put_fixed(session_id);
    w.put_u64(seq);
    w.put_fixed(&from.0);
    w.put_fixed(&to.0);
    w.bytes()
}

fn seq_nonce(seq: u64) -> [u8; AEAD_NONCE_BYTES] {
    let mut n = [0u8; AEAD_NONCE_BYTES];
    n[..4].copy_from_slice(&0u32.to_be_bytes());
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

/// Established per-session state. Strict in-order seq (PROTOCOL §6).
pub struct EstablishedSession {
    session_id: [u8; SESSION_ID_BYTES],
    send_key: SecretKey,
    recv_key: SecretKey,
    send_seq: u64,
    recv_seq: u64,
    my_routing: RoutingId,
    peer_routing: RoutingId,
}

impl EstablishedSession {
    pub fn session_id(&self) -> &[u8; SESSION_ID_BYTES] {
        &self.session_id
    }
    pub fn send_seq(&self) -> u64 {
        self.send_seq
    }
    pub fn recv_seq(&self) -> u64 {
        self.recv_seq
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Envelope, CryptoError> {
        if plaintext.len() > MAX_PLAINTEXT_BYTES {
            return Err(CryptoError::PlaintextTooLarge);
        }
        let seq = self.send_seq;
        let cipher =
            Aes256Gcm::new_from_slice(&self.send_key.0).map_err(|_| CryptoError::Internal)?;
        let nonce = seq_nonce(seq);
        let aad = data_ad(&self.session_id, seq, &self.my_routing, &self.peer_routing);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                AeadPayload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Internal)?;
        self.send_seq = seq.checked_add(1).ok_or(CryptoError::Internal)?;
        let env = Envelope::new(
            Kind::Data,
            self.my_routing,
            self.peer_routing,
            &Payload::Data {
                seq,
                ciphertext: ct,
            },
        );
        Ok(env)
    }

    pub fn decrypt(&mut self, env: &Envelope) -> Result<Vec<u8>, CryptoError> {
        if env.kind != Kind::Data {
            return Err(CryptoError::UnexpectedMessage);
        }
        if env.from != self.peer_routing || env.to != self.my_routing {
            return Err(CryptoError::RoutingMismatch);
        }
        let Payload::Data { seq, ciphertext } = env.payload()? else {
            return Err(CryptoError::UnexpectedMessage);
        };
        if seq != self.recv_seq {
            return Err(CryptoError::SequenceMismatch {
                expected: self.recv_seq,
                got: seq,
            });
        }
        let cipher =
            Aes256Gcm::new_from_slice(&self.recv_key.0).map_err(|_| CryptoError::Internal)?;
        let nonce = seq_nonce(seq);
        let aad = data_ad(&self.session_id, seq, &env.from, &env.to);
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                AeadPayload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;
        self.recv_seq = seq.checked_add(1).ok_or(CryptoError::Internal)?;
        Ok(pt)
    }
}

// ---------------------------------------------------------------------
// Initiator
// ---------------------------------------------------------------------

pub struct InitiatorSession {
    identity: IdentityKey,
    my_routing: RoutingId,
    peer_routing: RoutingId,
    expected_peer_pk: Option<Vec<u8>>,
    dk_a: Option<KemDecapsulationKey>,
    t1: Vec<u8>,
    peer_pk: Option<Vec<u8>>,
    established: Option<EstablishedSession>,
    transcript_hash: [u8; 32],
    fin_key_r: Option<SecretKey>,
    confirmed: bool,
}

impl InitiatorSession {
    pub fn new(
        identity: IdentityKey,
        my_routing: RoutingId,
        peer_routing: RoutingId,
        expected_peer_pk: Option<Vec<u8>>,
    ) -> Result<(Self, Envelope), CryptoError> {
        let (dk_a, ek_a) = generate_keypair()?;
        let nonce_a = random_bytes()?;
        let t1 = transcript_t1(
            identity.public_key_bytes(),
            &ek_a,
            &nonce_a,
            &my_routing,
            &peer_routing,
        );
        let env = Envelope::new(
            Kind::Hello,
            my_routing,
            peer_routing,
            &Payload::Hello {
                suite: SUITE_ID.to_vec(),
                initiator_pk: identity.public_key_bytes().to_vec(),
                ek_a: ek_a.clone(),
                nonce_a,
            },
        );
        Ok((
            Self {
                identity,
                my_routing,
                peer_routing,
                expected_peer_pk,
                dk_a: Some(dk_a),
                t1,
                peer_pk: None,
                established: None,
                transcript_hash: [0u8; 32],
                fin_key_r: None,
                confirmed: false,
            },
            env,
        ))
    }

    pub fn peer_public_key(&self) -> Option<&[u8]> {
        self.peer_pk.as_deref()
    }

    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    pub fn handle_challenge(&mut self, env: &Envelope) -> Result<Envelope, CryptoError> {
        if env.kind != Kind::Challenge {
            return Err(CryptoError::UnexpectedMessage);
        }
        if env.from != self.peer_routing || env.to != self.my_routing {
            return Err(CryptoError::RoutingMismatch);
        }
        let Payload::Challenge {
            responder_pk,
            ek_b,
            ct_b,
            nonce_b,
            sig_b,
            ..
        } = env.payload()?
        else {
            return Err(CryptoError::UnexpectedMessage);
        };
        if let Some(expected) = &self.expected_peer_pk {
            if expected != &responder_pk {
                return Err(CryptoError::IdentityChanged);
            }
        }
        let t2 = transcript_t2(&self.t1, &responder_pk, &ek_b, &ct_b, &nonce_b);
        let mut signed = Vec::with_capacity(DOM_SIG_RESPONDER.len() + t2.len());
        signed.extend_from_slice(DOM_SIG_RESPONDER);
        signed.extend_from_slice(&t2);
        verify(&responder_pk, &signed, &sig_b)?;
        self.peer_pk = Some(responder_pk.clone());

        let dk_a = self.dk_a.take().ok_or(CryptoError::UnexpectedMessage)?;
        let ss_r = decapsulate(&dk_a, &ct_b)?;
        let ek_b_key = parse_encapsulation_key(&ek_b)?;
        let (ct_a, ss_i) = encapsulate(&ek_b_key)?;

        let t3 = transcript_t3(&t2, &ct_a);
        self.transcript_hash = sha256(&t3);
        let derived = derive_keys(&ss_r, &ss_i, &self.transcript_hash)?;
        // ss_r / ss_i zeroize here on drop.
        let fin_i = finished_mac(&derived.fin_key_i.0, &self.transcript_hash)?;
        let mut signed_a = Vec::with_capacity(DOM_SIG_INITIATOR.len() + t3.len());
        signed_a.extend_from_slice(DOM_SIG_INITIATOR);
        signed_a.extend_from_slice(&t3);
        let sig_a = self.identity.sign(&signed_a)?;

        self.fin_key_r = Some(derived.fin_key_r.clone());
        self.established = Some(EstablishedSession {
            session_id: derived.session_id,
            send_key: derived.key_i2r,
            recv_key: derived.key_r2i,
            send_seq: 0,
            recv_seq: 0,
            my_routing: self.my_routing,
            peer_routing: self.peer_routing,
        });
        Ok(Envelope::new(
            Kind::Response,
            self.my_routing,
            self.peer_routing,
            &Payload::Response {
                ct_a,
                sig_a,
                finished_i: fin_i,
            },
        ))
    }

    pub fn handle_finished(&mut self, env: &Envelope) -> Result<(), CryptoError> {
        if env.kind != Kind::Finished || !self.confirmed && self.established.is_none() {
            return Err(CryptoError::UnexpectedMessage);
        }
        if env.from != self.peer_routing || env.to != self.my_routing {
            return Err(CryptoError::RoutingMismatch);
        }
        let Payload::Finished { finished_r } = env.payload()? else {
            return Err(CryptoError::UnexpectedMessage);
        };
        let key = self
            .fin_key_r
            .as_ref()
            .ok_or(CryptoError::UnexpectedMessage)?;
        verify_finished(&key.0, &self.transcript_hash, &finished_r)?;
        self.confirmed = true;
        Ok(())
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Envelope, CryptoError> {
        if !self.confirmed {
            return Err(CryptoError::UnexpectedMessage);
        }
        self.established
            .as_mut()
            .ok_or(CryptoError::UnexpectedMessage)?
            .encrypt(plaintext)
    }

    pub fn decrypt(&mut self, env: &Envelope) -> Result<Vec<u8>, CryptoError> {
        if !self.confirmed {
            return Err(CryptoError::UnexpectedMessage);
        }
        self.established
            .as_mut()
            .ok_or(CryptoError::UnexpectedMessage)?
            .decrypt(env)
    }

    pub fn established(&self) -> Option<&EstablishedSession> {
        self.established.as_ref()
    }
}

// ---------------------------------------------------------------------
// Responder
// ---------------------------------------------------------------------

pub struct ResponderSession {
    identity: IdentityKey,
    my_routing: RoutingId,
    peer_routing: Option<RoutingId>,
    peer_pk: Option<Vec<u8>>,
    dk_b: Option<KemDecapsulationKey>,
    t2: Vec<u8>,
    ss_r: Option<SharedSecret>,
    established: Option<EstablishedSession>,
    confirmed: bool,
}

impl ResponderSession {
    pub fn new(identity: IdentityKey, my_routing: RoutingId) -> Self {
        Self {
            identity,
            my_routing,
            peer_routing: None,
            peer_pk: None,
            dk_b: None,
            t2: Vec::new(),
            ss_r: None,
            established: None,
            confirmed: false,
        }
    }

    pub fn peer_public_key(&self) -> Option<&[u8]> {
        self.peer_pk.as_deref()
    }

    pub fn peer_routing(&self) -> Option<RoutingId> {
        self.peer_routing
    }

    pub fn is_confirmed(&self) -> bool {
        self.confirmed
    }

    pub fn handle_hello(
        &mut self,
        env: &Envelope,
        expected_peer_pk: Option<&[u8]>,
    ) -> Result<Envelope, CryptoError> {
        if env.kind != Kind::Hello {
            return Err(CryptoError::UnexpectedMessage);
        }
        if env.to != self.my_routing {
            return Err(CryptoError::RoutingMismatch);
        }
        let Payload::Hello {
            initiator_pk,
            ek_a,
            nonce_a,
            ..
        } = env.payload()?
        else {
            return Err(CryptoError::UnexpectedMessage);
        };
        if let Some(expected) = expected_peer_pk {
            if expected != initiator_pk.as_slice() {
                return Err(CryptoError::IdentityChanged);
            }
        }
        let (dk_b, ek_b) = generate_keypair()?;
        let nonce_b = random_bytes::<32>()?; // NONCE_BYTES
        let ek_a_key = parse_encapsulation_key(&ek_a)?;
        let (ct_b, ss_r) = encapsulate(&ek_a_key)?;

        let t1 = transcript_t1(&initiator_pk, &ek_a, &nonce_a, &env.from, &self.my_routing);
        let t2 = transcript_t2(
            &t1,
            self.identity.public_key_bytes(),
            &ek_b,
            &ct_b,
            &nonce_b,
        );
        let mut signed = Vec::with_capacity(DOM_SIG_RESPONDER.len() + t2.len());
        signed.extend_from_slice(DOM_SIG_RESPONDER);
        signed.extend_from_slice(&t2);
        let sig_b = self.identity.sign(&signed)?;

        self.peer_routing = Some(env.from);
        self.peer_pk = Some(initiator_pk);
        self.dk_b = Some(dk_b);
        self.t2 = t2;
        self.ss_r = Some(ss_r);
        Ok(Envelope::new(
            Kind::Challenge,
            self.my_routing,
            env.from,
            &Payload::Challenge {
                suite: SUITE_ID.to_vec(),
                responder_pk: self.identity.public_key_bytes().to_vec(),
                ek_b,
                ct_b,
                nonce_b,
                sig_b,
            },
        ))
    }

    pub fn handle_response(&mut self, env: &Envelope) -> Result<Envelope, CryptoError> {
        if env.kind != Kind::Response {
            return Err(CryptoError::UnexpectedMessage);
        }
        let peer = self.peer_routing.ok_or(CryptoError::UnexpectedMessage)?;
        if env.from != peer || env.to != self.my_routing {
            return Err(CryptoError::RoutingMismatch);
        }
        let Payload::Response {
            ct_a,
            sig_a,
            finished_i,
        } = env.payload()?
        else {
            return Err(CryptoError::UnexpectedMessage);
        };
        let t3 = transcript_t3(&self.t2, &ct_a);
        let mut signed = Vec::with_capacity(DOM_SIG_INITIATOR.len() + t3.len());
        signed.extend_from_slice(DOM_SIG_INITIATOR);
        signed.extend_from_slice(&t3);
        let peer_pk = self.peer_pk.clone().ok_or(CryptoError::UnexpectedMessage)?;
        verify(&peer_pk, &signed, &sig_a)?;

        let dk_b = self.dk_b.take().ok_or(CryptoError::UnexpectedMessage)?;
        let ss_i = decapsulate(&dk_b, &ct_a)?;
        let ss_r = self.ss_r.take().ok_or(CryptoError::UnexpectedMessage)?;
        let transcript_hash = sha256(&t3);
        let derived = derive_keys(&ss_r, &ss_i, &transcript_hash)?;
        verify_finished(&derived.fin_key_i.0, &transcript_hash, &finished_i)?;
        let fin_r = finished_mac(&derived.fin_key_r.0, &transcript_hash)?;

        self.established = Some(EstablishedSession {
            session_id: derived.session_id,
            send_key: derived.key_r2i,
            recv_key: derived.key_i2r,
            send_seq: 0,
            recv_seq: 0,
            my_routing: self.my_routing,
            peer_routing: peer,
        });
        self.confirmed = true;
        Ok(Envelope::new(
            Kind::Finished,
            self.my_routing,
            peer,
            &Payload::Finished { finished_r: fin_r },
        ))
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Envelope, CryptoError> {
        if !self.confirmed {
            return Err(CryptoError::UnexpectedMessage);
        }
        self.established
            .as_mut()
            .ok_or(CryptoError::UnexpectedMessage)?
            .encrypt(plaintext)
    }

    pub fn decrypt(&mut self, env: &Envelope) -> Result<Vec<u8>, CryptoError> {
        if !self.confirmed {
            return Err(CryptoError::UnexpectedMessage);
        }
        self.established
            .as_mut()
            .ok_or(CryptoError::UnexpectedMessage)?
            .decrypt(env)
        // Note: responder only becomes confirmed after handle_response,
        // so data arriving before that is rejected by the check above.
    }

    pub fn established(&self) -> Option<&EstablishedSession> {
        self.established.as_ref()
    }
}
