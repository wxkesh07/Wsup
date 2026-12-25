//! Envelope + payloads (PROTOCOL.md §3).

use crate::CoreError;
use crate::encoding::{Reader, Writer};
use crate::ids::RoutingId;
use crate::limits::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Hello = 1,
    Challenge = 2,
    Response = 3,
    Finished = 4,
    Data = 5,
}

impl Kind {
    pub fn from_u8(v: u8) -> Result<Self, CoreError> {
        match v {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Challenge),
            3 => Ok(Self::Response),
            4 => Ok(Self::Finished),
            5 => Ok(Self::Data),
            other => Err(CoreError::UnknownKind(other)),
        }
    }
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    Hello {
        suite: Vec<u8>,
        initiator_pk: Vec<u8>,
        ek_a: Vec<u8>,
        nonce_a: [u8; NONCE_BYTES],
    },
    Challenge {
        suite: Vec<u8>,
        responder_pk: Vec<u8>,
        ek_b: Vec<u8>,
        ct_b: Vec<u8>,
        nonce_b: [u8; NONCE_BYTES],
        sig_b: Vec<u8>,
    },
    Response {
        ct_a: Vec<u8>,
        sig_a: Vec<u8>,
        finished_i: [u8; FINISHED_BYTES],
    },
    Finished {
        finished_r: [u8; FINISHED_BYTES],
    },
    Data {
        seq: u64,
        ciphertext: Vec<u8>,
    },
}

impl Payload {
    pub fn kind(&self) -> Kind {
        match self {
            Payload::Hello { .. } => Kind::Hello,
            Payload::Challenge { .. } => Kind::Challenge,
            Payload::Response { .. } => Kind::Response,
            Payload::Finished { .. } => Kind::Finished,
            Payload::Data { .. } => Kind::Data,
        }
    }

    pub fn encode_body(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Payload::Hello {
                suite,
                initiator_pk,
                ek_a,
                nonce_a,
            } => {
                w.put_bytes(suite);
                w.put_bytes(initiator_pk);
                w.put_fixed(ek_a);
                w.put_fixed(nonce_a);
            }
            Payload::Challenge {
                suite,
                responder_pk,
                ek_b,
                ct_b,
                nonce_b,
                sig_b,
            } => {
                w.put_bytes(suite);
                w.put_bytes(responder_pk);
                w.put_fixed(ek_b);
                w.put_fixed(ct_b);
                w.put_fixed(nonce_b);
                w.put_fixed(sig_b);
            }
            Payload::Response {
                ct_a,
                sig_a,
                finished_i,
            } => {
                w.put_fixed(ct_a);
                w.put_fixed(sig_a);
                w.put_fixed(finished_i);
            }
            Payload::Finished { finished_r } => {
                w.put_fixed(finished_r);
            }
            Payload::Data { seq, ciphertext } => {
                w.put_u64(*seq);
                w.put_fixed(ciphertext);
            }
        }
        w.bytes()
    }

    pub fn decode_body(kind: Kind, body: &[u8]) -> Result<Self, CoreError> {
        let mut r = Reader::with_limit(body, MAX_FRAME_BYTES)?;
        let p = match kind {
            Kind::Hello => {
                let suite = r.get_bytes_capped(MAX_SUITE_BYTES)?;
                if suite != SUITE_ID {
                    return Err(CoreError::UnsupportedSuite);
                }
                let initiator_pk = r.get_bytes_capped(IDENTITY_PK_BYTES)?;
                if initiator_pk.len() != IDENTITY_PK_BYTES {
                    return Err(CoreError::InvalidLength {
                        len: initiator_pk.len(),
                        expected: IDENTITY_PK_BYTES,
                    });
                }
                let ek_a = r.get_exact(KEM_EK_BYTES)?;
                let mut nonce_a = [0u8; NONCE_BYTES];
                nonce_a.copy_from_slice(r.get_fixed(NONCE_BYTES)?);
                Payload::Hello {
                    suite,
                    initiator_pk,
                    ek_a,
                    nonce_a,
                }
            }
            Kind::Challenge => {
                let suite = r.get_bytes_capped(MAX_SUITE_BYTES)?;
                if suite != SUITE_ID {
                    return Err(CoreError::UnsupportedSuite);
                }
                let responder_pk = r.get_bytes_capped(IDENTITY_PK_BYTES)?;
                if responder_pk.len() != IDENTITY_PK_BYTES {
                    return Err(CoreError::InvalidLength {
                        len: responder_pk.len(),
                        expected: IDENTITY_PK_BYTES,
                    });
                }
                let ek_b = r.get_exact(KEM_EK_BYTES)?;
                let ct_b = r.get_exact(KEM_CT_BYTES)?;
                let mut nonce_b = [0u8; NONCE_BYTES];
                nonce_b.copy_from_slice(r.get_fixed(NONCE_BYTES)?);
                let sig_b = r.get_exact(SIGNATURE_BYTES)?;
                Payload::Challenge {
                    suite,
                    responder_pk,
                    ek_b,
                    ct_b,
                    nonce_b,
                    sig_b,
                }
            }
            Kind::Response => {
                let ct_a = r.get_exact(KEM_CT_BYTES)?;
                let sig_a = r.get_exact(SIGNATURE_BYTES)?;
                let mut finished_i = [0u8; FINISHED_BYTES];
                finished_i.copy_from_slice(r.get_fixed(FINISHED_BYTES)?);
                Payload::Response {
                    ct_a,
                    sig_a,
                    finished_i,
                }
            }
            Kind::Finished => {
                let mut finished_r = [0u8; FINISHED_BYTES];
                finished_r.copy_from_slice(r.get_fixed(FINISHED_BYTES)?);
                Payload::Finished { finished_r }
            }
            Kind::Data => {
                let seq = r.get_u64()?;
                let ciphertext = r.get_rest();
                if ciphertext.len() < AEAD_TAG_BYTES {
                    return Err(CoreError::InvalidLength {
                        len: ciphertext.len(),
                        expected: AEAD_TAG_BYTES,
                    });
                }
                Payload::Data { seq, ciphertext }
            }
        };
        r.finish()?;
        Ok(p)
    }
}

/// Relay-visible header + opaque body. The relay routes on
/// `from`/`to` only and forwards `body` bytes untouched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub kind: Kind,
    pub from: RoutingId,
    pub to: RoutingId,
    pub body: Vec<u8>,
}

/// Header parsed by the relay (it never inspects `body`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub from: RoutingId,
    pub to: RoutingId,
    pub body_len: usize,
}

impl Envelope {
    pub fn new(kind: Kind, from: RoutingId, to: RoutingId, payload: &Payload) -> Self {
        debug_assert_eq!(kind, payload.kind());
        Self {
            kind,
            from,
            to,
            body: payload.encode_body(),
        }
    }

    pub fn from_raw_body(kind: Kind, from: RoutingId, to: RoutingId, body: Vec<u8>) -> Self {
        Self {
            kind,
            from,
            to,
            body,
        }
    }

    pub fn payload(&self) -> Result<Payload, CoreError> {
        Payload::decode_body(self.kind, &self.body)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_u8(PROTOCOL_VERSION);
        w.put_u8(self.kind.as_u8());
        w.put_fixed(&self.from.0);
        w.put_fixed(&self.to.0);
        w.put_bytes(&self.body);
        w.bytes()
    }

    pub fn decode(data: &[u8]) -> Result<Self, CoreError> {
        let h = parse_header(data)?;
        let mut r = Reader::with_limit(data, MAX_FRAME_BYTES)?;
        let _ver = r.get_u8()?;
        let _kind = r.get_u8()?;
        let _from = r.get_fixed(ROUTING_ID_BYTES)?;
        let _to = r.get_fixed(ROUTING_ID_BYTES)?;
        let body = r.get_bytes_capped(MAX_FRAME_BYTES)?;
        r.finish()?;
        Ok(Self {
            kind: h.kind,
            from: h.from,
            to: h.to,
            body,
        })
    }
}

/// Parse only the routing header. Used by the relay, which must not
/// need (or gain) any ability to interpret the body.
pub fn parse_header(data: &[u8]) -> Result<Header, CoreError> {
    if data.len() > MAX_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge(data.len()));
    }
    let mut r = Reader::with_limit(data, MAX_FRAME_BYTES)?;
    let version = r.get_u8()?;
    if version != PROTOCOL_VERSION {
        return Err(CoreError::UnsupportedVersion(version));
    }
    let kind = Kind::from_u8(r.get_u8()?)?;
    let mut from = [0u8; ROUTING_ID_BYTES];
    from.copy_from_slice(r.get_fixed(ROUTING_ID_BYTES)?);
    let mut to = [0u8; ROUTING_ID_BYTES];
    to.copy_from_slice(r.get_fixed(ROUTING_ID_BYTES)?);
    let body_len = r.get_u32()? as usize;
    if body_len > MAX_FRAME_BYTES || body_len != r.remaining() {
        return Err(CoreError::LengthOverflow);
    }
    Ok(Header {
        kind,
        from: RoutingId(from),
        to: RoutingId(to),
        body_len,
    })
}
