use crate::{CoreError, ROUTING_ID_BYTES};

/// Relay-visible pseudonymous routing identifier (16 random bytes).
/// Unrelated to any key material (PROTOCOL.md §2).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RoutingId(pub [u8; ROUTING_ID_BYTES]);

impl RoutingId {
    pub fn new_random() -> Result<Self, CoreError> {
        let mut b = [0u8; ROUTING_ID_BYTES];
        getrandom::fill(&mut b).map_err(|_| CoreError::Randomness)?;
        Ok(Self(b))
    }

    pub fn from_hex(s: &str) -> Result<Self, CoreError> {
        let s = s.trim();
        if s.len() != ROUTING_ID_BYTES * 2 {
            return Err(CoreError::InvalidRoutingId);
        }
        let mut out = [0u8; ROUTING_ID_BYTES];
        for (i, pair) in s.as_bytes().chunks(2).enumerate() {
            let hi = hex_val(pair[0]).ok_or(CoreError::InvalidRoutingId)?;
            let lo = hex_val(pair[1]).ok_or(CoreError::InvalidRoutingId)?;
            out[i] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Short, log-safe prefix (routing ids are pseudonyms, but we still
    /// avoid spraying full identifiers into logs by default).
    pub fn log_prefix(&self) -> String {
        self.to_hex()[..8].to_string()
    }
}

impl std::fmt::Debug for RoutingId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RoutingId({}…)", self.log_prefix())
    }
}

pub fn hex_encode(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 0xf) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, CoreError> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(CoreError::InvalidRoutingId);
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        let hi = hex_val(pair[0]).ok_or(CoreError::InvalidRoutingId)?;
        let lo = hex_val(pair[1]).ok_or(CoreError::InvalidRoutingId)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}
