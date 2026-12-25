//! Canonical big-endian encoding helpers (PROTOCOL.md §3).
//! Decoding is strict: exact lengths, no trailing bytes.

use crate::{CoreError, MAX_FRAME_BYTES};

#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
    pub fn put_u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    pub fn put_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    pub fn put_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    /// Length-prefixed byte string.
    pub fn put_bytes(&mut self, b: &[u8]) {
        self.put_u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }
    /// Fixed-size field, no prefix (size fixed by protocol).
    pub fn put_fixed(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    max_len: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self, CoreError> {
        if data.len() > MAX_FRAME_BYTES {
            return Err(CoreError::FrameTooLarge(data.len()));
        }
        Ok(Self {
            data,
            pos: 0,
            max_len: usize::MAX,
        })
    }

    /// Reader bounded to `max_len` bytes for a field (anti-DoS).
    pub fn with_limit(data: &'a [u8], max_len: usize) -> Result<Self, CoreError> {
        let mut r = Self::new(data)?;
        r.max_len = max_len;
        Ok(r)
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn finish(&self) -> Result<(), CoreError> {
        if self.remaining() != 0 {
            Err(CoreError::TrailingBytes)
        } else {
            Ok(())
        }
    }

    pub fn get_u8(&mut self) -> Result<u8, CoreError> {
        let b = self.get_fixed(1)?[0];
        Ok(b)
    }

    pub fn get_u32(&mut self) -> Result<u32, CoreError> {
        let b = self.get_fixed(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn get_u64(&mut self) -> Result<u64, CoreError> {
        let b = self.get_fixed(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn get_fixed(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        if self.remaining() < n {
            // Distinguish "field has wrong size" when the caller asked
            // for an exact size but plausible bytes remain.
            return Err(CoreError::Truncated);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn get_exact(&mut self, n: usize) -> Result<Vec<u8>, CoreError> {
        if self.remaining() < n {
            return Err(CoreError::InvalidLength {
                len: self.remaining(),
                expected: n,
            });
        }
        Ok(self.get_fixed(n)?.to_vec())
    }

    /// Length-prefixed bytes with a hard cap.
    pub fn get_bytes_capped(&mut self, cap: usize) -> Result<Vec<u8>, CoreError> {
        let len = self.get_u32()? as usize;
        if len > cap || len > self.max_len {
            return Err(CoreError::LengthOverflow);
        }
        if self.remaining() < len {
            return Err(CoreError::Truncated);
        }
        Ok(self.get_fixed(len)?.to_vec())
    }

    pub fn get_bytes(&mut self) -> Result<Vec<u8>, CoreError> {
        self.get_bytes_capped(MAX_FRAME_BYTES)
    }

    /// Rest of the input (for Data ciphertext bodies).
    pub fn get_rest(&mut self) -> Vec<u8> {
        let r = self.data[self.pos..].to_vec();
        self.pos = self.data.len();
        r
    }
}
