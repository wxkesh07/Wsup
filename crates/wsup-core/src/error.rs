use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("frame too large: {0} bytes")]
    FrameTooLarge(usize),
    #[error("truncated input")]
    Truncated,
    #[error("trailing bytes after message")]
    TrailingBytes,
    #[error("length prefix exceeds remaining input")]
    LengthOverflow,
    #[error("invalid length {len} for field expecting {expected}")]
    InvalidLength { len: usize, expected: usize },
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown message kind {0}")]
    UnknownKind(u8),
    #[error("unsupported suite identifier")]
    UnsupportedSuite,
    #[error("invalid routing id")]
    InvalidRoutingId,
    #[error("plaintext too large: {0} bytes")]
    PlaintextTooLarge(usize),
    #[error("randomness unavailable")]
    Randomness,
}
