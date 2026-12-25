use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("wire encoding invalid: {0}")]
    Wire(#[from] wsup_core::CoreError),
    #[error("invalid key material")]
    InvalidKey,
    #[error("signature verification failed")]
    BadSignature,
    #[error("key confirmation failed")]
    BadFinished,
    #[error("message decryption failed")]
    DecryptionFailed,
    #[error("unexpected message kind for session state")]
    UnexpectedMessage,
    #[error("peer identity key does not match pinned key")]
    IdentityChanged,
    #[error("sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("plaintext too large")]
    PlaintextTooLarge,
    #[error("routing mismatch: message not addressed to this session")]
    RoutingMismatch,
    #[error("randomness unavailable")]
    Randomness,
    #[error("internal crypto failure")]
    Internal,
}
