use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("crypto/protocol error: {0}")]
    Crypto(#[from] wsup_crypto::CryptoError),
    #[error("wire encoding error: {0}")]
    Wire(#[from] wsup_core::CoreError),
    #[error("identity store error: {0}")]
    Store(String),
    #[error("identity store authentication failed (wrong passphrase or corrupted store)")]
    StoreAuthFailed,
    #[error("OS credential store unavailable or wrapping key missing: {0}")]
    KeyringUnavailable(String),
    #[error("contact identity key has changed; explicit trust reset required")]
    IdentityChanged,
    #[error("fingerprint does not match the pinned contact key")]
    FingerprintMismatch,
    #[error("no peer routing id configured")]
    NoPeer,
    #[error("invalid user input: {0}")]
    InvalidInput(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("randomness unavailable")]
    Randomness,
    #[error("io error: {0}")]
    Io(String),
}
