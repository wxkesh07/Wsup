//! WSUP cryptographic adapters and experimental handshake.
//!
//! Implements `docs/PROTOCOL.md` v1 exactly. This protocol composition
//! has **not** been independently reviewed; see PROTOCOL.md §11.

pub mod error;
pub mod identity;
pub mod kem;
pub mod session;

pub use error::CryptoError;
pub use identity::IdentityKey;
pub use kem::{KemDecapsulationKey, KemEncapsulationKey};
pub use session::{EstablishedSession, InitiatorSession, ResponderSession};
