//! WSUP wire types, canonical encoding and limits.
//!
//! This crate contains **no cryptography**. See `docs/PROTOCOL.md`
//! for the (experimental) protocol this encoding serves.

pub mod encoding;
pub mod error;
pub mod ids;
pub mod limits;
pub mod message;

pub use encoding::{Reader, Writer};
pub use error::CoreError;
pub use ids::{RoutingId, hex_decode, hex_encode};
pub use limits::*;
pub use message::{Envelope, Header, Kind, Payload, parse_header};
