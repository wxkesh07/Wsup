//! WSUP client library: identity store, trust/session glue, transport.
//! Binary (`wsup-client`) adds CLI + loopback UI on top.

pub mod error;
pub mod state;
pub mod store;
pub mod transport;

pub use error::ClientError;
pub use state::{ClientState, ReceivedMessage, Status};
pub use store::{Contact, FileStore, IdentityStore, MemoryStore, StoreData, TrustOutcome};
pub use transport::{OutCommand, WsStream, connect, drive};
