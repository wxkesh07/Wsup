//! WSUP client library: identity store, trust/session glue, transport.
//! Binary (`wsup-client`) adds CLI + loopback UI on top.

pub mod error;
pub mod state;
pub mod store;
pub mod transport;

pub use error::ClientError;
pub use state::{ClientState, ReceivedMessage, Status};
pub use store::{
    Contact, FileStore, IdentityStore, KeyringStore, MemoryStore, StoreData, TrustOutcome,
    migrate_keyring_to_passphrase, migrate_passphrase_to_keyring, store_is_keyring,
};
pub use transport::{OutCommand, WsStream, connect, drive};
