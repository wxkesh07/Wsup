//! Fixed sizes and limits from `docs/PROTOCOL.md` §§2–3.

pub const PROTOCOL_VERSION: u8 = 1;
pub const SUITE_ID: &[u8] = b"WSUP1-MLKEM768-MLDSA65-AES256GCM-HKDFSHA256";

pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_PLAINTEXT_BYTES: usize = 16 * 1024;
pub const MAX_SUITE_BYTES: usize = 64;

pub const ROUTING_ID_BYTES: usize = 16;
pub const SESSION_ID_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 32;
pub const IDENTITY_PK_BYTES: usize = 1952; // ML-DSA-65 raw public key (FIPS 204)
pub const SIGNATURE_BYTES: usize = 3309; // ML-DSA-65 signature (FIPS 204)
pub const KEM_EK_BYTES: usize = 1184; // ML-KEM-768 encapsulation key (FIPS 203)
pub const KEM_CT_BYTES: usize = 1088; // ML-KEM-768 ciphertext (FIPS 203)
pub const SHARED_SECRET_BYTES: usize = 32;
pub const FINISHED_BYTES: usize = 32;
pub const AEAD_NONCE_BYTES: usize = 12;
pub const AEAD_TAG_BYTES: usize = 16;
pub const IDENTITY_SEED_BYTES: usize = 32;

// Domain-separation labels (PROTOCOL.md §5). Change = new protocol version.
pub const DOM_TRANSCRIPT: &[u8] = b"WSUP1 transcript v1";
pub const DOM_SIG_RESPONDER: &[u8] = b"WSUP1 sig responder v1";
pub const DOM_SIG_INITIATOR: &[u8] = b"WSUP1 sig initiator v1";
pub const DOM_SESSION_ID: &[u8] = b"WSUP1 session id v1";
pub const DOM_TRAFFIC_INITIATOR: &[u8] = b"WSUP1 traffic initiator v1";
pub const DOM_TRAFFIC_RESPONDER: &[u8] = b"WSUP1 traffic responder v1";
pub const DOM_FINISHED_INITIATOR: &[u8] = b"WSUP1 finished initiator v1";
pub const DOM_FINISHED_RESPONDER: &[u8] = b"WSUP1 finished responder v1";
pub const DOM_DATA_AD: &[u8] = b"WSUP1 data v1";
pub const DOM_FINGERPRINT: &[u8] = b"WSUP1 identity fingerprint v1";
