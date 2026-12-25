//! Identity persistence.
//!
//! Secrets at rest: the ML-DSA seed is stored only inside a file
//! encrypted with AES-256-GCM under an Argon2id-derived key
//! (m=19 MiB, t=2, p=1 per OWASP minimum profile). Plaintext JSON
//! exists only in memory during load/save and is zeroized.
//!
//! OS credential-store (keyring) integration is **not** implemented in
//! the MVP; see docs/KNOWN_ISSUES.md. There is deliberately NO
//! plaintext fallback: a missing/wrong passphrase fails closed.

use crate::error::ClientError;
use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use wsup_core::{IDENTITY_PK_BYTES, IDENTITY_SEED_BYTES, RoutingId, hex_decode, hex_encode};
use wsup_crypto::IdentityKey;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8] = b"WSUPSTORE1";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const STORE_AD: &[u8] = b"WSUP1 identity store v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub routing: RoutingId,
    pub public_key: Vec<u8>,
    pub verified: bool,
}

#[derive(Debug, Clone)]
pub struct StoreData {
    pub seed: [u8; IDENTITY_SEED_BYTES],
    pub routing: RoutingId,
    pub contacts: Vec<Contact>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustOutcome {
    NewlyPinnedUnverified,
    KnownUnverified,
    KnownVerified,
    Changed,
}

pub trait IdentityStore: Send {
    fn data(&self) -> &StoreData;
    fn contact(&self, routing: &RoutingId) -> Option<&Contact>;
    /// Pin presented key on first sight; never silently overwrite.
    fn pin_contact(&mut self, routing: RoutingId, pk: &[u8]) -> Result<TrustOutcome, ClientError>;
    fn mark_verified(&mut self, routing: &RoutingId) -> Result<(), ClientError>;
    fn reset_contact(&mut self, routing: &RoutingId) -> Result<(), ClientError>;
}

impl StoreData {
    fn fresh() -> Result<Self, ClientError> {
        let identity = IdentityKey::generate().map_err(ClientError::Crypto)?;
        Ok(Self {
            seed: identity.seed_bytes(),
            routing: RoutingId::new_random()?,
            contacts: Vec::new(),
        })
    }
}

fn pin_into(
    data: &mut StoreData,
    routing: RoutingId,
    pk: &[u8],
) -> Result<TrustOutcome, ClientError> {
    if pk.len() != IDENTITY_PK_BYTES {
        return Err(ClientError::InvalidInput("bad public key length".into()));
    }
    match data.contacts.iter().find(|c| c.routing == routing) {
        Some(existing) => Ok(if existing.public_key == pk {
            if existing.verified {
                TrustOutcome::KnownVerified
            } else {
                TrustOutcome::KnownUnverified
            }
        } else {
            TrustOutcome::Changed
        }),
        None => {
            data.contacts.push(Contact {
                routing,
                public_key: pk.to_vec(),
                verified: false,
            });
            Ok(TrustOutcome::NewlyPinnedUnverified)
        }
    }
}

fn mark_verified_in(data: &mut StoreData, routing: &RoutingId) -> Result<(), ClientError> {
    match data.contacts.iter_mut().find(|c| c.routing == *routing) {
        Some(c) => {
            c.verified = true;
            Ok(())
        }
        None => Err(ClientError::InvalidInput("unknown contact".into())),
    }
}

fn reset_in(data: &mut StoreData, routing: &RoutingId) {
    data.contacts.retain(|c| c.routing != *routing);
}

#[derive(Serialize, Deserialize)]
struct PersistedContact {
    routing_hex: String,
    pk_hex: String,
    verified: bool,
}

#[derive(Serialize, Deserialize)]
struct Persisted {
    seed_hex: String,
    routing_hex: String,
    contacts: Vec<PersistedContact>,
}

fn to_persisted(data: &StoreData) -> Persisted {
    Persisted {
        seed_hex: hex_encode(&data.seed),
        routing_hex: data.routing.to_hex(),
        contacts: data
            .contacts
            .iter()
            .map(|c| PersistedContact {
                routing_hex: c.routing.to_hex(),
                pk_hex: hex_encode(&c.public_key),
                verified: c.verified,
            })
            .collect(),
    }
}

fn from_persisted(p: Persisted) -> Result<StoreData, ClientError> {
    let seed_vec = hex_decode(&p.seed_hex).map_err(|_| ClientError::StoreAuthFailed)?;
    if seed_vec.len() != IDENTITY_SEED_BYTES {
        return Err(ClientError::StoreAuthFailed);
    }
    let mut seed = [0u8; IDENTITY_SEED_BYTES];
    seed.copy_from_slice(&seed_vec);
    let routing = RoutingId::from_hex(&p.routing_hex).map_err(|_| ClientError::StoreAuthFailed)?;
    let mut contacts = Vec::with_capacity(p.contacts.len());
    for c in p.contacts {
        let pk = hex_decode(&c.pk_hex).map_err(|_| ClientError::StoreAuthFailed)?;
        if pk.len() != IDENTITY_PK_BYTES {
            return Err(ClientError::StoreAuthFailed);
        }
        contacts.push(Contact {
            routing: RoutingId::from_hex(&c.routing_hex)
                .map_err(|_| ClientError::StoreAuthFailed)?,
            public_key: pk,
            verified: c.verified,
        });
    }
    Ok(StoreData {
        seed,
        routing,
        contacts,
    })
}

fn derive_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], ClientError> {
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|_| ClientError::Store("bad argon2 params".into()))?;
    let ctx = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    ctx.hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| ClientError::StoreAuthFailed)?;
    Ok(key)
}

fn random_array<const N: usize>() -> Result<[u8; N], ClientError> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| ClientError::Randomness)?;
    Ok(b)
}

/// Passphrase-encrypted file store.
pub struct FileStore {
    // fields below; Debug is redacted (passphrase + seed never printed)
    path: std::path::PathBuf,
    passphrase: Zeroizing<String>,
    data: StoreData,
}

impl std::fmt::Debug for FileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStore")
            .field("path", &self.path)
            .field("passphrase", &"redacted")
            .field("seed", &"redacted")
            .finish()
    }
}

impl FileStore {
    /// Load existing store, or create a new identity if the file
    /// does not exist. Fails closed on wrong passphrase/corruption.
    pub fn load_or_create(
        path: impl Into<std::path::PathBuf>,
        passphrase: &str,
    ) -> Result<Self, ClientError> {
        let path = path.into();
        let passphrase = Zeroizing::new(passphrase.to_string());
        if !path.exists() {
            let data = StoreData::fresh()?;
            let store = Self {
                path,
                passphrase,
                data,
            };
            store.save()?;
            return Ok(store);
        }
        let raw = std::fs::read(&path).map_err(|e| ClientError::Io(e.to_string()))?;
        if raw.len() < MAGIC.len() + SALT_BYTES + NONCE_BYTES + 16 || &raw[..MAGIC.len()] != MAGIC {
            return Err(ClientError::StoreAuthFailed);
        }
        let salt = &raw[MAGIC.len()..MAGIC.len() + SALT_BYTES];
        let nonce = &raw[MAGIC.len() + SALT_BYTES..MAGIC.len() + SALT_BYTES + NONCE_BYTES];
        let ct = &raw[MAGIC.len() + SALT_BYTES + NONCE_BYTES..];
        let mut key = derive_key(&passphrase, salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ClientError::StoreAuthFailed)?;
        let mut pt = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                AeadPayload {
                    msg: ct,
                    aad: STORE_AD,
                },
            )
            .map_err(|_| ClientError::StoreAuthFailed)?;
        key.zeroize();
        let persisted: Persisted =
            serde_json::from_slice(&pt).map_err(|_| ClientError::StoreAuthFailed)?;
        pt.zeroize();
        let data = from_persisted(persisted)?;
        Ok(Self {
            path,
            passphrase,
            data,
        })
    }

    pub fn save(&self) -> Result<(), ClientError> {
        let mut json = serde_json::to_vec(&to_persisted(&self.data))
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let salt = random_array::<SALT_BYTES>()?;
        let nonce = random_array::<NONCE_BYTES>()?;
        let mut key = derive_key(&self.passphrase, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| ClientError::StoreAuthFailed)?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                AeadPayload {
                    msg: &json,
                    aad: STORE_AD,
                },
            )
            .map_err(|_| ClientError::Store("encryption failed".into()))?;
        key.zeroize();
        json.zeroize();
        let mut out = Vec::with_capacity(MAGIC.len() + SALT_BYTES + NONCE_BYTES + ct.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| ClientError::Io(e.to_string()))?;
            }
        }
        std::fs::write(&self.path, &out).map_err(|e| ClientError::Io(e.to_string()))?;
        Ok(())
    }
}

impl IdentityStore for FileStore {
    fn data(&self) -> &StoreData {
        &self.data
    }
    fn contact(&self, routing: &RoutingId) -> Option<&Contact> {
        self.data.contacts.iter().find(|c| c.routing == *routing)
    }
    fn pin_contact(&mut self, routing: RoutingId, pk: &[u8]) -> Result<TrustOutcome, ClientError> {
        let outcome = pin_into(&mut self.data, routing, pk)?;
        if outcome == TrustOutcome::NewlyPinnedUnverified {
            self.save()?;
        }
        Ok(outcome)
    }
    fn mark_verified(&mut self, routing: &RoutingId) -> Result<(), ClientError> {
        mark_verified_in(&mut self.data, routing)?;
        self.save()
    }
    fn reset_contact(&mut self, routing: &RoutingId) -> Result<(), ClientError> {
        reset_in(&mut self.data, routing);
        self.save()
    }
}

/// In-memory store for tests/demo harnesses. Never persisted.
pub struct MemoryStore {
    data: StoreData,
}

impl MemoryStore {
    pub fn new() -> Result<Self, ClientError> {
        Ok(Self {
            data: StoreData::fresh()?,
        })
    }
    pub fn with_seed(seed: [u8; IDENTITY_SEED_BYTES], routing: RoutingId) -> Self {
        Self {
            data: StoreData {
                seed,
                routing,
                contacts: Vec::new(),
            },
        }
    }
}

impl IdentityStore for MemoryStore {
    fn data(&self) -> &StoreData {
        &self.data
    }
    fn contact(&self, routing: &RoutingId) -> Option<&Contact> {
        self.data.contacts.iter().find(|c| c.routing == *routing)
    }
    fn pin_contact(&mut self, routing: RoutingId, pk: &[u8]) -> Result<TrustOutcome, ClientError> {
        pin_into(&mut self.data, routing, pk)
    }
    fn mark_verified(&mut self, routing: &RoutingId) -> Result<(), ClientError> {
        mark_verified_in(&mut self.data, routing)
    }
    fn reset_contact(&mut self, routing: &RoutingId) -> Result<(), ClientError> {
        reset_in(&mut self.data, routing);
        Ok(())
    }
}
