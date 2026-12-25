//! ML-DSA-65 identity keys (FIPS 204) via RustCrypto `ml-dsa`.
//!
//! The stored secret is the 32-byte FIPS 204 seed ξ. The expanded
//! signing key derived from it never leaves this crate's types.
//! Note: upstream `ml-dsa` 0.1.x states it has never been
//! independently audited (see docs/DEPENDENCIES.md).

use crate::CryptoError;
use ml_dsa::{Keypair, MlDsa65, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use wsup_core::{
    DOM_FINGERPRINT, IDENTITY_PK_BYTES, IDENTITY_SEED_BYTES, SIGNATURE_BYTES, hex_encode,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Long-term ML-DSA-65 identity key.
#[derive(Clone, ZeroizeOnDrop)]
pub struct IdentityKey {
    signing: SigningKey<MlDsa65>,
    public_bytes: Vec<u8>,
}

impl IdentityKey {
    /// Create from a 32-byte seed (e.g. freshly generated or loaded
    /// from the encrypted identity store).
    pub fn from_seed(seed: &[u8]) -> Result<Self, CryptoError> {
        if seed.len() != IDENTITY_SEED_BYTES {
            return Err(CryptoError::InvalidKey);
        }
        let mut arr = [0u8; IDENTITY_SEED_BYTES];
        arr.copy_from_slice(seed);
        let signing = SigningKey::<MlDsa65>::from_seed(&arr.into());
        let vk = signing.verifying_key();
        let enc = vk.encode();
        let public_bytes = enc.as_slice().to_vec();
        debug_assert_eq!(public_bytes.len(), IDENTITY_PK_BYTES);
        Ok(Self {
            signing,
            public_bytes,
        })
    }

    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = [0u8; IDENTITY_SEED_BYTES];
        getrandom::fill(&mut seed).map_err(|_| CryptoError::Randomness)?;
        let id = Self::from_seed(&seed);
        seed.zeroize();
        id
    }

    /// Export the 32-byte seed. Secret: callers must zeroize their copy
    /// and store it only in the encrypted identity store.
    pub fn seed_bytes(&self) -> [u8; IDENTITY_SEED_BYTES] {
        let seed = self.signing.to_seed();
        let mut out = [0u8; IDENTITY_SEED_BYTES];
        out.copy_from_slice(seed.as_slice());
        out
    }

    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_bytes
    }

    /// SHA-256("WSUP1 identity fingerprint v1" || pk), hex.
    /// Compare this out-of-band to mark a contact verified.
    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.public_bytes)
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sig = self
            .signing
            .try_sign(msg)
            .map_err(|_| CryptoError::Internal)?;
        Ok(sig.encode().as_slice().to_vec())
    }
}

pub fn fingerprint_of(public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(DOM_FINGERPRINT);
    h.update(public_key);
    hex_encode(&h.finalize())
}

/// Fingerprint formatted in groups of 4 hex chars for OOB comparison.
pub fn fingerprint_display(public_key: &[u8]) -> String {
    let fp = fingerprint_of(public_key);
    fp.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn verify(public_key: &[u8], msg: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
    if public_key.len() != IDENTITY_PK_BYTES || signature.len() != SIGNATURE_BYTES {
        return Err(CryptoError::BadSignature);
    }
    let mut pk_arr = [0u8; IDENTITY_PK_BYTES];
    pk_arr.copy_from_slice(public_key);
    let vk: VerifyingKey<MlDsa65> = VerifyingKey::decode(&pk_arr.into());
    let mut sig_arr = [0u8; SIGNATURE_BYTES];
    sig_arr.copy_from_slice(signature);
    let sig: Signature<MlDsa65> =
        Signature::decode(&sig_arr.into()).ok_or(CryptoError::BadSignature)?;
    vk.verify(msg, &sig).map_err(|_| CryptoError::BadSignature)
}
