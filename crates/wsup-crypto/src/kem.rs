//! ML-KEM-768 adapter (FIPS 203) via RustCrypto `ml-kem`.
//! Ephemeral keys only; see PROTOCOL.md §2.

use crate::CryptoError;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use wsup_core::{KEM_CT_BYTES, KEM_EK_BYTES, SHARED_SECRET_BYTES};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub type KemDecapsulationKey = DecapsulationKey768;
pub type KemEncapsulationKey = EncapsulationKey768;

/// 32-byte ML-KEM shared secret, zeroized on drop.
pub struct SharedSecret(pub [u8; SHARED_SECRET_BYTES]);

impl ZeroizeOnDrop for SharedSecret {}

impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedSecret(redacted)")
    }
}

impl SharedSecret {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Generate a fresh ephemeral ML-KEM-768 keypair from a CSPRNG seed.
pub fn generate_keypair() -> Result<(KemDecapsulationKey, Vec<u8>), CryptoError> {
    let mut seed = [0u8; 64];
    getrandom::fill(&mut seed).map_err(|_| CryptoError::Randomness)?;
    let pair = keypair_from_seed(&seed);
    seed.zeroize();
    Ok(pair)
}

/// Deterministic keypair from a 64-byte seed (FIPS 203 ML-KEM.KeyGen
/// internal seed form). Production paths use CSPRNG seeds via
/// `generate_keypair`; this exists for deterministic test fixtures.
pub fn keypair_from_seed(seed: &[u8; 64]) -> (KemDecapsulationKey, Vec<u8>) {
    let dk = DecapsulationKey768::from_seed((*seed).into());
    let ek_bytes = dk.encapsulation_key().to_bytes().as_slice().to_vec();
    debug_assert_eq!(ek_bytes.len(), KEM_EK_BYTES);
    (dk, ek_bytes)
}

/// Parse + validate a peer encapsulation key (FIPS 203 checks inside
/// the library reject malformed encodings). No panic path: length is
/// checked before conversion and library errors map to InvalidKey.
pub fn parse_encapsulation_key(bytes: &[u8]) -> Result<KemEncapsulationKey, CryptoError> {
    if bytes.len() != KEM_EK_BYTES {
        return Err(CryptoError::InvalidKey);
    }
    let mut arr = [0u8; KEM_EK_BYTES];
    arr.copy_from_slice(bytes);
    EncapsulationKey768::new(&arr.into()).map_err(|_| CryptoError::InvalidKey)
}

pub fn encapsulate(ek: &KemEncapsulationKey) -> Result<(Vec<u8>, SharedSecret), CryptoError> {
    let (ct, ss) = ek.encapsulate();
    let ct_bytes = ct.as_slice().to_vec();
    debug_assert_eq!(ct_bytes.len(), KEM_CT_BYTES);
    let mut secret = [0u8; SHARED_SECRET_BYTES];
    secret.copy_from_slice(ss.as_slice());
    Ok((ct_bytes, SharedSecret(secret)))
}

pub fn decapsulate(dk: &KemDecapsulationKey, ct_bytes: &[u8]) -> Result<SharedSecret, CryptoError> {
    if ct_bytes.len() != KEM_CT_BYTES {
        return Err(CryptoError::InvalidKey);
    }
    // NOTE: ML-KEM implicit rejection means a tampered ct yields a
    // wrong secret rather than an error. Detection is via signature /
    // Finished verification (PROTOCOL.md §5). This is by design.
    let ss = dk
        .decapsulate_slice(ct_bytes)
        .map_err(|_| CryptoError::InvalidKey)?;
    let mut secret = [0u8; SHARED_SECRET_BYTES];
    secret.copy_from_slice(ss.as_slice());
    Ok(SharedSecret(secret))
}
