//! Encrypted identity-store tests: roundtrip, wrong passphrase,
//! tamper detection, no plaintext secrets on disk, trust pinning.

use wsup_client::ClientError;
use wsup_client::store::{FileStore, IdentityStore, TrustOutcome};
use wsup_core::RoutingId;
use wsup_crypto::IdentityKey;

fn temp_path(tag: &str) -> std::path::PathBuf {
    let uniq = RoutingId::new_random().unwrap().to_hex();
    std::env::temp_dir().join(format!("wsup-store-{tag}-{uniq}.bin"))
}

#[test]
fn file_store_roundtrip_and_wrong_passphrase() {
    let path = temp_path("roundtrip");
    let pass = "correct horse battery staple";

    let seed1;
    let routing1;
    {
        let store = FileStore::load_or_create(&path, pass).unwrap();
        seed1 = store.data().seed;
        routing1 = store.data().routing;

        // The file must not contain the seed (hex or raw).
        let raw = std::fs::read(&path).unwrap();
        let hex = wsup_core::hex_encode(&seed1);
        assert!(!raw.windows(hex.len()).any(|w| w == hex.as_bytes()));
        assert!(!raw.windows(8).any(|w| w == &seed1[..8]));
    }
    {
        let store = FileStore::load_or_create(&path, pass).unwrap();
        assert_eq!(store.data().seed, seed1);
        assert_eq!(store.data().routing, routing1);
    }
    {
        let err = FileStore::load_or_create(&path, "definitely wrong passphrase").unwrap_err();
        assert!(matches!(err, ClientError::StoreAuthFailed));
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn tampered_store_rejected() {
    let path = temp_path("tamper");
    let pass = "tamper-test-passphrase";
    {
        let _store = FileStore::load_or_create(&path, pass).unwrap();
    }
    let mut raw = std::fs::read(&path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0xFF;
    std::fs::write(&path, &raw).unwrap();
    assert!(matches!(
        FileStore::load_or_create(&path, pass).unwrap_err(),
        ClientError::StoreAuthFailed
    ));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn trust_pinning_new_then_changed() {
    let path = temp_path("pinning");
    let pass = "pinning-test-passphrase";
    let mut store = FileStore::load_or_create(&path, pass).unwrap();
    let peer = RoutingId::new_random().unwrap();
    let pk1 = IdentityKey::generate().unwrap().public_key_bytes().to_vec();
    let pk2 = IdentityKey::generate().unwrap().public_key_bytes().to_vec();

    assert_eq!(
        store.pin_contact(peer, &pk1).unwrap(),
        TrustOutcome::NewlyPinnedUnverified
    );
    assert_eq!(
        store.pin_contact(peer, &pk1).unwrap(),
        TrustOutcome::KnownUnverified
    );
    // Changed key: pin must refuse to overwrite (fail-closed upstream).
    assert_eq!(
        store.pin_contact(peer, &pk2).unwrap(),
        TrustOutcome::Changed
    );
    assert_eq!(store.contact(&peer).unwrap().public_key, pk1);

    store.mark_verified(&peer).unwrap();
    assert_eq!(
        store.pin_contact(peer, &pk1).unwrap(),
        TrustOutcome::KnownVerified
    );

    // Explicit reset (user re-verified OOB) allows a new pin as unverified.
    store.reset_contact(&peer).unwrap();
    assert_eq!(
        store.pin_contact(peer, &pk2).unwrap(),
        TrustOutcome::NewlyPinnedUnverified
    );
    let _ = std::fs::remove_file(&path);
}
