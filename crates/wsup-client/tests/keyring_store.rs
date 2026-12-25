//! OS-keyring store tests. On hosts without an available credential
//! store (e.g. headless CI without a secret service) these tests
//! probe once and skip with a printed reason — never silently pass.

use wsup_client::store::{
    FileStore, IdentityStore, KeyringStore, migrate_keyring_to_passphrase,
    migrate_passphrase_to_keyring,
};
use wsup_core::RoutingId;
use wsup_core::hex_encode;

fn temp_path(tag: &str) -> std::path::PathBuf {
    let uniq = RoutingId::new_random().unwrap().to_hex();
    std::env::temp_dir().join(format!("wsup-keyring-{tag}-{uniq}.store"))
}

fn keyring_available() -> bool {
    // Probe with a scratch entry that is immediately deleted.
    let probe_path = temp_path("probe");
    match keyring::Entry::new("com.wsup.identity.test-probe", "probe") {
        Ok(entry) => {
            let ok = entry.set_password("probe").is_ok() && entry.get_password().is_ok();
            let _ = entry.delete_credential();
            let _ = std::fs::remove_file(&probe_path);
            ok
        }
        Err(_) => false,
    }
}

#[test]
fn keyring_store_roundtrip_and_migration() {
    if !keyring_available() {
        eprintln!("SKIP: OS credential store unavailable in this environment");
        return;
    }
    let path = temp_path("roundtrip");
    let seed1;
    {
        let mut store = KeyringStore::load_or_create(&path).expect("create keyring store");
        seed1 = store.data().seed;
        // No seed plaintext on disk.
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(8).any(|w| w == &seed1[..8]));
        assert!(!raw.windows(64).any(|w| w == hex_encode(&seed1).as_bytes()));
        let peer = RoutingId::new_random().unwrap();
        let pk = wsup_crypto::IdentityKey::generate()
            .unwrap()
            .public_key_bytes()
            .to_vec();
        store.pin_contact(peer, &pk).unwrap();
    }
    {
        let store = KeyringStore::load_or_create(&path).expect("reload keyring store");
        assert_eq!(store.data().seed, seed1);
        assert_eq!(store.data().contacts.len(), 1);
    }

    // Migrate keyring -> passphrase -> keyring, verifying seed stability.
    let pass = "migration-test-passphrase-123";
    {
        let store = migrate_keyring_to_passphrase(&path, pass).expect("to passphrase");
        assert_eq!(store.data().seed, seed1);
        // Wrong passphrase must fail on the v1 file.
        assert!(FileStore::load_or_create(&path, "wrong-passphrase-999").is_err());
    }
    {
        let store = migrate_passphrase_to_keyring(&path, pass).expect("back to keyring");
        assert_eq!(store.data().seed, seed1);
        assert_eq!(store.data().contacts.len(), 1);
    }
    // Cleanup credential + file.
    {
        let store = KeyringStore::load_or_create(&path).unwrap();
        store.delete_keyring_entry().unwrap();
    }
    let _ = std::fs::remove_file(&path);

    // After deleting the keyring entry, loading the (removed) — recreate
    // is also covered elsewhere; here assert missing-entry fails closed
    // when a v2 file exists without its key: create fresh, delete key.
    let path2 = temp_path("missingkey");
    {
        let store = KeyringStore::load_or_create(&path2).unwrap();
        store.delete_keyring_entry().unwrap();
    }
    assert!(KeyringStore::load_or_create(&path2).is_err());
    let _ = std::fs::remove_file(&path2);
}
