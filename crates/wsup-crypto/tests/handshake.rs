//! Protocol scenario tests (PROTOCOL.md §§4–9). Each test maps to the
//! acceptance scenarios in docs/FINAL_DEVELOPMENT_REPORT.md §tests.
//! Test keys are freshly generated in-memory; nothing is persisted.

use wsup_core::{Envelope, Kind, Payload, RoutingId};
use wsup_crypto::identity::fingerprint_of;
use wsup_crypto::{CryptoError, IdentityKey, InitiatorSession, ResponderSession};

fn pair() -> (IdentityKey, IdentityKey, RoutingId, RoutingId) {
    (
        IdentityKey::generate().unwrap(),
        IdentityKey::generate().unwrap(),
        RoutingId::new_random().unwrap(),
        RoutingId::new_random().unwrap(),
    )
}

fn start(
    id_i: IdentityKey,
    id_r: IdentityKey,
    ri: RoutingId,
    rr: RoutingId,
    expected_peer_pk: Option<Vec<u8>>,
) -> (InitiatorSession, ResponderSession, Envelope) {
    let r_pk = id_r.public_key_bytes().to_vec();
    let _ = r_pk;
    let (i, hello) = InitiatorSession::new(id_i, ri, rr, expected_peer_pk).unwrap();
    let r = ResponderSession::new(id_r, rr);
    (i, r, hello)
}

/// Full happy-path handshake; returns confirmed (initiator, responder).
fn established() -> (InitiatorSession, ResponderSession) {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let response = i.handle_challenge(&challenge).unwrap();
    let finished = r.handle_response(&response).unwrap();
    i.handle_finished(&finished).unwrap();
    assert!(i.is_confirmed() && r.is_confirmed());
    (i, r)
}

fn tamper(env: &Envelope, f: impl Fn(&mut Payload)) -> Envelope {
    let mut p = env.payload().unwrap();
    f(&mut p);
    Envelope::new(env.kind, env.from, env.to, &p)
}

fn flip_first(bytes: &mut [u8]) {
    bytes[0] ^= 0x01;
}

// 1. Happy handshake + shared session id
#[test]
fn happy_handshake_shared_session_id() {
    let (i, r) = established();
    assert_eq!(
        i.established().unwrap().session_id(),
        r.established().unwrap().session_id()
    );
}

// 2. Data initiator -> responder
#[test]
fn data_initiator_to_responder() {
    let (mut i, mut r) = established();
    let env = i.encrypt(b"hello responder").unwrap();
    assert_eq!(r.decrypt(&env).unwrap(), b"hello responder");
}

// 3. Data responder -> initiator
#[test]
fn data_responder_to_initiator() {
    let (mut i, mut r) = established();
    let env = r.encrypt(b"hello initiator").unwrap();
    assert_eq!(i.decrypt(&env).unwrap(), b"hello initiator");
}

// 4. Interleaved bidirectional stream keeps per-direction sequence
#[test]
fn interleaved_bidirectional_stream() {
    let (mut i, mut r) = established();
    for n in 0..25u64 {
        let msg = format!("msg-{n}");
        let env = i.encrypt(msg.as_bytes()).unwrap();
        assert_eq!(r.decrypt(&env).unwrap(), msg.as_bytes());
        let reply = format!("ack-{n}");
        let env = r.encrypt(reply.as_bytes()).unwrap();
        assert_eq!(i.decrypt(&env).unwrap(), reply.as_bytes());
    }
}

// 5. Tampered responder signature rejected
#[test]
fn tampered_responder_signature_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let bad = tamper(&challenge, |p| {
        if let Payload::Challenge { sig_b, .. } = p {
            flip_first(sig_b);
        }
    });
    assert_eq!(
        i.handle_challenge(&bad).unwrap_err(),
        CryptoError::BadSignature
    );
}

// 6. Tampered responder KEM ciphertext rejected (transcript-bound)
#[test]
fn tampered_ct_b_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let bad = tamper(&challenge, |p| {
        if let Payload::Challenge { ct_b, .. } = p {
            flip_first(ct_b);
        }
    });
    assert!(i.handle_challenge(&bad).is_err());
}

// 7. Tampered initiator signature rejected
#[test]
fn tampered_initiator_signature_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let response = i.handle_challenge(&challenge).unwrap();
    let bad = tamper(&response, |p| {
        if let Payload::Response { sig_a, .. } = p {
            flip_first(sig_a);
        }
    });
    assert_eq!(
        r.handle_response(&bad).unwrap_err(),
        CryptoError::BadSignature
    );
}

// 8. Tampered initiator KEM ciphertext rejected
#[test]
fn tampered_ct_a_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let response = i.handle_challenge(&challenge).unwrap();
    let bad = tamper(&response, |p| {
        if let Payload::Response { ct_a, .. } = p {
            flip_first(ct_a);
        }
    });
    assert!(r.handle_response(&bad).is_err());
}

// 9. Tampered initiator Finished MAC rejected by responder
#[test]
fn tampered_finished_i_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let response = i.handle_challenge(&challenge).unwrap();
    let bad = tamper(&response, |p| {
        if let Payload::Response { finished_i, .. } = p {
            flip_first(finished_i);
        }
    });
    assert_eq!(
        r.handle_response(&bad).unwrap_err(),
        CryptoError::BadFinished
    );
}

// 10. Tampered responder Finished MAC rejected; initiator not confirmed
#[test]
fn tampered_finished_r_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let response = i.handle_challenge(&challenge).unwrap();
    let finished = r.handle_response(&response).unwrap();
    let bad = tamper(&finished, |p| {
        if let Payload::Finished { finished_r } = p {
            flip_first(finished_r);
        }
    });
    assert_eq!(
        i.handle_finished(&bad).unwrap_err(),
        CryptoError::BadFinished
    );
    assert!(!i.is_confirmed());
}

// 11. Replayed Data rejected (strict sequence)
#[test]
fn replayed_data_rejected() {
    let (mut i, mut r) = established();
    let env = i.encrypt(b"once").unwrap();
    assert!(r.decrypt(&env).is_ok());
    assert_eq!(
        r.decrypt(&env).unwrap_err(),
        CryptoError::SequenceMismatch {
            expected: 1,
            got: 0
        }
    );
}

// 12. Out-of-order Data rejected, then in-order delivery still works
#[test]
fn out_of_order_data_rejected_then_recovers() {
    let (mut i, mut r) = established();
    let e0 = i.encrypt(b"zero").unwrap();
    let e1 = i.encrypt(b"one").unwrap();
    assert!(r.decrypt(&e1).is_err());
    assert_eq!(r.decrypt(&e0).unwrap(), b"zero");
    assert_eq!(r.decrypt(&e1).unwrap(), b"one");
}

// 13. Tampered Data ciphertext rejected; receiver state unchanged
#[test]
fn tampered_data_rejected_state_unchanged() {
    let (mut i, mut r) = established();
    let env = i.encrypt(b"integrity").unwrap();
    let bad = tamper(&env, |p| {
        if let Payload::Data { ciphertext, .. } = p {
            flip_first(ciphertext);
        }
    });
    assert_eq!(r.decrypt(&bad).unwrap_err(), CryptoError::DecryptionFailed);
    assert_eq!(r.decrypt(&env).unwrap(), b"integrity");
}

// 14. Wrong-recipient Data rejected
#[test]
fn wrong_recipient_data_rejected() {
    let (mut i, mut r) = established();
    let mut env = i.encrypt(b"for responder only").unwrap();
    env.to = RoutingId::new_random().unwrap();
    assert_eq!(r.decrypt(&env).unwrap_err(), CryptoError::RoutingMismatch);
}

// 15. Reflection: Challenge fed to responder's Hello handler rejected
#[test]
fn reflection_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (_i, mut r, hello) = start(id_i.clone(), id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let mut r2 = ResponderSession::new(IdentityKey::from_seed(&id_i.seed_bytes()).unwrap(), rr);
    assert_eq!(
        r2.handle_hello(&challenge, None).unwrap_err(),
        CryptoError::UnexpectedMessage
    );
}

// 16. Downgrade: unsupported protocol version byte rejected at decode
#[test]
fn downgrade_version_rejected() {
    let (_id_i, _id_r, ri, rr) = pair();
    let (_i, _r, hello) = start(
        IdentityKey::generate().unwrap(),
        IdentityKey::generate().unwrap(),
        ri,
        rr,
        None,
    );
    let mut bytes = hello.encode();
    bytes[0] = 0; // version 0 does not exist in WSUP v1
    assert!(Envelope::decode(&bytes).is_err());
    bytes[0] = 2;
    assert!(Envelope::decode(&bytes).is_err());
}

// 17. Unknown suite identifier rejected
#[test]
fn unknown_suite_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (_i, mut r, _hello) = start(id_i, id_r, ri, rr, None);
    let mut p = Payload::Hello {
        suite: b"WSUP0-OLD".to_vec(),
        initiator_pk: vec![0u8; wsup_core::IDENTITY_PK_BYTES],
        ek_a: vec![0u8; wsup_core::KEM_EK_BYTES],
        nonce_a: [7u8; 32],
    };
    if let Payload::Hello { suite, .. } = &mut p {
        let _ = suite;
    }
    let env = Envelope::new(Kind::Hello, ri, rr, &p);
    assert!(r.handle_hello(&env, None).is_err());
}

// 18. Truncated Challenge rejected without panic
#[test]
fn truncated_challenge_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let mut body = challenge.body.clone();
    body.truncate(100);
    let bad = Envelope::from_raw_body(Kind::Challenge, challenge.from, challenge.to, body);
    assert!(i.handle_challenge(&bad).is_err());
}

// 19. Oversize plaintext rejected before encryption
#[test]
fn oversize_plaintext_rejected() {
    let (mut i, _r) = established();
    let big = vec![b'a'; wsup_core::MAX_PLAINTEXT_BYTES + 1];
    assert_eq!(i.encrypt(&big).unwrap_err(), CryptoError::PlaintextTooLarge);
}

// 20. Identity-key change detected by initiator (pinned-key mismatch)
#[test]
fn initiator_detects_identity_change() {
    let (id_i, id_r, ri, rr) = pair();
    let impostor_pk = IdentityKey::generate().unwrap().public_key_bytes().to_vec();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, Some(impostor_pk));
    let challenge = r.handle_hello(&hello, None).unwrap();
    assert_eq!(
        i.handle_challenge(&challenge).unwrap_err(),
        CryptoError::IdentityChanged
    );
}

// 21. Identity-key change detected by responder
#[test]
fn responder_detects_identity_change() {
    let (id_i, id_r, ri, rr) = pair();
    let (_i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let wrong_pk = IdentityKey::generate().unwrap().public_key_bytes().to_vec();
    assert_eq!(
        r.handle_hello(&hello, Some(&wrong_pk)).unwrap_err(),
        CryptoError::IdentityChanged
    );
}

// 22. Restart: Data from an old session fails in a fresh session
#[test]
fn restart_replay_old_data_fails() {
    let (mut i, r) = established();
    let old_env = i.encrypt(b"from old session").unwrap();
    drop((i, r));

    // Fresh endpoints (new ephemeral keys, new session id).
    let (id_i, id_r, ri, rr) = pair();
    let (mut i2, mut r2, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r2.handle_hello(&hello, None).unwrap();
    let response = i2.handle_challenge(&challenge).unwrap();
    let finished = r2.handle_response(&response).unwrap();
    i2.handle_finished(&finished).unwrap();
    // Even if routed to the new responder, old ciphertext must fail.
    let mut replayed = old_env.clone();
    replayed.from = old_env.from;
    replayed.to = rr;
    assert!(r2.decrypt(&replayed).is_err());
    let _ = &mut i2;
}

// 23. Cross-session handshake replay: old Response fails in new session
#[test]
fn cross_session_response_replay_fails() {
    let (id_i, id_r, ri, rr) = pair();
    let id_i_seed = id_i.seed_bytes();
    let id_r_seed = id_r.seed_bytes();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let old_response = i.handle_challenge(&challenge).unwrap();
    drop((i, r));

    let (mut i2, mut r2, hello2) = start(
        IdentityKey::from_seed(&id_i_seed).unwrap(),
        IdentityKey::from_seed(&id_r_seed).unwrap(),
        ri,
        rr,
        None,
    );
    let _challenge2 = r2.handle_hello(&hello2, None).unwrap();
    assert!(r2.handle_response(&old_response).is_err());
    let _ = &mut i2;
}

// 24. Data before key confirmation rejected on both sides
#[test]
fn data_before_confirmation_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    assert!(i.encrypt(b"too soon").is_err());
    let challenge = r.handle_hello(&hello, None).unwrap();
    assert!(r.encrypt(b"too soon").is_err());
    let response = i.handle_challenge(&challenge).unwrap();
    // Initiator still lacks responder Finished confirmation.
    assert!(i.encrypt(b"still too soon").is_err());
    let _finished = r.handle_response(&response).unwrap();
    assert!(r.encrypt(b"responder may send").is_ok());
}

// 25. Double Challenge handling rejected (ephemeral key consumed)
#[test]
fn double_challenge_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    assert!(i.handle_challenge(&challenge).is_ok());
    assert!(i.handle_challenge(&challenge).is_err());
}

// 26. Fingerprint shape + same plaintext encrypts differently (fresh seq/nonce)
#[test]
fn fingerprint_shape_and_nonce_uniqueness() {
    let id = IdentityKey::generate().unwrap();
    let fp = fingerprint_of(id.public_key_bytes());
    assert_eq!(fp.len(), 64);
    assert!(fp.chars().all(|c| c.is_ascii_hexdigit()));

    let (mut i, mut r) = established();
    let e0 = i.encrypt(b"same plaintext").unwrap();
    let e1 = i.encrypt(b"same plaintext").unwrap();
    let body = |e: &Envelope| e.body.clone();
    assert_ne!(body(&e0), body(&e1)); // different seq => different nonce/ciphertext
    assert_eq!(r.decrypt(&e0).unwrap(), b"same plaintext");
    assert_eq!(r.decrypt(&e1).unwrap(), b"same plaintext");
}

// 27. ML-KEM adapter rejects malformed encapsulation-key lengths
#[test]
fn kem_rejects_bad_ek_length() {
    assert_eq!(
        wsup_crypto::kem::parse_encapsulation_key(&[0u8; 10]).unwrap_err(),
        CryptoError::InvalidKey
    );
    let (dk, ek) = wsup_crypto::kem::generate_keypair().unwrap();
    assert_eq!(ek.len(), wsup_core::KEM_EK_BYTES);
    let parsed = wsup_crypto::kem::parse_encapsulation_key(&ek).unwrap();
    let (ct, ss_send) = wsup_crypto::kem::encapsulate(&parsed).unwrap();
    assert_eq!(ct.len(), wsup_core::KEM_CT_BYTES);
    let ss_recv = wsup_crypto::kem::decapsulate(&dk, &ct).unwrap();
    assert_eq!(ss_send.as_bytes(), ss_recv.as_bytes());
    assert_eq!(
        wsup_crypto::kem::decapsulate(&dk, &[0u8; 3]).unwrap_err(),
        CryptoError::InvalidKey
    );
}

// Deterministic seed fixture (regression pin, NOT an official NIST
// KAT: pins this library's output for seed 0x07*64 so silent library
// drift is detected; official ACVP vectors remain a roadmap item).
#[test]
fn fixed_seed_kem_regression_pin() {
    let (dk, ek) = wsup_crypto::kem::keypair_from_seed(&[7u8; 64]);
    // SHA-256 of the 1184-byte encapsulation key for seed 0x07*64.
    assert_eq!(
        sha256_hex(&ek),
        "c12e9e39db6758fc2ba63a638785b04f8efe3d7df23ba09803b4e39ba2fbc707"
    );
    let parsed = wsup_crypto::kem::parse_encapsulation_key(&ek).unwrap();
    let (ct, ss1) = wsup_crypto::kem::encapsulate(&parsed).unwrap();
    let ss2 = wsup_crypto::kem::decapsulate(&dk, &ct).unwrap();
    assert_eq!(ss1.as_bytes(), ss2.as_bytes());
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    wsup_core::hex_encode(&h.finalize())
}

// 28. Wrong-direction reflection: Finished fed as a Challenge rejected
#[test]
fn finished_as_challenge_rejected() {
    let (id_i, id_r, ri, rr) = pair();
    let (mut i, mut r, hello) = start(id_i, id_r, ri, rr, None);
    let challenge = r.handle_hello(&hello, None).unwrap();
    let response = i.handle_challenge(&challenge).unwrap();
    let finished = r.handle_response(&response).unwrap();
    let mut wrong_kind = finished.clone();
    wrong_kind.kind = Kind::Challenge;
    // Rejected either way: as Challenge the 32-byte body cannot decode
    // (fails closed at parse), and kind/state checks guard the rest.
    assert!(i.handle_challenge(&wrong_kind).is_err());
}
