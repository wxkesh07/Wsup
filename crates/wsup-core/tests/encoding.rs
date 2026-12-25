//! Canonical-encoding strictness tests (PROTOCOL.md §3).

use wsup_core::{
    CoreError, Envelope, IDENTITY_PK_BYTES, KEM_EK_BYTES, Kind, MAX_FRAME_BYTES, Payload, RoutingId,
};

fn sample_envelope() -> Envelope {
    Envelope::new(
        Kind::Hello,
        RoutingId([1u8; 16]),
        RoutingId([2u8; 16]),
        &Payload::Hello {
            suite: wsup_core::SUITE_ID.to_vec(),
            initiator_pk: vec![9u8; IDENTITY_PK_BYTES],
            ek_a: vec![3u8; KEM_EK_BYTES],
            nonce_a: [7u8; 32],
        },
    )
}

#[test]
fn envelope_roundtrip_preserves_fields() {
    let env = sample_envelope();
    let bytes = env.encode();
    let decoded = Envelope::decode(&bytes).unwrap();
    assert_eq!(decoded, env);
    match decoded.payload().unwrap() {
        Payload::Hello { initiator_pk, .. } => {
            assert_eq!(initiator_pk.len(), IDENTITY_PK_BYTES)
        }
        _ => panic!("expected Hello"),
    }
}

#[test]
fn trailing_bytes_rejected() {
    let mut bytes = sample_envelope().encode();
    bytes.push(0x00);
    assert_eq!(
        Envelope::decode(&bytes).unwrap_err(),
        CoreError::LengthOverflow
    );
}

#[test]
fn truncated_header_rejected() {
    assert!(Envelope::decode(&[1, 1, 0, 0]).is_err());
}

#[test]
fn oversize_frame_rejected() {
    let big = vec![0u8; MAX_FRAME_BYTES + 1];
    assert_eq!(
        Envelope::decode(&big).unwrap_err(),
        CoreError::FrameTooLarge(MAX_FRAME_BYTES + 1)
    );
}

#[test]
fn bad_version_and_kind_rejected() {
    let mut bytes = sample_envelope().encode();
    bytes[0] = 99;
    assert_eq!(
        Envelope::decode(&bytes).unwrap_err(),
        CoreError::UnsupportedVersion(99)
    );
    let mut bytes = sample_envelope().encode();
    bytes[1] = 42;
    assert_eq!(
        Envelope::decode(&bytes).unwrap_err(),
        CoreError::UnknownKind(42)
    );
}

#[test]
fn routing_id_hex_roundtrip_and_validation() {
    let id = RoutingId::new_random().unwrap();
    assert_eq!(RoutingId::from_hex(&id.to_hex()).unwrap(), id);
    assert!(RoutingId::from_hex("xyz").is_err());
    assert!(RoutingId::from_hex(&"zz".repeat(16)).is_err());
    assert!(RoutingId::from_hex(&"ab".repeat(15)).is_err());
}

#[test]
fn fixed_field_wrong_size_rejected() {
    // Hello with a short encapsulation key must not parse.
    let env = Envelope::new(
        Kind::Hello,
        RoutingId([1u8; 16]),
        RoutingId([2u8; 16]),
        &Payload::Hello {
            suite: wsup_core::SUITE_ID.to_vec(),
            initiator_pk: vec![9u8; IDENTITY_PK_BYTES],
            ek_a: vec![3u8; 10], // wrong size on purpose
            nonce_a: [7u8; 32],
        },
    );
    assert!(env.payload().is_err());
}

/// Deterministic mutation sweep: flipping/truncating any prefix of a
/// valid frame must never panic (regression corpus for the fuzzer).
#[test]
fn mutations_never_panic() {
    let bytes = sample_envelope().encode();
    for len in 0..bytes.len() {
        let _ = Envelope::decode(&bytes[..len]); // ok or err, never panic
    }
    for i in (0..bytes.len()).step_by(37) {
        let mut mutated = bytes.clone();
        mutated[i] ^= 0xFF;
        let _ = Envelope::decode(&mutated);
    }
}
