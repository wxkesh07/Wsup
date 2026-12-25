//! Manual primitive/protocol micro-benchmarks (release profile).
//! Run: cargo run --release -p wsup-crypto --example bench
//! Prints per-operation samples with p50/p95. Hardware/compiler info
//! is recorded in docs/FINAL_DEVELOPMENT_REPORT.md alongside output.

use std::time::{Duration, Instant};
use wsup_core::{Envelope, Kind, Payload, RoutingId};
use wsup_crypto::identity::IdentityKey;
use wsup_crypto::{InitiatorSession, ResponderSession};

fn percentile(mut samples: Vec<Duration>, q: f64) -> Duration {
    samples.sort();
    let idx = ((samples.len() as f64 - 1.0) * q).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

fn report(name: &str, samples: &[Duration], unit_note: &str) {
    let p50 = percentile(samples.to_vec(), 0.50);
    let p95 = percentile(samples.to_vec(), 0.95);
    println!(
        "{name:34} n={:4} p50={:>10.1} p95={:>10.1}  ({unit_note})",
        samples.len(),
        p50.as_secs_f64() * 1e6,
        p95.as_secs_f64() * 1e6,
        unit_note = unit_note.replace("µs", "us")
    );
}

fn time_n<F: FnMut()>(n: usize, mut f: F) -> Vec<Duration> {
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f();
        out.push(t.elapsed());
    }
    out
}

fn main() {
    println!("WSUP primitive benchmarks (release, this machine; see FINAL report for environment)");
    println!(
        "sizes: ML-DSA-65 pk={}B sig={}B | ML-KEM-768 ek={}B ct={}B",
        wsup_core::IDENTITY_PK_BYTES,
        wsup_core::SIGNATURE_BYTES,
        wsup_core::KEM_EK_BYTES,
        wsup_core::KEM_CT_BYTES
    );

    let id = IdentityKey::generate().unwrap();
    let msg = b"WSUP benchmark message";
    let sig = id.sign(msg).unwrap();

    report(
        "ML-DSA-65 keygen (from seed)",
        &time_n(30, || {
            let seed = id.seed_bytes();
            std::hint::black_box(IdentityKey::from_seed(&seed).unwrap());
        }),
        "µs",
    );
    report(
        "ML-DSA-65 sign",
        &time_n(30, || {
            std::hint::black_box(id.sign(msg).unwrap());
        }),
        "µs",
    );
    report(
        "ML-DSA-65 verify",
        &time_n(30, || {
            let ok = wsup_crypto::identity::verify(id.public_key_bytes(), msg, &sig).is_ok();
            std::hint::black_box(ok);
        }),
        "µs",
    );

    report(
        "ML-KEM-768 keygen",
        &time_n(50, || {
            std::hint::black_box(wsup_crypto::kem::generate_keypair().unwrap());
        }),
        "µs",
    );
    let (dk, ek_bytes) = wsup_crypto::kem::generate_keypair().unwrap();
    let ek = wsup_crypto::kem::parse_encapsulation_key(&ek_bytes).unwrap();
    let (ct, _ss) = wsup_crypto::kem::encapsulate(&ek).unwrap();
    report(
        "ML-KEM-768 encapsulate",
        &time_n(50, || {
            std::hint::black_box(wsup_crypto::kem::encapsulate(&ek).unwrap());
        }),
        "µs",
    );
    report(
        "ML-KEM-768 decapsulate",
        &time_n(50, || {
            std::hint::black_box(wsup_crypto::kem::decapsulate(&dk, &ct).unwrap());
        }),
        "µs",
    );

    // Full handshake (both roles, fresh ephemeral keys each iteration).
    let id_i = IdentityKey::generate().unwrap();
    let id_r = IdentityKey::generate().unwrap();
    let ri = RoutingId::new_random().unwrap();
    let rr = RoutingId::new_random().unwrap();
    let mut handshake_times = Vec::new();
    let mut payload = vec![0u8; 1024];
    let mut enc_times = Vec::new();
    for _ in 0..20 {
        let t = Instant::now();
        let (mut i, hello) = InitiatorSession::new(id_i.clone(), ri, rr, None).unwrap();
        let mut r = ResponderSession::new(id_r.clone(), rr);
        let challenge = r.handle_hello(&hello, None).unwrap();
        let response = i.handle_challenge(&challenge).unwrap();
        let finished = r.handle_response(&response).unwrap();
        i.handle_finished(&finished).unwrap();
        handshake_times.push(t.elapsed());

        let t2 = Instant::now();
        let env = i.encrypt(&payload).unwrap();
        let _pt = r.decrypt(&env).unwrap();
        enc_times.push(t2.elapsed());
        payload[0] = payload[0].wrapping_add(1);
    }
    report("full handshake (4 flights, local)", &handshake_times, "µs");
    report("AES-256-GCM enc+dec 1KiB", &enc_times, "µs");

    // Envelope sizes actually observed.
    let (_i, hello) = InitiatorSession::new(id_i, ri, rr, None).unwrap();
    println!(
        "wire sizes: Hello={}B Challenge≈big (pk 1952 + ek 1184 + ct 1088 + sig 3309 + overhead) Data(1KiB pt)≈{}B",
        hello.body.len(),
        Envelope::new(
            Kind::Data,
            ri,
            rr,
            &Payload::Data {
                seq: 0,
                ciphertext: vec![0u8; 1024 + 16],
            },
        )
        .body
        .len()
    );
    println!(
        "note: primitive timings only — they do not by themselves establish protocol security."
    );
}
