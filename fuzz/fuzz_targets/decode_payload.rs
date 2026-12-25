#![no_main]
//! Fuzz target: per-kind payload decoders must never panic.
//! Run (when cargo-fuzz is installed): cargo fuzz run decode_payload
use libfuzzer_sys::fuzz_target;
use wsup_core::{Kind, Payload};

fuzz_target!(|data: &[u8]| {
    for kind in [
        Kind::Hello,
        Kind::Challenge,
        Kind::Response,
        Kind::Finished,
        Kind::Data,
    ] {
        let _ = Payload::decode_body(kind, data);
    }
});
