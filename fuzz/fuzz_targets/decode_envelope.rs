#![no_main]
//! Fuzz target: envelope decoder must never panic on arbitrary input.
//! Run (when cargo-fuzz is installed): cargo fuzz run decode_envelope
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(env) = wsup_core::Envelope::decode(data) {
        let _ = env.payload();
    }
});
