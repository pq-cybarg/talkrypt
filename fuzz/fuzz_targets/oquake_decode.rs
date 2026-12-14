//! Fuzz the OQUAKE+ peer-reachable decoders (plan 0008, feature pq-pake).
//!
//! On an OquakePlus password channel the responder parses the initiator's `msg1`
//! (`eke_unmask` -> `kemeleon::decode_ek` -> an ML-KEM encapsulation key) BEFORE any
//! authentication — so, per CLAUDE.md, this attacker-reachable decoder gets a fuzz
//! target. Arbitrary bytes must never panic (the decoders are total: they return `Err`
//! on a bad length and never index out of bounds). A successful `decode_ek` must also
//! round-trip through `encode_ek` back to the same standard key.
//!
//! Run: `cargo +nightly fuzz run oquake_decode`
#![no_main]

use libfuzzer_sys::fuzz_target;
use talkrypt_crypto::{kemeleon, oquake};

fuzz_target!(|data: &[u8]| {
    // Kemeleon decode must be total; on success it re-encodes/re-decodes consistently.
    if let Ok(std_ek) = kemeleon::decode_ek(data) {
        // decode(encode(decode(x))) == decode(x): re-encoding the recovered standard key
        // and decoding again must reproduce it (randomized encode, deterministic decode).
        if let Ok(re) = kemeleon::encode_ek(&std_ek) {
            let back = kemeleon::decode_ek(&re).expect("re-encoded ek must decode");
            assert_eq!(back, std_ek, "kemeleon decode/encode round-trip mismatch");
        }
    }

    // The responder's msg1 parser (eke_unmask -> decode_ek -> ML-KEM ek -> encapsulate)
    // runs on peer-supplied bytes pre-auth — it must never panic on arbitrary input.
    let prk = b"fuzz-prk-00000000000000000000001";
    let _ = oquake::server_respond(prk, data, b"fuzz-ctx");
});
