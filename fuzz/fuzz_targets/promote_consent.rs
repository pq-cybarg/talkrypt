#![no_main]
//! Fuzz the `PromoteBody` and `ConsentBody` second-stage body decoders in
//! `talkrypt-core` (L2-02).
//!
//! These are attacker-reachable and PRE-AUTH: `Frame::decode` carries tags 13/14/19
//! as opaque bytes, and the structured body is decoded in the handler BEFORE the
//! ML-DSA-87 signature over the body is verified (decode must run first to produce
//! the bytes the signature covers). So, like every other attacker-reachable decoder
//! (CLAUDE.md), they must never panic / over-read / over-allocate on hostile input,
//! and must round-trip. Manual review found them bounded (PromoteBody caps `picked`
//! at MAX_PICKED, ConsentBody is fixed-shape); this target locks that in.
//!
//! Run: `cargo +nightly fuzz run promote_consent`

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = talkrypt_core::engine::fuzz_decode_promote_consent(data);
});
