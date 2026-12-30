//! Fuzz the CPace peer-reachable decoder (plan 0009, feature pq-pake).
//!
//! In a `CpaceOquake*` password channel the peer's CPace message `Y` (a 32-byte compressed
//! Ristretto point) is parsed from attacker-supplied bytes BEFORE authentication, inside
//! `cpace::finish`. Per CLAUDE.md this attacker-reachable decoder gets a fuzz target:
//! arbitrary bytes must never panic — `finish` returns `Err` on a wrong length, a
//! non-canonical / off-curve encoding, or an identity/degenerate point, and never indexes
//! out of bounds.
//!
//! Run: `cargo +nightly fuzz run cpace_decode`
#![no_main]

use libfuzzer_sys::fuzz_target;
use talkrypt_crypto::cpace::{self, Group, Profile};

fuzz_target!(|data: &[u8]| {
    // A fixed local state; the fuzzed bytes stand in for the peer's Y and its AD. Cover BOTH
    // groups: Ristretto255 (compressed-point decode) and X25519 (u-coordinate + ladder).
    let scalar = [7u8; 64];
    for group in [Group::Ristretto255, Group::X25519] {
        for profile in [Profile::Talkrypt, Profile::Draft] {
            let st =
                cpace::start_with_scalar_bytes(profile, group, b"fuzz-prk", b"ci", b"sid-fuzz", b"ad", &scalar);
            // Must be total on arbitrary peer bytes (never panic); Err is fine.
            let _ = cpace::finish(&st, data, data);
        }
    }
});
