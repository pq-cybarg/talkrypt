//! Fuzz the OQUAKE+ (augmented aPAKE) peer-reachable decoders (plan 0009 increment E,
//! feature pq-pake).
//!
//! OQUAKE+ parses peer-supplied protocol messages before authentication completes:
//!   * the server parses the client's `msg1` in `respond` (OQUAKE.Respond -> kemeleon
//!     decode -> ML-KEM encapsulate) before it knows whether the client holds the password;
//!   * the client parses the server's `msg2` in `finish` (OQUAKE.Finish decapsulate +
//!     PC.Respond: one-time-pad unmask -> ML-KEM DeriveKeyPair/Decaps);
//!   * the server parses the client's `msg3` in `verify`.
//! Per CLAUDE.md every attacker-reachable decoder gets a fuzz target: arbitrary bytes must
//! return a typed `Err`, never panic or index out of bounds. The verifier/client/server
//! state is built once (the KSF is deliberately expensive) and reused across inputs.
//!
//! Run: `cargo +nightly fuzz run oquakeplus_decode`
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use talkrypt_crypto::oquake_plus::{self, KsfProfile, PlusClient, PlusServer, Verifier};

struct Fixtures {
    verifier: Verifier,
    client: PlusClient,
    server: PlusServer,
    // A genuine msg1, so `respond`/`finish` also run on well-formed-prefix inputs.
    msg1: Vec<u8>,
}

fn fixtures() -> &'static Fixtures {
    static F: OnceLock<Fixtures> = OnceLock::new();
    F.get_or_init(|| {
        let (prs, salt, u, s) = (b"fuzz-password".as_ref(), &[9u8; 32], b"c".as_ref(), b"s".as_ref());
        let pc = b"\x00\x08fuzz-ctx\x00\x00";
        let verifier = oquake_plus::gen_verifier(KsfProfile::Draft, prs, salt, u, s).unwrap();
        let (client, msg1) = oquake_plus::init(KsfProfile::Draft, prs, salt, u, s, pc, b"").unwrap();
        let (server, _msg2) = oquake_plus::respond(&verifier, pc, b"", &msg1).unwrap();
        Fixtures { verifier, client, server, msg1 }
    })
}

fuzz_target!(|data: &[u8]| {
    let f = fixtures();
    let pc = b"\x00\x08fuzz-ctx\x00\x00";

    // Server parses an attacker-chosen msg1 pre-auth.
    let _ = oquake_plus::respond(&f.verifier, pc, b"", data);

    // Client parses an attacker-chosen msg2 (may fail closed, must never panic).
    let _ = oquake_plus::finish(&f.client, data);

    // Server parses an attacker-chosen msg3.
    let _ = oquake_plus::verify(&f.server, data);

    // Also exercise `finish` on a well-formed-length msg2 whose tail is attacker-controlled:
    // splice the genuine msg1 prefix is irrelevant for msg2, but feeding a correctly-sized
    // buffer drives the parser past the length gate into the crypto path.
    if !data.is_empty() {
        let mut m2 = vec![data[0]; oquake_plus::MSG2_LEN];
        let n = data.len().min(m2.len());
        m2[..n].copy_from_slice(&data[..n]);
        let _ = oquake_plus::finish(&f.client, &m2);
    }
    let _ = &f.msg1;
});
