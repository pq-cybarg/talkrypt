//! Fuzz the OQUAKE+ (augmented aPAKE) peer-reachable decoders (plan 0009 increments E + G,
//! feature pq-pake).
//!
//! OQUAKE+ parses peer-supplied protocol messages before authentication completes:
//!   * the server parses the client's `msg1` in `respond` (OQUAKE.Respond -> kemeleon
//!     decode -> ML-KEM encapsulate) before it knows whether the client holds the password;
//!   * the client parses the server's `msg2` in `finish` (OQUAKE.Finish decapsulate +
//!     PC.Respond: one-time-pad unmask -> PC-KEM DeriveKeyPair/Decaps);
//!   * the server parses the client's `msg3` in `verify`.
//! Per CLAUDE.md every attacker-reachable decoder gets a fuzz target: arbitrary bytes must
//! return a typed `Err`, never panic or index out of bounds. We exercise BOTH PC-KEM profiles
//! (ML-KEM-1024 and the hybrid X-Wing), since their decoders and message sizes differ. The
//! verifier/client/server state is built once per KEM (the KSF is deliberately expensive).
//!
//! Run: `cargo +nightly fuzz run oquakeplus_decode`
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use talkrypt_crypto::oquake_plus::{self, KsfProfile, PcKem, PlusClient, PlusServer, Verifier};

struct One {
    kem: PcKem,
    verifier: Verifier,
    client: PlusClient,
    server: PlusServer,
}

fn fixtures() -> &'static Vec<One> {
    static F: OnceLock<Vec<One>> = OnceLock::new();
    F.get_or_init(|| {
        let (prs, salt, u, s) = (b"fuzz-password".as_ref(), &[9u8; 32], b"c".as_ref(), b"s".as_ref());
        let pc = b"\x00\x08fuzz-ctx\x00\x00";
        [PcKem::MlKem1024, PcKem::XWing]
            .into_iter()
            .map(|kem| {
                let verifier = oquake_plus::gen_verifier(KsfProfile::Draft, kem, prs, salt, u, s).unwrap();
                let (client, msg1) =
                    oquake_plus::init(KsfProfile::Draft, kem, prs, salt, u, s, pc, b"").unwrap();
                let (server, _msg2) = oquake_plus::respond(&verifier, pc, b"", &msg1).unwrap();
                One { kem, verifier, client, server }
            })
            .collect()
    })
}

fuzz_target!(|data: &[u8]| {
    let pc = b"\x00\x08fuzz-ctx\x00\x00";
    for f in fixtures() {
        // Server parses an attacker-chosen msg1 pre-auth.
        let _ = oquake_plus::respond(&f.verifier, pc, b"", data);
        // Client parses an attacker-chosen msg2 (may fail closed, must never panic).
        let _ = oquake_plus::finish(&f.client, data);
        // Server parses an attacker-chosen msg3.
        let _ = oquake_plus::verify(&f.server, data);

        // Drive `finish` past the length gate into the crypto/decaps path with a
        // correctly-sized (per-KEM) msg2 whose bytes are attacker-controlled.
        if !data.is_empty() {
            let mut m2 = vec![data[0]; oquake_plus::msg2_len(f.kem)];
            let n = data.len().min(m2.len());
            m2[..n].copy_from_slice(&data[..n]);
            let _ = oquake_plus::finish(&f.client, &m2);
        }
    }
});
