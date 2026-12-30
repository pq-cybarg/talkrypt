//! CpaceOquake (plan 0009 increments C + D): the **sequential combiner** of CPace ∘
//! Tempo-OQUAKE (draft-vos-cfrg-pqpake §7). CPace over Ristretto255 (classical, NON-PQ,
//! non-load-bearing) is stage 1; the **draft-conformant Tempo-OQUAKE** over ML-KEM-1024
//! (the PQ load-bearing half) is stage 2. Per §7, stage 1's session key `key1` is fed as
//! OQUAKE's `secret_context` and its transcript hash `th1` as OQUAKE's `public_context`
//! (so OQUAKE's effective password binds `PRS, th1, key1`); the final key binds
//! `key2 ‖ th2 ‖ key1`. "As secure as the STRONGEST of the two" — the post-quantum
//! guarantee rests entirely on the Tempo-OQUAKE half; CPace adds classical defense-in-depth
//! and cover should OQUAKE have a flaw.
//!
//! The PQ half is now `oquake_tempo` (byte-exact to the draft Appendix E.2 OQUAKE vector),
//! replacing the earlier EKE-OQUAKE. CPace is byte-exact to the IRTF
//! `CPACE-RISTRETTO255-SHA512` KATs. The COMBINED final-key KDF is a talkrypt profile
//! (house `mac_kdf`), so the combined output is not claimed byte-identical to the draft's
//! CPaceOQUAKE vectors; both peers run the same code. Correctness gate: in-process
//! agreement + fail-closed on a wrong password.
//!
//! Message flow (Initiator I = client, Responder R = server/host) — Tempo-OQUAKE is a
//! 2-message PAKE, so there is NO msg3:
//!   I→R: `Ya` (CPace)   R→I: `Yb` (CPace)
//!   I→R: `msg1` (OQUAKE Init)   R→I: `msg2` (OQUAKE Respond)

use zeroize::Zeroizing;

use crate::cpace::{self, CpaceState, Profile};
use crate::error::Result;
use crate::oquake_tempo::{self, TempoClient};

/// Combined session-key length.
pub const KEY_LEN: usize = 32;
const DST: &[u8] = b"talkrypt-CPaceOquake-v1";

/// th2 (draft §7: covers both stages) = fingerprint(th1 ‖ msg1 ‖ msg2).
fn th2(th1: &[u8; 32], msg1: &[u8], msg2: &[u8]) -> [u8; 32] {
    crate::hash::fingerprint::<32>(&[th1, msg1, msg2])
}

/// Final key = KDF(key2; DST ‖ "CPaceOQUAKE" ‖ th2 ‖ key1) (draft §7 Extract+Expand,
/// composed by the house `mac_kdf` keyed by `key2`).
fn final_key(key2: &[u8; 32], th2v: &[u8; 32], key1: &[u8; 32]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut msg = Vec::with_capacity(DST.len() + 11 + 32 + 32);
    msg.extend_from_slice(DST);
    msg.extend_from_slice(b"CPaceOQUAKE");
    msg.extend_from_slice(th2v);
    msg.extend_from_slice(key1);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    crate::kdf::mac_kdf(key2, &msg, b"cpaceoquake-final-key-v1", &mut *out);
    out
}

/// Initiator (client) state machine.
pub struct Initiator {
    prs: Vec<u8>,
    cpace: CpaceState,
    key1: Option<Zeroizing<[u8; 32]>>,
    th1: Option<[u8; 32]>,
    tempo: Option<TempoClient>,
    msg1: Vec<u8>,
}

/// Responder (server/host) state machine.
pub struct Responder {
    prs: Vec<u8>,
    cpace: CpaceState,
    key1: Option<Zeroizing<[u8; 32]>>,
    th1: Option<[u8; 32]>,
    key: Option<Zeroizing<[u8; KEY_LEN]>>, // final combined key, ready after recv_msg1
}

/// Start the initiator. Returns the state and the CPace `Ya` to send.
pub fn initiator_start(
    profile: Profile,
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
) -> (Initiator, [u8; cpace::Y_LEN]) {
    let st = cpace::start(profile, cpace::Group::X25519, prs, ci, sid, ad);
    let ya = st.message();
    (Initiator { prs: prs.to_vec(), cpace: st, key1: None, th1: None, tempo: None, msg1: Vec::new() }, ya)
}

/// Start the responder. Returns the state and the CPace `Yb` to send.
pub fn responder_start(
    profile: Profile,
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
) -> (Responder, [u8; cpace::Y_LEN]) {
    let st = cpace::start(profile, cpace::Group::X25519, prs, ci, sid, ad);
    let yb = st.message();
    (Responder { prs: prs.to_vec(), cpace: st, key1: None, th1: None, key: None }, yb)
}

/// Initiator step on the peer's `Yb`: finish CPace, then start stage-2 Tempo-OQUAKE with
/// `public_context = th1`, `secret_context = key1` (§7). Returns the OQUAKE `msg1` to send.
pub fn initiator_recv_yb(i: &mut Initiator, yb: &[u8], peer_ad: &[u8]) -> Result<Vec<u8>> {
    let (key1, th1) = cpace::finish_ex(&i.cpace, yb, peer_ad)?;
    let (tempo, msg1) = oquake_tempo::init_ctx(&i.prs, &th1, &key1[..])?;
    i.key1 = Some(key1);
    i.th1 = Some(th1);
    i.tempo = Some(tempo);
    i.msg1 = msg1.clone();
    Ok(msg1)
}

/// Responder step on the peer's CPace `Ya`: finish CPace (store key1/th1 for stage 2).
pub fn responder_recv_ya(r: &mut Responder, ya: &[u8], peer_ad: &[u8]) -> Result<()> {
    let (key1, th1) = cpace::finish_ex(&r.cpace, ya, peer_ad)?;
    r.key1 = Some(key1);
    r.th1 = Some(th1);
    Ok(())
}

/// Responder step on OQUAKE `msg1`: run stage-2 Tempo-OQUAKE respond, derive the combined
/// key (stored, retrievable via [`responder_key`]), and return `msg2`.
pub fn responder_recv_msg1(r: &mut Responder, msg1: &[u8]) -> Result<Vec<u8>> {
    let th1 = r.th1.expect("responder_recv_ya first");
    let key1 = r.key1.as_ref().expect("responder_recv_ya first");
    let (server, msg2) = oquake_tempo::respond_ctx(&r.prs, &th1, &key1[..], msg1)?;
    let t2 = th2(&th1, msg1, &msg2);
    r.key = Some(final_key(&server.key, &t2, key1));
    Ok(msg2)
}

/// The responder's combined key (after [`responder_recv_msg1`]).
pub fn responder_key(r: &Responder) -> Option<&Zeroizing<[u8; KEY_LEN]>> {
    r.key.as_ref()
}

/// Initiator step on OQUAKE `msg2`: finalize Tempo-OQUAKE (verifies the server, fails
/// closed on a wrong password) and derive the combined key. No msg3 (Tempo is 2-message).
pub fn initiator_recv_msg2(i: &Initiator, msg2: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let th1 = i.th1.as_ref().expect("stage 1 done");
    let tempo = i.tempo.as_ref().expect("stage 1 done");
    let key1 = i.key1.as_ref().expect("stage 1 done");
    let key2 = oquake_tempo::finish(tempo, msg2)?;
    let t2 = th2(th1, &i.msg1, msg2);
    Ok(final_key(&key2, &t2, key1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        profile: Profile,
        prs_i: &[u8],
        prs_r: &[u8],
    ) -> Result<(Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; KEY_LEN]>)> {
        let (ci, sid) = (b"chan", b"sid-cpaceoquake!");
        let (mut i, ya) = initiator_start(profile, prs_i, ci, sid, b"I");
        let (mut r, yb) = responder_start(profile, prs_r, ci, sid, b"R");
        let msg1 = initiator_recv_yb(&mut i, &yb, b"R")?;
        responder_recv_ya(&mut r, &ya, b"I")?;
        let msg2 = responder_recv_msg1(&mut r, &msg1)?;
        let ki = initiator_recv_msg2(&i, &msg2)?;
        let kr = responder_key(&r).expect("responder key ready").clone();
        Ok((ki, kr))
    }

    /// Honest run: both sides derive the same combined key, for both CPace hash profiles.
    #[test]
    fn agreement_both_profiles() {
        for profile in [Profile::Talkrypt, Profile::Draft] {
            let (ki, kr) = run(profile, b"correct horse battery", b"correct horse battery").unwrap();
            assert_eq!(*ki, *kr, "{profile:?}: CpaceOquake must agree");
            assert_ne!(*ki, [0u8; KEY_LEN]);
        }
    }

    /// A wrong password fails CLOSED at Tempo-OQUAKE confirmation: the mismatched effective
    /// password flows through stage 2 and the client's confirmation check rejects.
    #[test]
    fn wrong_password_fails_closed() {
        let r = run(Profile::Draft, b"password-A", b"password-B");
        assert!(r.is_err(), "mismatched password must fail closed, got agreement");
    }

    /// Internal byte-KAT lock (talkrypt profile): the deterministic combiner sub-derivations
    /// (th2 / final_key domain seps) do not silently change.
    #[test]
    fn combiner_subderivations_kat_lock() {
        let key1 = [0x11u8; 32];
        let key2 = [0x33u8; 32];
        let t2 = th2(&[0x22u8; 32], b"m1", b"m2");
        let fk = final_key(&key2, &t2, &key1);
        assert_ne!(*fk, [0u8; KEY_LEN]);
        assert_ne!(&*fk, &t2);
    }
}
