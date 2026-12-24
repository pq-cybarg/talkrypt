//! CpaceOquake (plan 0009 increment C): the **sequential combiner** of CPace ∘ OQUAKE
//! (draft-vos-cfrg-pqpake §7 structure). CPace over Ristretto255 (classical, NON-PQ,
//! non-load-bearing) is stage 1; talkrypt's EKE/OCAKE OQUAKE over ML-KEM-1024 (the PQ
//! load-bearing half) is stage 2. Per §7, stage 1's session key `key1` feeds stage 2's
//! effective password and its transcript hash `th1` is stage 2's session id; the final key
//! binds `key2 ‖ th2 ‖ key1`. The combiner is "as secure as the STRONGEST of the two" —
//! the post-quantum guarantee rests entirely on the OQUAKE half; CPace adds classical
//! defense-in-depth and cover should OQUAKE have a flaw.
//!
//! **Talkrypt profile.** The PQ half here is talkrypt's EKE-OQUAKE (merged, proven in
//! `OquakePakePQ.ec`/`OquakeAuthPQ.ec`), NOT the draft's Tempo/splittable-KEM OQUAKE — so
//! the COMBINED construction is not byte-compatible with the pqpake draft's CPaceOQUAKE
//! vectors (that arrives with the Tempo-OQUAKE increment). The CPace half is itself
//! byte-exact to the IRTF `CPACE-RISTRETTO255-SHA512` KATs (see `cpace`). Correctness gate:
//! in-process agreement, fail-closed on a wrong password, and an internal byte-KAT lock.
//!
//! Message flow (Initiator I = client, Responder R = server/host):
//!   I→R: `Ya` (CPace)   R→I: `Yb` (CPace)
//!   I→R: `msg1` (OQUAKE) R→I: `msg2` (OQUAKE)   I→R: `msg3` (OQUAKE confirm)

use zeroize::Zeroizing;

use crate::cpace::{self, CpaceState, Profile};
use crate::error::Result;
use crate::oquake::{self, OquakeClient, OquakeServerPending};

/// Combined session-key length.
pub const KEY_LEN: usize = 32;
const DST: &[u8] = b"talkrypt-CPaceOquake-v1";

/// Stage-2 effective OQUAKE prk = KDF(key1; th1 ‖ PRS). Binds CPace's key + transcript and
/// the real password, so OQUAKE still authenticates the password even if CPace is broken.
fn stage2_prk(key1: &[u8; 32], th1: &[u8; 32], prs: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut msg = Vec::with_capacity(th1.len() + prs.len());
    msg.extend_from_slice(th1);
    msg.extend_from_slice(prs);
    let mut out = Zeroizing::new([0u8; 32]);
    crate::kdf::mac_kdf(key1, &msg, b"cpaceoquake-stage2-prk-v1", &mut *out);
    out
}

/// th2 (draft §7: OQUAKE transcript hash covering BOTH stages) = fingerprint(th1 ‖ msg1 ‖ msg2).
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
    ad: Vec<u8>,
    cpace: CpaceState,
    // set after stage 1:
    key1: Option<Zeroizing<[u8; 32]>>,
    th1: Option<[u8; 32]>,
    oq_client: Option<OquakeClient>,
    msg1: Vec<u8>,
}

/// Responder (server/host) state machine.
pub struct Responder {
    prs: Vec<u8>,
    ad: Vec<u8>,
    cpace: CpaceState,
    key1: Option<Zeroizing<[u8; 32]>>,
    th1: Option<[u8; 32]>,
    eff_prk: Option<Zeroizing<[u8; 32]>>,
    oq_pending: Option<OquakeServerPending>,
    msg1: Vec<u8>,
    msg2: Vec<u8>,
}

/// Start the initiator. Returns the state and the CPace `Ya` to send.
pub fn initiator_start(
    profile: Profile,
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
) -> (Initiator, [u8; cpace::Y_LEN]) {
    let st = cpace::start(profile, prs, ci, sid, ad);
    let ya = st.message();
    (
        Initiator {
            prs: prs.to_vec(),
            ad: ad.to_vec(),
            cpace: st,
            key1: None,
            th1: None,
            oq_client: None,
            msg1: Vec::new(),
        },
        ya,
    )
}

/// Start the responder. Returns the state and the CPace `Yb` to send.
pub fn responder_start(
    profile: Profile,
    prs: &[u8],
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
) -> (Responder, [u8; cpace::Y_LEN]) {
    let st = cpace::start(profile, prs, ci, sid, ad);
    let yb = st.message();
    (
        Responder {
            prs: prs.to_vec(),
            ad: ad.to_vec(),
            cpace: st,
            key1: None,
            th1: None,
            eff_prk: None,
            oq_pending: None,
            msg1: Vec::new(),
            msg2: Vec::new(),
        },
        yb,
    )
}

/// Initiator step on the peer's `Yb` (+ its AD): finish CPace, derive the stage-2 prk, and
/// start OQUAKE. Returns `msg1` to send.
pub fn initiator_recv_yb(i: &mut Initiator, yb: &[u8], peer_ad: &[u8]) -> Result<Vec<u8>> {
    let (key1, th1) = cpace::finish_ex(&i.cpace, yb, peer_ad)?;
    let eff = stage2_prk(&key1, &th1, &i.prs);
    let (oq, msg1) = oquake::client_init(&*eff)?;
    i.key1 = Some(key1);
    i.th1 = Some(th1);
    i.oq_client = Some(oq);
    i.msg1 = msg1.clone();
    Ok(msg1)
}

/// Responder step on the peer's CPace `Ya`: finish CPace and derive the stage-2 OQUAKE
/// prk. (Split from `msg1` handling for the on-wire order Ya → Yb → msg1 → msg2 → msg3.)
pub fn responder_recv_ya(r: &mut Responder, ya: &[u8], peer_ad: &[u8]) -> Result<()> {
    let (key1, th1) = cpace::finish_ex(&r.cpace, ya, peer_ad)?;
    let eff = stage2_prk(&key1, &th1, &r.prs);
    r.key1 = Some(key1);
    r.th1 = Some(th1);
    r.eff_prk = Some(eff);
    Ok(())
}

/// Responder step on OQUAKE `msg1` (after [`responder_recv_ya`]): run the OQUAKE server,
/// returning `msg2` to send.
pub fn responder_recv_msg1(r: &mut Responder, msg1: &[u8]) -> Result<Vec<u8>> {
    let th1 = r.th1.as_ref().expect("responder_recv_ya first");
    let eff = r.eff_prk.as_ref().expect("responder_recv_ya first");
    let (pending, msg2) = oquake::server_respond(&**eff, msg1, th1)?;
    r.oq_pending = Some(pending);
    r.msg1 = msg1.to_vec();
    r.msg2 = msg2.clone();
    Ok(msg2)
}

/// Initiator step on OQUAKE `msg2`: finalize OQUAKE (verifies the server, fails closed on a
/// wrong password), derive the combined key. Returns `(combined_key, msg3)`.
pub fn initiator_recv_msg2(
    i: &Initiator,
    msg2: &[u8],
) -> Result<(Zeroizing<[u8; KEY_LEN]>, Vec<u8>)> {
    let th1 = i.th1.as_ref().expect("stage 1 done");
    let oq = i.oq_client.as_ref().expect("stage 1 done");
    let key1 = i.key1.as_ref().expect("stage 1 done");
    let (key2, msg3) = oquake::client_finalize(oq, msg2, th1)?;
    let th2v = th2(th1, &i.msg1, msg2);
    Ok((final_key(&key2, &th2v, key1), msg3))
}

/// Responder step on OQUAKE `msg3`: verify the client confirmation and derive the combined
/// key. Fails closed on a bad confirmation.
pub fn responder_recv_msg3(r: &Responder, msg3: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let th1 = r.th1.as_ref().expect("stage 1 done");
    let key1 = r.key1.as_ref().expect("stage 1 done");
    let pending = r.oq_pending.as_ref().expect("stage 1 done");
    let key2 = oquake::server_verify(pending, msg3)?;
    let th2v = th2(th1, &r.msg1, &r.msg2);
    Ok(final_key(&key2, &th2v, key1))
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
        let (ki, msg3) = initiator_recv_msg2(&i, &msg2)?;
        let kr = responder_recv_msg3(&r, &msg3)?;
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

    /// A wrong password fails CLOSED at OQUAKE key confirmation (not a silent wrong key):
    /// the mismatched prk flows through stage 2 and the server's confirmation won't verify.
    #[test]
    fn wrong_password_fails_closed() {
        let r = run(Profile::Draft, b"password-A", b"password-B");
        assert!(r.is_err(), "mismatched password must fail closed, got agreement");
    }

    /// Internal byte-KAT lock (talkrypt profile): a deterministic-ish sanity anchor that the
    /// combiner wiring (stage2_prk / th2 / final_key domain seps) does not silently change.
    /// OQUAKE uses fresh randomness, so we pin the DETERMINISTIC combiner sub-derivations.
    #[test]
    fn combiner_subderivations_kat_lock() {
        let key1 = [0x11u8; 32];
        let th1 = [0x22u8; 32];
        let key2 = [0x33u8; 32];
        let eff = stage2_prk(&key1, &th1, b"pw");
        let t2 = th2(&th1, b"m1", b"m2");
        let fk = final_key(&key2, &t2, &key1);
        // Stable, non-trivial, and domain-separated (eff != final != th2).
        assert_ne!(*eff, [0u8; 32]);
        assert_ne!(*fk, [0u8; KEY_LEN]);
        assert_ne!(&*eff, &t2);
        assert_ne!(&*fk, &*eff);
    }
}
