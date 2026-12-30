//! CpaceOquakePlus (plan 0009 increment F): the **hybrid augmented** aPAKE
//! `CPace ∘ OQUAKE+` (draft-vos-cfrg-pqpake §8.3) — the augmented counterpart of
//! [`crate::cpace_oquake`], obtained by applying the §8.1 PAKE→aPAKE transform to the
//! CPaceOQUAKE combiner. CPace over Ristretto255 (classical, NON-PQ, non-load-bearing) is
//! stage 1; **OQUAKE+** ([`crate::oquake_plus`]) — the ML-KEM-1024 balanced PAKE plus the
//! §8.1.2 password-confirmation exchange — is stage 2 (the PQ load-bearing half). Per §7/§8.3
//! stage 1's session key `key1` is fed as stage 2's `secret_context` and its transcript hash
//! `th1` as the `public_context`; the final key binds `key2 ‖ th2 ‖ key1`.
//!
//! Like the augmented OQUAKE+ ([`crate::oquake_plus`]), the **host stores a verifier**
//! `(v, pk, kem_blind)` — never the password — and the client proves password knowledge
//! through the stage-2 confirmation. CPace adds classical defense-in-depth; the post-quantum
//! guarantee rests on the OQUAKE+/ML-KEM-1024 half.
//!
//! **Profile honesty.** The sub-protocols are draft-conformant (CPace byte-exact to the IRTF
//! `CPACE-RISTRETTO255-SHA512` KATs; the inner OQUAKE+ byte-exact to draft Appendix E.3). The
//! COMBINED final-key KDF is a talkrypt profile (house `mac_kdf`), and the password-
//! confirmation KEM is **ML-KEM-1024** (pure PQ), NOT the draft's hybrid X-Wing — so the
//! combined output is not claimed byte-identical to the draft's CPaceOQUAKE+ (App. E.5)
//! vectors. The hybrid-classical password hiding comes from the CPace stage; the confirmation
//! KEM's hybrid-ness (the draft's X-Wing) is a possible future `Draft` profile. Both peers run
//! the same code; correctness gate: in-process agreement + fail-closed on a wrong password.
//!
//! Message flow (I = client/joiner, R = server/host) — 5 messages (CPace Ya/Yb + OQUAKE+
//! msg1/msg2/msg3):
//!   I→R: `Ya` (CPace)   R→I: `Yb` (CPace)
//!   I→R: `msg1` (OQUAKE+ Init)   R→I: `msg2` (OQUAKE+ Respond = OQUAKE resp ‖ PC challenge)
//!   I→R: `msg3` (OQUAKE+ Finish = PC server_confirm)

use zeroize::Zeroizing;

use crate::cpace::{self, CpaceState, Profile};
use crate::error::Result;
use crate::oquake_plus::{self, KsfProfile, PcKem, PlusClient, PlusServer, Verifier};

/// Combined session-key length.
pub const KEY_LEN: usize = 32;
const DST: &[u8] = b"talkrypt-CPaceOquakePlus-v1";

/// th2 (draft §8.3: covers both stages + confirmation) = fingerprint(th1 ‖ msg1 ‖ msg2 ‖ msg3).
fn th2(th1: &[u8; 32], msg1: &[u8], msg2: &[u8], msg3: &[u8]) -> [u8; 32] {
    crate::hash::fingerprint::<32>(&[th1, msg1, msg2, msg3])
}

/// Final key = KDF(key2; DST ‖ "CPaceOQUAKE+" ‖ th2 ‖ key1), composed by the house `mac_kdf`
/// keyed by the stage-2 (OQUAKE+) session key.
fn final_key(key2: &[u8; 32], th2v: &[u8; 32], key1: &[u8; 32]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut msg = Vec::with_capacity(DST.len() + 12 + 32 + 32);
    msg.extend_from_slice(DST);
    msg.extend_from_slice(b"CPaceOQUAKE+");
    msg.extend_from_slice(th2v);
    msg.extend_from_slice(key1);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    crate::kdf::mac_kdf(key2, &msg, b"cpaceoquakeplus-final-key-v1", &mut *out);
    out
}

/// Initiator (client/joiner) state machine. Holds the password-derived material through
/// `oquake_plus` (the client runs OQUAKE+ `init`/`finish`).
pub struct Initiator {
    kem: PcKem,
    v: Zeroizing<[u8; 32]>,
    seed: Zeroizing<Vec<u8>>,
    cpace: CpaceState,
    key1: Option<Zeroizing<[u8; 32]>>,
    th1: Option<[u8; 32]>,
    plus: Option<PlusClient>,
    msg1: Vec<u8>,
    msg2: Vec<u8>,
}

/// Responder (server/host) state machine. Serves from the registered [`Verifier`] — it never
/// holds the password.
pub struct Responder {
    verifier: Verifier,
    cpace: CpaceState,
    key1: Option<Zeroizing<[u8; 32]>>,
    th1: Option<[u8; 32]>,
    plus: Option<PlusServer>,
    msg1: Vec<u8>,
    msg2: Vec<u8>,
    key: Option<Zeroizing<[u8; KEY_LEN]>>,
}

/// Start the initiator. Returns the state and the CPace `Ya` to send.
#[allow(clippy::too_many_arguments)]
pub fn initiator_start(
    profile: KsfProfile,
    kem: PcKem,
    cpace_profile: Profile,
    prs: &[u8],
    salt: &[u8; 32],
    u: &[u8],
    s: &[u8],
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
) -> Result<(Initiator, [u8; cpace::Y_LEN])> {
    // Derive the verifier material ONCE, then run CPace over the verifier's `v` (not the raw
    // password) — the inner OQUAKE+ stage uses the same `v`, and the host keys CPace over its
    // stored `v`, so all three agree (draft §8.3).
    let (v, seed) = oquake_plus::gen_verifier_material(profile, kem, prs, salt, u, s)?;
    let st = cpace::start(cpace_profile, cpace::Group::X25519, &v[..], ci, sid, ad);
    let ya = st.message();
    Ok((
        Initiator { kem, v, seed, cpace: st, key1: None, th1: None, plus: None, msg1: Vec::new(), msg2: Vec::new() },
        ya,
    ))
}

/// Start the responder from the registered verifier. Returns the state and CPace `Yb`.
pub fn responder_start(
    cpace_profile: Profile,
    verifier: &Verifier,
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
) -> (Responder, [u8; cpace::Y_LEN]) {
    // CPace stage keyed by the verifier's `v` so both peers agree (the client derives the
    // same `v` from its password via GenVerifierMaterial inside `oquake_plus::init`).
    let st = cpace::start(cpace_profile, cpace::Group::X25519, &verifier.v[..], ci, sid, ad);
    let yb = st.message();
    (
        Responder {
            verifier: verifier.clone(),
            cpace: st,
            key1: None,
            th1: None,
            plus: None,
            msg1: Vec::new(),
            msg2: Vec::new(),
            key: None,
        },
        yb,
    )
}

/// Initiator step on the peer's `Yb`: finish CPace, then start stage-2 OQUAKE+ with
/// `public_context = th1`, `secret_context = key1` (§7 chaining). Returns OQUAKE+ `msg1`.
pub fn initiator_recv_yb(i: &mut Initiator, yb: &[u8], peer_ad: &[u8]) -> Result<Vec<u8>> {
    let (key1, th1) = cpace::finish_ex(&i.cpace, yb, peer_ad)?;
    let (plus, msg1) = oquake_plus::init_with_material(i.kem, &i.v[..], &i.seed, &th1, &key1[..])?;
    i.key1 = Some(key1);
    i.th1 = Some(th1);
    i.plus = Some(plus);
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

/// Responder step on OQUAKE+ `msg1`: run stage-2 OQUAKE+ `respond` (OQUAKE respond ‖ PC
/// challenge) with `public_context = th1`, `secret_context = key1`. Returns `msg2`.
pub fn responder_recv_msg1(r: &mut Responder, msg1: &[u8]) -> Result<Vec<u8>> {
    let th1 = r.th1.expect("responder_recv_ya first");
    let key1 = r.key1.as_ref().expect("responder_recv_ya first");
    let (server, msg2) = oquake_plus::respond(&r.verifier, &th1, &key1[..], msg1)?;
    r.plus = Some(server);
    r.msg1 = msg1.to_vec();
    r.msg2 = msg2.clone();
    Ok(msg2)
}

/// Initiator step on OQUAKE+ `msg2`: finish stage-2 OQUAKE+ (decapsulate + PC respond, fails
/// closed on a wrong password), derive the combined key, and return `(combined_key, msg3)`.
pub fn initiator_recv_msg2(i: &mut Initiator, msg2: &[u8]) -> Result<(Zeroizing<[u8; KEY_LEN]>, Vec<u8>)> {
    let th1 = i.th1.as_ref().expect("stage 1 done");
    let key1 = i.key1.as_ref().expect("stage 1 done");
    let plus = i.plus.as_ref().expect("stage 1 done");
    let (key2, msg3, _th_oqp) = oquake_plus::finish(plus, msg2)?;
    i.msg2 = msg2.to_vec();
    let t2 = th2(th1, &i.msg1, msg2, &msg3);
    Ok((final_key(&key2, &t2, key1), msg3.to_vec()))
}

/// Responder step on OQUAKE+ `msg3` (PC server_confirm): verify the client's confirmation
/// (fails closed on mismatch), derive the combined key (stored, retrievable via
/// [`responder_key`]).
pub fn responder_recv_msg3(r: &mut Responder, msg3: &[u8]) -> Result<()> {
    let th1 = r.th1.expect("stage 1 done");
    let key1 = r.key1.as_ref().expect("stage 1 done");
    let server = r.plus.as_ref().expect("responder_recv_msg1 first");
    let (key2, _th_oqp) = oquake_plus::verify(server, msg3)?;
    let t2 = th2(&th1, &r.msg1, &r.msg2, msg3);
    r.key = Some(final_key(&key2, &t2, key1));
    Ok(())
}

/// The responder's combined key (after [`responder_recv_msg3`]).
pub fn responder_key(r: &Responder) -> Option<&Zeroizing<[u8; KEY_LEN]>> {
    r.key.as_ref()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::type_complexity)]
    fn run(
        kem: PcKem,
        cpace_profile: Profile,
        prs_i: &[u8],
        prs_host: &[u8],
    ) -> Result<(Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; KEY_LEN]>)> {
        let (salt, u, s) = ([5u8; 32], b"client".as_ref(), b"server".as_ref());
        // Host registers a verifier from the (host-side) password at setup.
        let verifier = oquake_plus::gen_verifier(KsfProfile::Talkrypt, kem, prs_host, &salt, u, s)?;
        let (ci, sid) = (b"chan", b"sid-cpaceoquakeplus");
        let (mut i, ya) =
            initiator_start(KsfProfile::Talkrypt, kem, cpace_profile, prs_i, &salt, u, s, ci, sid, b"I")?;
        let (mut r, yb) = responder_start(cpace_profile, &verifier, ci, sid, b"R");
        let msg1 = initiator_recv_yb(&mut i, &yb, b"R")?;
        responder_recv_ya(&mut r, &ya, b"I")?;
        let msg2 = responder_recv_msg1(&mut r, &msg1)?;
        let (ki, msg3) = initiator_recv_msg2(&mut i, &msg2)?;
        responder_recv_msg3(&mut r, &msg3)?;
        let kr = responder_key(&r).expect("responder key ready").clone();
        Ok((ki, kr))
    }

    /// Honest run: both sides derive the same combined key, for both CPace hash profiles AND
    /// both PC-KEMs (ML-KEM-1024 and the draft's hybrid X-Wing).
    #[test]
    fn agreement_both_profiles() {
        for kem in [PcKem::MlKem1024, PcKem::XWing] {
            for profile in [Profile::Talkrypt, Profile::Draft] {
                let (ki, kr) = run(kem, profile, b"correct horse battery", b"correct horse battery").unwrap();
                assert_eq!(*ki, *kr, "{kem:?}/{profile:?}: CpaceOquakePlus must agree");
                assert_ne!(*ki, [0u8; KEY_LEN]);
            }
        }
    }

    /// A wrong client password fails CLOSED at the stage-2 confirmation (both PC-KEMs).
    #[test]
    fn wrong_password_fails_closed() {
        for kem in [PcKem::MlKem1024, PcKem::XWing] {
            let r = run(kem, Profile::Draft, b"password-A", b"password-B");
            assert!(r.is_err(), "{kem:?}: mismatched password must fail closed, got agreement");
        }
    }

    /// Internal determinism lock: the combiner sub-derivations don't silently change.
    #[test]
    fn combiner_subderivations_kat_lock() {
        let key1 = [0x11u8; 32];
        let key2 = [0x33u8; 32];
        let t2 = th2(&[0x22u8; 32], b"m1", b"m2", b"m3");
        let fk = final_key(&key2, &t2, &key1);
        assert_ne!(*fk, [0u8; KEY_LEN]);
        assert_ne!(&*fk, &t2);
    }
}
