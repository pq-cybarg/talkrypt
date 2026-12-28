//! Tempo-OQUAKE (plan 0009 increment D / plan 0010): the draft-vos-cfrg-pqpake §6 balanced
//! PQ-PAKE, built on the **off-the-shelf** `ml-kem` public API — no ML-KEM fork.
//!
//! Tempo's key idea (eprint 2025/1399, approach 2; CHIC key-splitting): the ML-KEM public
//! key's 32-byte seed `rho` is sent IN THE CLEAR, and only the split `t`-part (`ut`, the
//! first `K*POLY_ENC_LEN = 1564` bytes of the Kemeleon encoding) is password-masked. Because
//! `rho` is public, `SampleNTT(rho)` never runs on secret input — so a stock, variable-time
//! ML-KEM is safe to use (the timing-attack surface NoIC/OCAKE had is gone by construction).
//!
//! Masking is a KDF **one-time pad** (XOR), NOT an ideal cipher: `T = ut XOR T_pad`,
//! `s = r XOR s_pad`, with pads from HKDF keyed by the password-derived `effective_PRS`.
//! Key schedule + mutual confirmation per §6 (HKDF-SHA-256, SHA3-256 domain-sep tags).
//!
//! STATUS: **draft-conformant.** The construction matches draft-vos-cfrg-pqpake-05 §6 and
//! is BYTE-EXACT against the Appendix E.2 balanced-OQUAKE vector (`draft_e2_kat`): driving
//! it with the vector's fixed randomness (ML-KEM deterministic keygen from `keygen_seed`,
//! the Kemeleon hiding terms `kemeleon_m`, the nonce `oquake_r`, deterministic encaps
//! `encaps_m`) reproduces the published session `key`. Parameters: HKDF-SHA-256, the
//! published `oquake-mlbuaskem1024` DST, `Nr = 64`, `Nkey = Nkc = 32`, `lv_encode` =
//! 2-byte big-endian, `T = XOR(ut, T_pad)` / `s = XOR(r, s_pad)`, `prk_sk` over the UNIFORM
//! `pk = Combine(ut, rho)`. Also tested for agreement + fail-closed. Experimental,
//! `pq-pake`, off by default; still NOT independently audited/formally verified at the Rust
//! level. PAKEs are outside CNSA 2.0 / FIPS scope (only the component primitives are
//! standardized). Wiring into the `Oquake` PasswordMode is the next step (plan 0009 D-wire).

use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem1024};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::kemeleon::{decode_ek, encode_ek, EK_ENC_LEN, EK_STD_LEN};

type KemEk = <MlKem1024 as KemCore>::EncapsulationKey;
type KemDk = <MlKem1024 as KemCore>::DecapsulationKey;

/// Copy an ML-KEM shared secret into a zeroizing `[u8; 32]`.
fn ss32(ss: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(ss);
    out
}

/// Split point: `ut` is the first `UT_LEN` bytes of the Kemeleon encoding (the
/// secret-dependent `t`-vector), `rho` the final 32 (the public seed).
pub const UT_LEN: usize = EK_ENC_LEN - 32; // 1564
const NR: usize = 64; // |r| (draft §9: Nr = 64)
const NKEY: usize = 32; // |key|
const NKC: usize = 32; // |confirmation tag h|
const CT_LEN: usize = 1568; // ML-KEM-1024 ciphertext

/// `msg1 = s ‖ T ‖ rho` : NR + UT_LEN + 32.
pub const MSG1_LEN: usize = NR + UT_LEN + 32;
/// `msg2 = ct ‖ h` : CT_LEN + NKC.
pub const MSG2_LEN: usize = CT_LEN + NKC;

/// SHA3-256 domain-separation tag for the `oquake-mlbuaskem1024` configuration
/// (draft §6: `DST = SHA3-256(config-identifier)`; the draft publishes this value). This is
/// the DST for the **balanced** OQUAKE run; when OQUAKE is composed into an augmented or
/// hybrid protocol (OQUAKE+, CPaceOQUAKE, …) the draft §9 rule is that the *outermost*
/// configuration's DST applies throughout — so those callers pass their own DST via the
/// `*_dst` entry points and this constant is only the default for standalone OQUAKE.
pub const DST_OQUAKE_MLKEM1024: [u8; 32] = [
    0x35, 0x17, 0xde, 0xbd, 0xf9, 0xfd, 0x6d, 0xac, 0x46, 0xbb, 0xa0, 0xed, 0x2c, 0x44, 0xcd, 0x88,
    0xed, 0x54, 0xaa, 0x24, 0xf6, 0x6d, 0xa1, 0xd3, 0xdb, 0xd0, 0x44, 0x10, 0x83, 0x82, 0x27, 0x9c,
];

// ---- HKDF-SHA-256 Extract/Expand (the draft's configured KDF) ----
fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    out
}
fn expand(prk: &[u8], info: &[u8], out: &mut [u8]) {
    Hkdf::<Sha256>::from_prk(prk)
        .expect("prk len")
        .expand(info, out)
        .expect("hkdf expand len");
}

/// `lv_encode`: a 2-byte big-endian length prefix then the data (draft §5).
fn lv(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// `DST ‖ parts…` concatenation helper (DST supplied by the caller's suite).
fn dcat(dst: &[u8; 32], parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + parts.iter().map(|p| p.len()).sum::<usize>());
    v.extend_from_slice(dst);
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

/// TH("OQUAKE", public_context, s, T, rho, ct, h) (draft §5 `TH` + §6.2): the OQUAKE
/// transcript hash, `KDF.Extract(DST ‖ "TH-OQUAKE", lv(public_context) ‖ lv(s) ‖ lv(T) ‖
/// lv(rho) ‖ lv(ct) ‖ lv(h))`. Needed by the aPAKE password-confirmation layer (§8.1.2).
#[allow(clippy::too_many_arguments)]
fn th_oquake(
    dst: &[u8; 32],
    public_context: &[u8],
    s: &[u8],
    t: &[u8],
    rho: &[u8],
    ct: &[u8],
    h: &[u8],
) -> [u8; 32] {
    let salt = dcat(dst, &[b"TH-OQUAKE"]);
    let mut ikm = Vec::new();
    for f in [public_context, s, t, rho, ct, h] {
        lv(&mut ikm, f);
    }
    *extract(&salt, &ikm)
}

/// effective_PRS = Expand(Extract(DST‖"OQUAKE-context", PRS‖public_context‖secret_context),
/// DST‖"effective_PRS"). `secret_context` is empty for the balanced OQUAKE; the CpaceOquake/
/// aPAKE stage-2 passes a non-empty one. (The draft lv-encodes these fields; for the
/// balanced-mode callers here the fields are fixed-length, so plain concat agrees. The
/// byte-exact App-E gate, plan 0010, will pin the exact lv form.)
fn effective_prs(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
) -> Zeroizing<[u8; 32]> {
    // ikm = lv_encode(PRS) || lv_encode(public_context) || lv_encode(secret_context).
    let mut ikm = Vec::new();
    lv(&mut ikm, prs);
    lv(&mut ikm, public_context);
    lv(&mut ikm, secret_context);
    let prk = extract(&dcat(dst, &[b"OQUAKE-context"]), &ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    expand(&*prk, &dcat(dst, &[b"effective_PRS"]), &mut *out);
    out
}

fn t_pad(dst: &[u8; 32], eprs: &[u8; 32], rho: &[u8], r: &[u8], out: &mut [u8]) {
    let prk = extract(eprs, &dcat(dst, &[b"OQUAKE", rho, r]));
    expand(&*prk, &dcat(dst, &[b"T_pad"]), out);
}
fn s_pad(dst: &[u8; 32], eprs: &[u8; 32], rho: &[u8], t: &[u8], out: &mut [u8]) {
    let prk = extract(eprs, &dcat(dst, &[b"OQUAKE", rho, t]));
    expand(&*prk, &dcat(dst, &[b"s_pad"]), out);
}

#[allow(clippy::too_many_arguments)]
fn prk_sk(
    dst: &[u8; 32],
    eprs: &[u8; 32],
    s: &[u8],
    t: &[u8],
    rho: &[u8],
    pk: &[u8],
    ct: &[u8],
    k: &[u8],
) -> Zeroizing<[u8; 32]> {
    extract(eprs, &dcat(dst, &[b"OQUAKE", s, t, rho, pk, ct, k]))
}

/// Client state between [`init`] and [`finish`].
pub struct TempoClient {
    dk: KemDk,
    eprs: Zeroizing<[u8; 32]>,
    s: Vec<u8>,
    t: Vec<u8>,
    rho: Vec<u8>,
    dst: [u8; 32],
    public_context: Vec<u8>,
}

/// OQUAKE.Init (client → msg1), §6.1. `public_context` binds the session/channel id.
pub fn init(prs: &[u8], public_context: &[u8]) -> Result<(TempoClient, Vec<u8>)> {
    init_ctx(prs, public_context, b"")
}

/// Like [`init`] but with an explicit `secret_context` (non-empty only for the
/// CpaceOquake/aPAKE stage-2 chaining; empty for balanced OQUAKE).
pub fn init_ctx(prs: &[u8], public_context: &[u8], secret_context: &[u8]) -> Result<(TempoClient, Vec<u8>)> {
    init_ctx_dst(&DST_OQUAKE_MLKEM1024, prs, public_context, secret_context)
}

/// Like [`init_ctx`] but with an explicit DST (draft §9: a composing protocol such as
/// OQUAKE+ runs the inner OQUAKE under the *outermost* configuration's DST).
pub fn init_ctx_dst(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
) -> Result<(TempoClient, Vec<u8>)> {
    let eprs = effective_prs(dst, prs, public_context, secret_context);
    let (dk, ek) = MlKem1024::generate(&mut crate::rng::SecureRng::new());
    let enc = encode_ek(ek.as_bytes().as_slice())?; // 1596 = ut(1564) ‖ rho(32)
    let mut r = Zeroizing::new([0u8; NR]);
    crate::fill_secure(&mut *r);
    Ok(init_core(dst, eprs, dk, enc, &*r, public_context))
}

/// Shared masking core of Init: given the effective PRS, the decapsulation key, the UNIFORM
/// encoding `enc` (ut‖rho), and the nonce `r`, build the client state and `msg1`. The public
/// [`init_ctx`] supplies random (keypair, r); the KAT supplies the vector's fixed values.
fn init_core(
    dst: &[u8; 32],
    eprs: Zeroizing<[u8; 32]>,
    dk: KemDk,
    enc: [u8; EK_ENC_LEN],
    r: &[u8],
    public_context: &[u8],
) -> (TempoClient, Vec<u8>) {
    let (ut, rho) = enc.split_at(UT_LEN);
    let mut tp = Zeroizing::new(vec![0u8; UT_LEN]);
    t_pad(dst, &eprs, rho, r, &mut tp);
    let t: Vec<u8> = ut.iter().zip(tp.iter()).map(|(a, b)| a ^ b).collect();

    let mut sp = Zeroizing::new([0u8; NR]);
    s_pad(dst, &eprs, rho, &t, &mut *sp);
    let s: Vec<u8> = r.iter().zip(sp.iter()).map(|(a, b)| a ^ b).collect();

    let mut msg1 = Vec::with_capacity(MSG1_LEN);
    msg1.extend_from_slice(&s);
    msg1.extend_from_slice(&t);
    msg1.extend_from_slice(rho);
    (
        TempoClient {
            dk,
            eprs,
            s,
            t,
            rho: rho.to_vec(),
            dst: *dst,
            public_context: public_context.to_vec(),
        },
        msg1,
    )
}

/// Server state between [`respond`] and the client's [`finish`] (held only to expose the
/// server's agreed key after it sends msg2).
pub struct TempoServer {
    pub key: Zeroizing<[u8; NKEY]>,
    /// OQUAKE transcript hash `th = TH("OQUAKE", public_context, s, T, rho, ct, h)` (§6.2),
    /// consumed by the aPAKE password-confirmation layer (§8.1.2).
    pub th: [u8; 32],
}

/// OQUAKE.Respond (server → msg2), §6.2. Recovers `ut`, reassembles the public key,
/// encapsulates, and emits `(ct, h)`; returns the server's session key.
pub fn respond(prs: &[u8], public_context: &[u8], msg1: &[u8]) -> Result<(TempoServer, Vec<u8>)> {
    respond_ctx(prs, public_context, b"", msg1)
}

/// Like [`respond`] with an explicit `secret_context` (CpaceOquake/aPAKE stage-2).
pub fn respond_ctx(
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    msg1: &[u8],
) -> Result<(TempoServer, Vec<u8>)> {
    respond_impl(&DST_OQUAKE_MLKEM1024, prs, public_context, secret_context, msg1, None)
}

/// Like [`respond_ctx`] with an explicit DST (OQUAKE+ inner-OQUAKE run under the outer DST).
pub fn respond_ctx_dst(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    msg1: &[u8],
) -> Result<(TempoServer, Vec<u8>)> {
    respond_impl(dst, prs, public_context, secret_context, msg1, None)
}

/// Core of Respond; `encaps_m = Some` drives a DETERMINISTIC ML-KEM encapsulation (KAT),
/// `None` samples fresh randomness (production).
fn respond_impl(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    msg1: &[u8],
    encaps_m: Option<&[u8; 32]>,
) -> Result<(TempoServer, Vec<u8>)> {
    if msg1.len() != MSG1_LEN {
        return Err(CryptoError::Malformed("tempo-oquake: bad msg1 length"));
    }
    let eprs = effective_prs(dst, prs, public_context, secret_context);
    let s = &msg1[..NR];
    let t = &msg1[NR..NR + UT_LEN];
    let rho = &msg1[NR + UT_LEN..];

    // Recover r, then ut.
    let mut sp = Zeroizing::new([0u8; NR]);
    s_pad(dst, &eprs, rho, t, &mut *sp);
    let r: Vec<u8> = s.iter().zip(sp.iter()).map(|(a, b)| a ^ b).collect();
    let mut tp = Zeroizing::new(vec![0u8; UT_LEN]);
    t_pad(dst, &eprs, rho, &r, &mut tp);
    let ut: Vec<u8> = t.iter().zip(tp.iter()).map(|(a, b)| a ^ b).collect();

    // pk = Combine(ut, rho) = ut ‖ rho (the Kemeleon encoding); decode and encapsulate.
    let mut pk_enc = Vec::with_capacity(EK_ENC_LEN);
    pk_enc.extend_from_slice(&ut);
    pk_enc.extend_from_slice(rho);
    let std = decode_ek(&pk_enc)?; // -> standard ek bytes (1568)
    let encoded = Encoded::<KemEk>::try_from(std.as_slice())
        .map_err(|_| CryptoError::Malformed("tempo-oquake: recovered ek length"))?;
    let ek = KemEk::from_bytes(&encoded);
    let (ct, k) = match encaps_m {
        Some(m) => {
            use ml_kem::EncapsulateDeterministic;
            ek.encapsulate_deterministic(&(*m).into())
                .map_err(|_| CryptoError::Malformed("tempo-oquake: det encapsulation failed"))?
        }
        None => ek
            .encapsulate(&mut crate::rng::SecureRng::new())
            .map_err(|_| CryptoError::Malformed("tempo-oquake: encapsulation failed"))?,
    };
    let ct_bytes = ct.as_slice().to_vec();
    let k = ss32(k.as_slice());

    // prk_sk binds the UNIFORM pk = Combine(ut, rho) = ut ‖ rho (1596 B), NOT the decoded
    // standard key (draft §6.2).
    let prk = prk_sk(dst, &eprs, s, t, rho, &pk_enc, &ct_bytes, &k[..]);
    let mut h = [0u8; NKC];
    expand(&*prk, &dcat(dst, &[b"confirm"]), &mut h);
    let mut key = Zeroizing::new([0u8; NKEY]);
    expand(&*prk, &dcat(dst, &[b"key"]), &mut *key);

    let th = th_oquake(dst, public_context, s, t, rho, &ct_bytes, &h);

    let mut msg2 = ct_bytes;
    msg2.extend_from_slice(&h);
    Ok((TempoServer { key, th }, msg2))
}

/// OQUAKE.Finish (client), §6.3. Decapsulates, rebuilds `prk_sk`, verifies the server's
/// confirmation, and returns the session key. Fails CLOSED on a wrong password: a mismatch
/// (or a decapsulation error) yields a key that will not match the server's — we return an
/// error rather than a random key so the caller sees the failure explicitly.
pub fn finish(state: &TempoClient, msg2: &[u8]) -> Result<Zeroizing<[u8; NKEY]>> {
    Ok(finish_th(state, msg2)?.0)
}

/// Like [`finish`] but also returns the OQUAKE transcript hash `th` (needed by the aPAKE
/// password-confirmation layer, §8.1.2).
pub fn finish_th(state: &TempoClient, msg2: &[u8]) -> Result<(Zeroizing<[u8; NKEY]>, [u8; 32])> {
    let dst = &state.dst;
    if msg2.len() != MSG2_LEN {
        return Err(CryptoError::Malformed("tempo-oquake: bad msg2 length"));
    }
    let (ct_bytes, h) = msg2.split_at(CT_LEN);
    let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct_bytes)
        .map_err(|_| CryptoError::Malformed("tempo-oquake: ciphertext length"))?;
    let k = state
        .dk
        .decapsulate(&ct)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let k = ss32(k.as_slice());

    // Reconstruct pk (standard bytes) from our own ut‖rho to feed prk_sk identically.
    let mut pk_enc = Vec::with_capacity(EK_ENC_LEN);
    // ut = t XOR T_pad(rho, r) — but the client already holds ut via its keypair; recompute
    // from stored t is unnecessary: re-derive pk from the stored encoding.
    // We stored s/t/rho; recover ut = t XOR T_pad(rho, r) where r = s XOR s_pad(rho,t).
    let mut sp = Zeroizing::new([0u8; NR]);
    s_pad(dst, &state.eprs, &state.rho, &state.t, &mut *sp);
    let r: Vec<u8> = state.s.iter().zip(sp.iter()).map(|(a, b)| a ^ b).collect();
    let mut tp = Zeroizing::new(vec![0u8; UT_LEN]);
    t_pad(dst, &state.eprs, &state.rho, &r, &mut tp);
    let ut: Vec<u8> = state.t.iter().zip(tp.iter()).map(|(a, b)| a ^ b).collect();
    pk_enc.extend_from_slice(&ut);
    pk_enc.extend_from_slice(&state.rho);

    let prk = prk_sk(dst, &state.eprs, &state.s, &state.t, &state.rho, &pk_enc, ct_bytes, &k[..]);
    let mut h_expected = [0u8; NKC];
    expand(&*prk, &dcat(dst, &[b"confirm"]), &mut h_expected);
    use subtle::ConstantTimeEq as _;
    if h_expected.ct_eq(h).unwrap_u8() != 1 {
        return Err(CryptoError::BadSignature);
    }
    let mut key = Zeroizing::new([0u8; NKEY]);
    expand(&*prk, &dcat(dst, &[b"key"]), &mut *key);
    let th = th_oquake(dst, &state.public_context, &state.s, &state.t, &state.rho, ct_bytes, h);
    Ok((key, th))
}

// `std` is EK_STD_LEN bytes.
const _: () = assert!(EK_STD_LEN == 1568);

/// Test-only deterministic Init for a composing protocol's KAT (e.g. OQUAKE+, App. E.3):
/// drives the inner OQUAKE under `dst` with the vector's fixed BUA-sKEM keypair
/// (`keygen_seed` = d‖z), Kemeleon hiding terms (`kemeleon_ms`), and nonce (`oquake_r`).
#[cfg(test)]
pub(crate) fn init_det(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    keygen_seed: &[u8],
    kemeleon_ms: &[&str; 4],
    oquake_r: &[u8],
) -> (TempoClient, Vec<u8>) {
    use crate::kemeleon::encode_ek_with_ms;
    let d = ml_kem::B32::try_from(&keygen_seed[..32]).unwrap();
    let z = ml_kem::B32::try_from(&keygen_seed[32..]).unwrap();
    let (dk, ek) = MlKem1024::generate_deterministic(&d, &z);
    let enc = encode_ek_with_ms(ek.as_bytes().as_slice(), kemeleon_ms).unwrap();
    let eprs = effective_prs(dst, prs, public_context, secret_context);
    init_core(dst, eprs, dk, enc, oquake_r, public_context)
}

/// Test-only deterministic Respond for a composing protocol's KAT; `encaps_m` fixes the
/// BUA-sKEM encapsulation randomness.
#[cfg(test)]
pub(crate) fn respond_det(
    dst: &[u8; 32],
    prs: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
    msg1: &[u8],
    encaps_m: &[u8; 32],
) -> Result<(TempoServer, Vec<u8>)> {
    respond_impl(dst, prs, public_context, secret_context, msg1, Some(encaps_m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agreement() {
        let (client, msg1) = init(b"correct-password", b"sid-tempo-oquake").unwrap();
        let (server, msg2) = respond(b"correct-password", b"sid-tempo-oquake", &msg1).unwrap();
        let ck = finish(&client, &msg2).unwrap();
        assert_eq!(*ck, *server.key, "honest parties must agree on the OQUAKE key");
        assert_ne!(*ck, [0u8; NKEY]);
    }

    #[test]
    fn wrong_password_fails_closed() {
        let (client, msg1) = init(b"password-A", b"sid").unwrap();
        let (_server, msg2) = respond(b"password-B", b"sid", &msg1).unwrap();
        // Different effective_PRS ⇒ server unmasks a different ut ⇒ encapsulates to a wrong
        // key ⇒ the client's confirmation check fails closed.
        assert!(finish(&client, &msg2).is_err(), "wrong password must fail closed");
    }

    /// Byte-exact KAT against draft-vos-cfrg-pqpake-05 Appendix E.2 (balanced OQUAKE,
    /// oquake-mlbuaskem1024): driving the construction with the vector's fixed randomness
    /// (deterministic ML-KEM keygen from `keygen_seed`, the Kemeleon hiding terms
    /// `kemeleon_m`, the nonce `oquake_r`, and deterministic encaps `encaps_m`) must
    /// reproduce the published session `key`. This is the draft-conformance gate.
    #[test]
    fn draft_e2_kat() {
        use crate::kemeleon::encode_ek_with_ms;
        fn hx(s: &str) -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }
        let prs = hx("70617373776f7264"); // "password"
        let public_context = hx("0010491ebc580e99bdb207149851a41ade6e0006636c69656e74000673657276657200056578747261");
        let keygen_seed = hx("1b72ffacae1cea34e0b1b39c5ba3a48e510e96ae870d2852c48923451364b514d09ef8c406ab29630af1cfae37d33f930309f92795f2b81d523067b309023664");
        let oquake_r = hx("24076dc36a2800779ad25b37b3160f036c85b2e78b174203c4dc1ec592eb982f6390f50f537e8f220a25bbd5cdd320e5b295c8e46fa92b1f86ba33f2ac1af3d3");
        let encaps_m = hx("0063df53afc95a34dc243ef15048268578ca06f51990c1491bcae15140bc7a02");
        let ms: [&str; 4] = [
            "8058404972743800913033774606104527928166",
            "1110385295860749891559900999499439305027",
            "1286656160270843980114744582003922295292",
            "7874892916391994581161732664824306710224",
        ];
        let key_expected = hx("b71c613671b6f7d26547d0a904a319450475e7e105219fdca0efc6f1fa6c6ec6");

        // Client Init with the vector's fixed keypair + hiding terms + nonce.
        let d = ml_kem::B32::try_from(&keygen_seed[..32]).unwrap();
        let z = ml_kem::B32::try_from(&keygen_seed[32..]).unwrap();
        let (dk, ek) = MlKem1024::generate_deterministic(&d, &z);
        let enc = encode_ek_with_ms(ek.as_bytes().as_slice(), &ms).unwrap();
        let dst = DST_OQUAKE_MLKEM1024;
        let eprs = effective_prs(&dst, &prs, &public_context, b"");
        let (client, msg1) = init_core(&dst, eprs, dk, enc, &oquake_r, &public_context);

        // Server Respond with the vector's deterministic encaps randomness.
        let encaps_m_arr: [u8; 32] = encaps_m.try_into().unwrap();
        let (server, msg2) =
            respond_impl(&dst, &prs, &public_context, b"", &msg1, Some(&encaps_m_arr)).unwrap();
        assert_eq!(&server.key[..], &key_expected[..], "E.2 server key mismatch");

        // Client Finish agrees and matches the published key.
        let ck = finish(&client, &msg2).unwrap();
        assert_eq!(&ck[..], &key_expected[..], "E.2 client key mismatch");
    }

    #[test]
    fn msg_lengths() {
        assert_eq!(UT_LEN, 1564);
        assert_eq!(MSG1_LEN, 64 + 1564 + 32); // Nr(64) ‖ T(1564) ‖ rho(32)
        assert_eq!(MSG2_LEN, 1568 + 32);
        // DST is the published SHA3-256 of the config id.
        assert_eq!(DST_OQUAKE_MLKEM1024[0], 0x35);
    }
}
