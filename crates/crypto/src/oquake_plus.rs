//! OQUAKE+ (plan 0009 increment E): the **augmented** PAKE obtained by applying the
//! draft-vos-cfrg-pqpake §8.1 PAKE-to-aPAKE transformation to the draft-conformant
//! Tempo-OQUAKE (§6, [`crate::oquake_tempo`]). Unlike the symmetric modes, the host does
//! **not** know the password: at registration the client derives a *verifier*
//! `(v, pk, kem_blind)` plus a `salt` and sends it to the host over a secure channel; the
//! host stores it and never sees the password. At session time the symmetric OQUAKE runs
//! with `v` in place of the password, then a **password-confirmation** exchange (§8.1.2)
//! proves the client can derive the standard-ML-KEM decapsulation key from its `seed` and
//! the host-supplied (encrypted) `kem_blind`. This is what lets a leaked verifier resist
//! offline password guessing better than a stored password would (§11.6).
//!
//! Scope / honesty: PAKEs are outside CNSA 2.0 / FIPS (only the component primitives —
//! ML-KEM-1024, HKDF-SHA-256, scrypt/argon2id — are standardized). The OQUAKE+ construction
//! is draft-conformant: the balanced-OQUAKE half is byte-exact to the draft (Appendix E.2)
//! and the full OQUAKE+ flow is gated byte-exact against Appendix E.3 with the `Draft`
//! verifier KSF profile (scrypt). The `Talkrypt` profile swaps the verifier KSF to
//! argon2id (memory-hard, project default); both peers run the same code and the PQ
//! guarantee rests entirely on ML-KEM-1024.
//!
//! Message flow (client C initiates; server/host S holds the verifier) — three messages:
//!   C→S: `msg1`  (OQUAKE+.Init  = OQUAKE.Init under v)
//!   S→C: `msg2`  (OQUAKE+.Respond = OQUAKE.Respond ‖ PC.Challenge)
//!   C→S: `msg3`  (OQUAKE+.Finish  = PC.Respond's server_confirm)
//! Outputs: both sides agree on `client_key == server_key` and the transcript hash `th`.
//! The server MUST NOT use `server_key` before `verify` succeeds (§8.1.2).

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem1024};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::oquake_tempo::{self, TempoClient};

type KemEk = <MlKem1024 as KemCore>::EncapsulationKey;

/// DST for the `oquakeplus-mlbuaskem1024-mlkem1024` configuration (draft §9.3.1:
/// `SHA3-256(identifier)`; applied throughout, including the inner OQUAKE run — §9).
pub const DST_OQUAKEPLUS_MLKEM1024: [u8; 32] = [
    0x9d, 0xf4, 0x65, 0xc7, 0x99, 0x50, 0x74, 0xc5, 0xe7, 0x10, 0x94, 0x14, 0xfc, 0x5f, 0xbb, 0x55,
    0xa4, 0xb0, 0x85, 0xd0, 0x7e, 0x28, 0x04, 0xee, 0x62, 0xe9, 0xb7, 0x7c, 0x32, 0xcc, 0x01, 0xd8,
];

const NV: usize = 32; // |v|
const NKC: usize = 32; // |confirm tag|
const NKEY: usize = 32; // |session key|
const KEM_BLIND_LEN: usize = 32;

/// `msg3 = server_confirm`.
pub const MSG3_LEN: usize = NKC;

// PC message sizing is per-KEM (ML-KEM-1024 vs X-Wing differ): `enc_c` masks `ct ‖ kem_blind`.
fn enc_c_len(kem: PcKem) -> usize {
    kem.nct() + KEM_BLIND_LEN
}
fn challenge_len(kem: PcKem) -> usize {
    enc_c_len(kem) + NKC
}
/// `msg2 = oquake_resp ‖ challenge` length for a given PC-KEM.
pub fn msg2_len(kem: PcKem) -> usize {
    oquake_tempo::MSG2_LEN + challenge_len(kem)
}

/// `(v, seed)` derived by the verifier KSF (`seed` is `KEM.Nseed` bytes — KEM-dependent).
type VerifierMaterial = (Zeroizing<[u8; NV]>, Zeroizing<Vec<u8>>);
/// `(session_key, confirm_msg, transcript_hash)` returned by Finish / PC.Respond.
type SessionOutput = (Zeroizing<[u8; NKEY]>, [u8; NKC], [u8; 32]);

/// Verifier KSF profile. The KSF only derives the registration verifier `(v, seed)`; it does
/// not touch the online protocol's post-quantum security (that rests on ML-KEM-1024).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KsfProfile {
    /// Draft-conformant: `scrypt(N = 32768, r = 8, p = 1)` (draft §9.3.1 PC-KSF). Byte-exact
    /// to the published Appendix E.3 verifier.
    Draft,
    /// Project profile: argon2id (memory-hard; stronger GPU/ASIC resistance). NOT byte-exact
    /// to the draft vectors; interoperates only talkrypt-to-talkrypt.
    Talkrypt,
}

/// The password-confirmation KEM (draft §8.1.2 / §9). `MlKem1024` (pure PQ) is the OQUAKE+
/// default and byte-exact to Appendix E.3; `XWing` (ML-KEM-768 ⊕ X25519 hybrid) is the
/// draft's CPaceOQUAKE+ choice (§9.5.1), giving a hybrid-classical+PQ confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcKem {
    /// ML-KEM-1024: `Nseed = 64`, `Nct = 1568`, `Npk = 1568`.
    MlKem1024,
    /// X-Wing hybrid: `Nseed = 32`, `Nct = 1120`, `Npk = 1216`.
    XWing,
}

impl PcKem {
    /// `KEM.Nseed` — the DeriveKEMSeed / DeriveKeyPair seed length.
    pub fn nseed(self) -> usize {
        match self {
            PcKem::MlKem1024 => 64,
            PcKem::XWing => crate::xwing::NSEED,
        }
    }
    /// `KEM.Nct` — the ciphertext length carried (masked) in the confirmation challenge.
    fn nct(self) -> usize {
        match self {
            PcKem::MlKem1024 => 1568,
            PcKem::XWing => crate::xwing::NCT,
        }
    }

    /// `DeriveKeyPair(kem_seed)` → the public key bytes stored in the verifier.
    fn derive_pk(self, kem_seed: &[u8]) -> Vec<u8> {
        match self {
            PcKem::MlKem1024 => {
                let d = ml_kem::B32::try_from(&kem_seed[..32]).expect("32");
                let z = ml_kem::B32::try_from(&kem_seed[32..64]).expect("32");
                let (_dk, ek) = MlKem1024::generate_deterministic(&d, &z);
                ek.as_bytes().as_slice().to_vec()
            }
            PcKem::XWing => {
                let seed: [u8; 32] = kem_seed[..32].try_into().expect("32");
                crate::xwing::generate_keypair_derand(&seed).0.to_vec()
            }
        }
    }

    /// `Encaps(pk)` → `(ct, shared_secret)`. `rand = Some` fixes the KEM encapsulation
    /// randomness (KAT): 32 bytes for ML-KEM (the message `m`), 64 for X-Wing (`eseed`).
    fn encaps(self, pk: &[u8], rand: Option<&[u8]>) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        match self {
            PcKem::MlKem1024 => {
                let encoded = Encoded::<KemEk>::try_from(pk)
                    .map_err(|_| CryptoError::Malformed("oquake+: verifier pk length"))?;
                let ek = KemEk::from_bytes(&encoded);
                let (ct, k) = match rand {
                    Some(m) => {
                        let m: [u8; 32] =
                            m.try_into().map_err(|_| CryptoError::Malformed("oquake+: encaps rand"))?;
                        ek.encapsulate_deterministic(&m.into())
                            .map_err(|_| CryptoError::Malformed("oquake+: det encaps"))?
                    }
                    None => ek
                        .encapsulate(&mut crate::rng::SecureRng::new())
                        .map_err(|_| CryptoError::Malformed("oquake+: encaps"))?,
                };
                let ss = Zeroizing::new(*<&[u8; 32]>::try_from(k.as_slice()).expect("ss len"));
                Ok((ct.as_slice().to_vec(), ss))
            }
            PcKem::XWing => {
                let mut eseed = Zeroizing::new([0u8; crate::xwing::NESEED]);
                match rand {
                    Some(r) => {
                        if r.len() != crate::xwing::NESEED {
                            return Err(CryptoError::Malformed("oquake+: xwing encaps rand"));
                        }
                        eseed.copy_from_slice(r);
                    }
                    None => crate::fill_secure(&mut *eseed),
                }
                let (ct, ss) = crate::xwing::encapsulate_derand(pk, &eseed)?;
                Ok((ct.to_vec(), ss))
            }
        }
    }

    /// `Decaps(ct, DeriveKeyPair(kem_seed).sk)` → shared secret. Fails closed.
    fn decaps(self, kem_seed: &[u8], ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        match self {
            PcKem::MlKem1024 => {
                let d = ml_kem::B32::try_from(&kem_seed[..32]).expect("32");
                let z = ml_kem::B32::try_from(&kem_seed[32..64]).expect("32");
                let (dk, _ek) = MlKem1024::generate_deterministic(&d, &z);
                let ct = Ciphertext::<MlKem1024>::try_from(ct)
                    .map_err(|_| CryptoError::Malformed("oquake+: recovered ct length"))?;
                let k = dk.decapsulate(&ct).map_err(|_| CryptoError::DecryptionFailed)?;
                Ok(Zeroizing::new(*<&[u8; 32]>::try_from(k.as_slice()).expect("ss len")))
            }
            PcKem::XWing => {
                let seed: [u8; 32] = kem_seed[..32].try_into().expect("32");
                crate::xwing::decapsulate(ct, &crate::xwing::XWingSecret::from_seed(&seed))
            }
        }
    }
}

// ---- HKDF-SHA-256 Extract/Expand (the draft's configured KDF: PAKE-KDF and PC-KDF) ----
fn extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let (prk, _) = hkdf::Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&prk);
    out
}
fn expand(prk: &[u8], info: &[u8], out: &mut [u8]) {
    hkdf::Hkdf::<Sha256>::from_prk(prk)
        .expect("prk len >= 32")
        .expand(info, out)
        .expect("hkdf expand length within bound");
}

/// `lv_encode`: 2-byte big-endian length prefix then the data (draft §5).
fn lv(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// `DST ‖ parts…`.
fn dcat(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + parts.iter().map(|p| p.len()).sum::<usize>());
    v.extend_from_slice(&DST_OQUAKEPLUS_MLKEM1024);
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

/// `TH(label, f_1, …) = KDF.Extract(DST ‖ "TH-" ‖ label, lv(f_1) ‖ …)` (draft §5).
fn th(label: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut salt = dcat(&[b"TH-"]);
    salt.extend_from_slice(label);
    let mut ikm = Vec::new();
    for f in fields {
        lv(&mut ikm, f);
    }
    *extract(&salt, &ikm)
}

// ===================== §8.1.1  Offline registration =====================

/// §8.1.1.1 `GenVerifierMaterial`: `ksf_input = KDF.Extract(DST ‖ "KSF", lv(PRS) ‖ lv(U) ‖
/// lv(S))`, then `material = KSF.Stretch(ksf_input, salt, Nv + KEM.Nseed)`; `v` is the first
/// Nv bytes, `seed` the remaining KEM.Nseed. Returns `(v, seed)`.
pub fn gen_verifier_material(
    profile: KsfProfile,
    kem: PcKem,
    prs: &[u8],
    salt: &[u8],
    u: &[u8],
    s: &[u8],
) -> Result<VerifierMaterial> {
    let mut ikm = Vec::new();
    lv(&mut ikm, prs);
    lv(&mut ikm, u);
    lv(&mut ikm, s);
    let ksf_input = extract(&dcat(&[b"KSF"]), &ikm);

    let mut material = Zeroizing::new(vec![0u8; NV + kem.nseed()]);
    ksf_stretch(profile, &ksf_input[..], salt, &mut material)?;

    let mut v = Zeroizing::new([0u8; NV]);
    v.copy_from_slice(&material[..NV]);
    let seed = Zeroizing::new(material[NV..].to_vec());
    Ok((v, seed))
}

/// `KSF.Stretch(input, salt, len)` for the selected profile.
fn ksf_stretch(profile: KsfProfile, input: &[u8], salt: &[u8], out: &mut [u8]) -> Result<()> {
    match profile {
        KsfProfile::Draft => {
            // scrypt(N = 32768 = 2^15, r = 8, p = 1) (draft §9.3.1 PC-KSF). The `len` field of
            // `Params` is only the PHC-string hint (capped at 64) and is unused by the raw
            // `scrypt()` call, which derives `out.len()` bytes from the output buffer.
            let params = scrypt::Params::new(15, 8, 1, scrypt::Params::RECOMMENDED_LEN)
                .map_err(|_| CryptoError::Malformed("oquake+: scrypt params"))?;
            scrypt::scrypt(input, salt, &params, out)
                .map_err(|_| CryptoError::Malformed("oquake+: scrypt output length"))
        }
        KsfProfile::Talkrypt => {
            // argon2id, memory-hard; project profile (not draft-byte-exact). Fixed params so
            // the verifier is reproducible across peers.
            use argon2::{Algorithm, Argon2, Params, Version};
            let params = Params::new(64 * 1024, 3, 1, Some(out.len()))
                .map_err(|_| CryptoError::Malformed("oquake+: argon2 params"))?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(input, salt, out)
                .map_err(|_| CryptoError::Malformed("oquake+: argon2 hash"))
        }
    }
}

/// §8.1.1.1 `DeriveKEMSeed`: `prk = KDF.Extract(seed, DST ‖ "KEMSeed" ‖ kem_blind)`, then
/// `KDF.Expand(prk, DST ‖ "kem_seed", KEM.Nseed)`. Binds the registered `kem_blind` into the
/// standard-ML-KEM key derivation so a verifier leak alone does not reveal the key pair.
fn derive_kem_seed(kem: PcKem, seed: &[u8], kem_blind: &[u8]) -> Zeroizing<Vec<u8>> {
    let prk = extract(seed, &dcat(&[b"KEMSeed", kem_blind]));
    let mut out = Zeroizing::new(vec![0u8; kem.nseed()]);
    expand(&*prk, &dcat(&[b"kem_seed"]), &mut out);
    out
}

/// The registered verifier (§8.1.1.1). The host stores `(salt, v, pk, kem_blind, kem)` and
/// MUST NOT store the password or `seed`.
#[derive(Clone)]
pub struct Verifier {
    /// First verifier part; the symmetric OQUAKE runs keyed by this (in place of the PRS).
    pub v: Zeroizing<[u8; NV]>,
    /// The confirmation KEM's public key (ML-KEM-1024 = 1568 B, X-Wing = 1216 B).
    pub pk: Vec<u8>,
    /// 32-byte secret blinding value; sent to the client only encrypted, during confirmation.
    pub kem_blind: [u8; KEM_BLIND_LEN],
    /// Which PC-KEM this verifier's `pk` belongs to.
    pub kem: PcKem,
}

/// §8.1.1.1 `GenVerifier`: derive `(v, pk, kem_blind)` with a fresh random `kem_blind`. Run
/// by the client at registration (or by the host when it already knows the password).
pub fn gen_verifier(
    profile: KsfProfile,
    kem: PcKem,
    prs: &[u8],
    salt: &[u8],
    u: &[u8],
    s: &[u8],
) -> Result<Verifier> {
    let mut kem_blind = [0u8; KEM_BLIND_LEN];
    crate::fill_secure(&mut kem_blind);
    gen_verifier_with_blind(profile, kem, prs, salt, u, s, &kem_blind)
}

/// Like [`gen_verifier`] with a caller-supplied `kem_blind` (production uses a fresh random
/// one; the KAT supplies the vector's fixed value).
pub fn gen_verifier_with_blind(
    profile: KsfProfile,
    kem: PcKem,
    prs: &[u8],
    salt: &[u8],
    u: &[u8],
    s: &[u8],
    kem_blind: &[u8; KEM_BLIND_LEN],
) -> Result<Verifier> {
    let (v, seed) = gen_verifier_material(profile, kem, prs, salt, u, s)?;
    let kem_seed = derive_kem_seed(kem, &seed[..], kem_blind);
    let pk = kem.derive_pk(&kem_seed);
    Ok(Verifier { v, pk, kem_blind: *kem_blind, kem })
}

// ===================== §8.1.2  Password confirmation =====================

/// Server state after [`pc_challenge`]: `server_key` is withheld until [`pc_verify`] accepts.
struct PcServerState {
    server_confirm: [u8; NKC],
    server_key: Zeroizing<[u8; NKEY]>,
    th_out: [u8; 32],
}

/// The confirmation values derived by both Challenge and Respond from `(SK, th, enc_c, k)`.
struct PcDerived {
    client_confirm: [u8; NKC],
    server_confirm: [u8; NKC],
    key: Zeroizing<[u8; NKEY]>,
    th_out: [u8; 32],
}

/// `prk_pc = KDF.Extract(SK, DST ‖ "PC" ‖ th ‖ enc_c ‖ k)` then expand the confirmations,
/// the session key, and the transcript hash (§8.1.2, shared by Challenge/Respond).
fn pc_derive(sk: &[u8], th_in: &[u8], enc_c: &[u8], k: &[u8]) -> PcDerived {
    let prk_pc = extract(sk, &dcat(&[b"PC", th_in, enc_c, k]));
    let mut client_confirm = [0u8; NKC];
    expand(&*prk_pc, &dcat(&[b"client_confirm"]), &mut client_confirm);
    let mut server_confirm = [0u8; NKC];
    expand(&*prk_pc, &dcat(&[b"server_confirm"]), &mut server_confirm);
    let mut key = Zeroizing::new([0u8; NKEY]);
    expand(&*prk_pc, &dcat(&[b"key"]), &mut *key);
    let th_out = th(b"PC", &[th_in, enc_c, &client_confirm, &server_confirm]);
    PcDerived { client_confirm, server_confirm, key, th_out }
}

/// §8.1.2 `PC.Challenge`: encapsulate to the registered `pk`, mask `ct ‖ kem_blind` with a
/// one-time pad from `SK`, and build the confirmation challenge. `encaps_m = Some` fixes the
/// ML-KEM encapsulation randomness (KAT); `None` samples fresh randomness.
fn pc_challenge_impl(
    kem: PcKem,
    sk: &[u8],
    th_in: &[u8],
    pk: &[u8],
    kem_blind: &[u8],
    encaps_rand: Option<&[u8]>,
) -> Result<(PcServerState, Vec<u8>)> {
    let (ct_bytes, k) = kem.encaps(pk, encaps_rand)?;
    let nct = kem.nct();
    if ct_bytes.len() != nct {
        return Err(CryptoError::Malformed("oquake+: ct length"));
    }

    // enc_c = XOR(ct ‖ kem_blind, Expand(SK, "OTP", Nct+32)).
    let enc_c_len = enc_c_len(kem);
    let mut otp = Zeroizing::new(vec![0u8; enc_c_len]);
    expand(sk, &dcat(&[b"OTP"]), &mut otp);
    let mut enc_c = vec![0u8; enc_c_len];
    for (i, b) in enc_c.iter_mut().enumerate() {
        let plain = if i < nct { ct_bytes[i] } else { kem_blind[i - nct] };
        *b = plain ^ otp[i];
    }

    let d = pc_derive(sk, th_in, &enc_c, &k[..]);

    let mut challenge = enc_c;
    challenge.extend_from_slice(&d.client_confirm);
    Ok((
        PcServerState { server_confirm: d.server_confirm, server_key: d.key, th_out: d.th_out },
        challenge,
    ))
}

/// §8.1.2 `PC.Respond`: recover `ct ‖ kem_blind`, re-derive the ML-KEM key pair from
/// `seed`+`kem_blind`, decapsulate, and verify the server's `client_confirm`. Fails CLOSED
/// (an [`CryptoError`]) on decapsulation failure or confirmation mismatch — this is the
/// aPAKE's password check. Returns `(client_key, server_confirm msg3, th_out)`.
fn pc_respond(
    kem: PcKem,
    sk: &[u8],
    th_in: &[u8],
    seed: &[u8],
    challenge: &[u8],
) -> Result<SessionOutput> {
    let enc_c_len = enc_c_len(kem);
    if challenge.len() != challenge_len(kem) {
        return Err(CryptoError::Malformed("oquake+: challenge length"));
    }
    let (enc_c, client_confirm_target) = challenge.split_at(enc_c_len);

    let mut otp = Zeroizing::new(vec![0u8; enc_c_len]);
    expand(sk, &dcat(&[b"OTP"]), &mut otp);
    let mut c_and_blind = Zeroizing::new(vec![0u8; enc_c_len]);
    for i in 0..enc_c_len {
        c_and_blind[i] = enc_c[i] ^ otp[i];
    }
    let (ct_bytes, kem_blind) = c_and_blind.split_at(kem.nct());

    let kem_seed = derive_kem_seed(kem, seed, kem_blind);
    let k = kem.decaps(&kem_seed, ct_bytes)?;

    let d = pc_derive(sk, th_in, enc_c, &k[..]);

    use subtle::ConstantTimeEq as _;
    if d.client_confirm.ct_eq(client_confirm_target).unwrap_u8() != 1 {
        return Err(CryptoError::BadSignature);
    }
    Ok((d.key, d.server_confirm, d.th_out))
}

// ===================== §8.2  OQUAKE+ protocol =====================

/// Client state between [`init`] and [`finish`].
pub struct PlusClient {
    tempo: TempoClient,
    seed: Zeroizing<Vec<u8>>,
    kem: PcKem,
}

/// Server state between [`respond`] and [`verify`]. Holds the withheld `server_key`.
pub struct PlusServer {
    state: PcServerState,
}

/// §8.2.1 `OQUAKE+.Init`: derive `(v, seed)` from the password, then run `OQUAKE.Init(v, …)`
/// under the OQUAKE+ DST. `public_context`/`secret_context` bind the session (the latter is
/// non-empty only when OQUAKE+ is itself composed, e.g. CPaceOQUAKE+). Returns `(state, msg1)`.
pub fn init(
    profile: KsfProfile,
    kem: PcKem,
    prs: &[u8],
    salt: &[u8],
    u: &[u8],
    s: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
) -> Result<(PlusClient, Vec<u8>)> {
    let (v, seed) = gen_verifier_material(profile, kem, prs, salt, u, s)?;
    init_with_material(kem, &v[..], &seed, public_context, secret_context)
}

/// Like [`init`] but with a PRE-DERIVED verifier material `(v, seed)` (from
/// [`gen_verifier_material`]). The hybrid CPaceOQUAKE+ combiner derives `(v, seed)` once so it
/// can key the CPace stage over the SAME `v` the inner OQUAKE+ uses (draft §8.3: CPaceOQUAKE
/// runs over `v`, not the raw PRS, on both peers). Feeding the raw password to one stage and
/// `v` to the other would make the peers disagree.
pub fn init_with_material(
    kem: PcKem,
    v: &[u8],
    seed: &[u8],
    public_context: &[u8],
    secret_context: &[u8],
) -> Result<(PlusClient, Vec<u8>)> {
    let (tempo, msg1) = oquake_tempo::init_ctx_dst(
        &DST_OQUAKEPLUS_MLKEM1024,
        v,
        public_context,
        secret_context,
    )?;
    Ok((PlusClient { tempo, seed: Zeroizing::new(seed.to_vec()), kem }, msg1))
}

/// §8.2.2 `OQUAKE+.Respond`: run `OQUAKE.Respond(v, …)`, then `PC.Challenge` with the stored
/// `pk`/`kem_blind`. `msg2 = oquake_resp ‖ challenge`. The returned `server_key` is withheld
/// inside the state until [`verify`] accepts (§8.1.2). `None` draws fresh PC encaps randomness.
pub fn respond(
    verifier: &Verifier,
    public_context: &[u8],
    secret_context: &[u8],
    msg1: &[u8],
) -> Result<(PlusServer, Vec<u8>)> {
    respond_impl(verifier, public_context, secret_context, msg1, None)
}

fn respond_impl(
    verifier: &Verifier,
    public_context: &[u8],
    secret_context: &[u8],
    msg1: &[u8],
    pc_encaps_rand: Option<&[u8]>,
) -> Result<(PlusServer, Vec<u8>)> {
    let (server, oquake_resp) = oquake_tempo::respond_ctx_dst(
        &DST_OQUAKEPLUS_MLKEM1024,
        &verifier.v[..],
        public_context,
        secret_context,
        msg1,
    )?;
    let (state, challenge) = pc_challenge_impl(
        verifier.kem,
        &server.key[..],
        &server.th,
        &verifier.pk,
        &verifier.kem_blind,
        pc_encaps_rand,
    )?;
    let mut msg2 = oquake_resp;
    msg2.extend_from_slice(&challenge);
    Ok((PlusServer { state }, msg2))
}

/// §8.2.3 `OQUAKE+.Finish`: finish OQUAKE to recover `(SK, th)`, then `PC.Respond` to the
/// challenge. Returns `(client_key, msg3, th)`; fails CLOSED on a wrong password.
pub fn finish(client: &PlusClient, msg2: &[u8]) -> Result<SessionOutput> {
    if msg2.len() != msg2_len(client.kem) {
        return Err(CryptoError::Malformed("oquake+: bad msg2 length"));
    }
    let (oquake_resp, challenge) = msg2.split_at(oquake_tempo::MSG2_LEN);
    let (sk, th_oquake) = oquake_tempo::finish_th(&client.tempo, oquake_resp)?;
    pc_respond(client.kem, &sk[..], &th_oquake, &client.seed[..], challenge)
}

/// §8.2.4 `OQUAKE+.Verify`: check the client's `msg3` (`server_confirm`) in constant time and
/// release the previously-withheld `server_key` with the transcript hash. Fails CLOSED on a
/// mismatch.
pub fn verify(server: &PlusServer, msg3: &[u8]) -> Result<(Zeroizing<[u8; NKEY]>, [u8; 32])> {
    use subtle::ConstantTimeEq as _;
    if msg3.len() != MSG3_LEN {
        return Err(CryptoError::Malformed("oquake+: bad msg3 length"));
    }
    if server.state.server_confirm.ct_eq(msg3).unwrap_u8() != 1 {
        return Err(CryptoError::BadSignature);
    }
    Ok((server.state.server_key.clone(), server.state.th_out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Full honest OQUAKE+ run: registration verifier, then the 3-message session; both
    /// peers agree on the key and transcript hash, for both KSF profiles.
    #[test]
    fn oquakeplus_end_to_end() {
        for kem in [PcKem::MlKem1024, PcKem::XWing] {
            for profile in [KsfProfile::Draft, KsfProfile::Talkrypt] {
                let (prs, salt, u, s) =
                    (b"hunter2".as_ref(), &[7u8; 32], b"client".as_ref(), b"server".as_ref());
                let pc = b"\x00\x04sid!\x00\x00";
                // Registration (client → host, over a secure channel).
                let verifier = gen_verifier(profile, kem, prs, salt, u, s).unwrap();
                // Session.
                let (client, msg1) = init(profile, kem, prs, salt, u, s, pc, b"").unwrap();
                let (server, msg2) = respond(&verifier, pc, b"", &msg1).unwrap();
                let (ck, msg3, th_c) = finish(&client, &msg2).unwrap();
                let (sk, th_s) = verify(&server, &msg3).unwrap();
                assert_eq!(*ck, *sk, "{kem:?}/{profile:?}: client/server keys must agree");
                assert_eq!(th_c, th_s, "{kem:?}/{profile:?}: transcript hashes must agree");
                assert_ne!(*ck, [0u8; NKEY]);
            }
        }
    }

    /// A client with the wrong password fails CLOSED at password confirmation: its recovered
    /// verifier differs, so the OQUAKE confirm (or the PC confirm) rejects.
    #[test]
    fn wrong_password_fails_closed() {
        let (salt, u, s) = (&[7u8; 32], b"client".as_ref(), b"server".as_ref());
        let pc = b"\x00\x04sid!\x00\x00";
        let verifier = gen_verifier(KsfProfile::Draft, PcKem::MlKem1024, b"right-password", salt, u, s).unwrap();
        let (client, msg1) = init(KsfProfile::Draft, PcKem::MlKem1024, b"WRONG-password", salt, u, s, pc, b"").unwrap();
        let (_server, msg2) = respond(&verifier, pc, b"", &msg1).unwrap();
        assert!(finish(&client, &msg2).is_err(), "wrong password must fail closed");
    }

    /// Server MUST NOT accept a forged/altered `msg3`: `verify` rejects a wrong confirm.
    #[test]
    fn verify_rejects_bad_confirm() {
        let (prs, salt, u, s) = (b"pw".as_ref(), &[1u8; 32], b"c".as_ref(), b"s".as_ref());
        let pc = b"\x00\x02cx\x00\x00";
        let verifier = gen_verifier(KsfProfile::Draft, PcKem::MlKem1024, prs, salt, u, s).unwrap();
        let (_client, msg1) = init(KsfProfile::Draft, PcKem::MlKem1024, prs, salt, u, s, pc, b"").unwrap();
        let (server, _msg2) = respond(&verifier, pc, b"", &msg1).unwrap();
        assert!(verify(&server, &[0u8; MSG3_LEN]).is_err(), "bad msg3 must be rejected");
    }

    /// Parse the Appendix E.3 test-data file into a (name → bytes) map.
    fn e3() -> std::collections::HashMap<String, Vec<u8>> {
        include_str!("testdata/oquakeplus_e3.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let (k, v) = l.split_once(' ').unwrap();
                (k.to_string(), hx(v))
            })
            .collect()
    }

    /// Byte-exact KAT against draft-vos-cfrg-pqpake-05 Appendix E.3 (OQUAKE+,
    /// oquakeplus-mlbuaskem1024-mlkem1024), `Draft` KSF profile (scrypt). Drives registration
    /// and all three protocol messages with the vector's fixed randomness and checks the
    /// published intermediate + output values. This is the aPAKE draft-conformance gate.
    #[test]
    fn draft_e3_kat() {
        let d = e3();
        let get = |k: &str| d.get(k).unwrap().as_slice();

        // ---- Registration (§8.1.1): v, seed, pk ----
        let (v, seed) = gen_verifier_material(
            KsfProfile::Draft,
            PcKem::MlKem1024,
            get("PRS"),
            get("salt"),
            get("U"),
            get("S"),
        )
        .unwrap();
        assert_eq!(&v[..], get("v"), "E.3 v mismatch");
        assert_eq!(&seed[..], get("seed"), "E.3 seed mismatch");

        let kem_blind: [u8; 32] = get("kem_blind").try_into().unwrap();
        let verifier = gen_verifier_with_blind(
            KsfProfile::Draft,
            PcKem::MlKem1024,
            get("PRS"),
            get("salt"),
            get("U"),
            get("S"),
            &kem_blind,
        )
        .unwrap();
        assert_eq!(verifier.pk, get("pk"), "E.3 verifier pk mismatch");

        // ---- Session: msg1 (OQUAKE+.Init) ----
        let pc_ctx = get("public_context").to_vec();
        let (tempo, msg1) = oquake_tempo::init_det(
            &DST_OQUAKEPLUS_MLKEM1024,
            &v[..],
            &pc_ctx,
            b"",
            get("keygen_seed"),
            &[
                "3894838351867222182646994939770830104979",
                "3434737787003320894514588210210527540422",
                "3892794890143457944485005844715318524131",
                "6849880024357140307951614887883724123854",
            ],
            get("oquake_r"),
        );
        assert_eq!(msg1, get("msg1"), "E.3 msg1 mismatch");
        let client = PlusClient { tempo, seed, kem: PcKem::MlKem1024 };

        // ---- msg2 (OQUAKE+.Respond = OQUAKE.Respond ‖ PC.Challenge) ----
        let encaps_m: [u8; 32] = get("encaps_m").try_into().unwrap();
        let (server, oquake_resp) = oquake_tempo::respond_det(
            &DST_OQUAKEPLUS_MLKEM1024,
            &verifier.v[..],
            &pc_ctx,
            b"",
            &msg1,
            &encaps_m,
        )
        .unwrap();
        // Inner OQUAKE outputs are published too.
        assert_eq!(&server.key[..], get("oquake_key"), "E.3 inner OQUAKE key mismatch");
        assert_eq!(&server.th[..], get("oquake_th"), "E.3 inner OQUAKE th mismatch");

        let pc_encaps_m: [u8; 32] = get("kem_encaps_m").try_into().unwrap();
        let (pc_state, challenge) = pc_challenge_impl(
            PcKem::MlKem1024,
            &server.key[..],
            &server.th,
            &verifier.pk,
            &verifier.kem_blind,
            Some(&pc_encaps_m[..]),
        )
        .unwrap();
        let mut msg2 = oquake_resp;
        msg2.extend_from_slice(&challenge);
        assert_eq!(msg2, get("msg2"), "E.3 msg2 mismatch");

        // ---- msg3 (OQUAKE+.Finish → server_confirm) + outputs ----
        let (ck, msg3, th_c) = finish(&client, &msg2).unwrap();
        assert_eq!(&msg3[..], get("msg3"), "E.3 msg3 (server_confirm) mismatch");
        assert_eq!(&ck[..], get("key"), "E.3 client_key mismatch");
        assert_eq!(&th_c[..], get("th"), "E.3 transcript hash mismatch");

        // ---- Verify (§8.2.4): server releases its key only on a good msg3 ----
        let server = PlusServer { state: pc_state };
        let (sk, th_s) = verify(&server, &msg3).unwrap();
        assert_eq!(&sk[..], get("key"), "E.3 server_key mismatch");
        assert_eq!(th_s, th_c);
    }
}
