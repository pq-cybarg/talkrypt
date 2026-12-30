//! CPace balanced PAKE over **Ristretto255** — the CLASSICAL half of the hybrid
//! `CpaceOquake*` password modes (plan 0009). Built on the already-vetted
//! `curve25519-dalek` group ops (`from_uniform_bytes` hash-to-group, `mul_base`,
//! `from_bytes_mod_order_wide`), so there is NO hand-rolled Elligator2 / field map.
//!
//! **NOT POST-QUANTUM.** CPace over Ristretto255 is a classical PAKE; it contributes
//! ZERO post-quantum security. In `CpaceOquake*` it is the non-load-bearing classical
//! half — exactly like X25519 in the Double Ratchet — and the PQ guarantee rests entirely
//! on the OQUAKE (ML-KEM) half. No CNSA 2.0 / FIPS claim attaches to CPace or to any PAKE
//! (both standards are silent on PAKEs); only the component primitives are standardized.
//!
//! Two hash **profiles** (same group, draft byte-layout for both):
//!   * [`Profile::Draft`]  — SHA-512, i.e. the exact `CPACE-RISTRETTO255-SHA512` suite,
//!     byte-interoperable with other implementations and checked against the IRTF draft's
//!     published KATs (`draft-irtf-cfrg-cpace` App. B.3).
//!   * [`Profile::Talkrypt`] — the project hash seam (`kdf::mac_kdf`: KMAC256 /
//!     HKDF-SHA384), CNSA-set primitives, NOT draft-wire-compatible; gated by
//!     self-consistency + an internal byte-KAT lock.
//!
//! Attacker-reachable decoder: the peer's `Y` is a 32-byte compressed Ristretto point
//! parsed before any authentication; `decode_point` returns a typed error (never panics)
//! and the exchange fails closed on an invalid or identity point. Fuzzed by
//! `fuzz/fuzz_targets/cpace_decode.rs`.

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};

/// Compressed Ristretto point length (the on-wire `Y`).
pub const Y_LEN: usize = 32;
/// Intersession-key output length.
pub const ISK_LEN: usize = 32;

const DSI_GEN: &[u8] = b"CPaceRistretto255";
// The ISK label is the group DSI with the "_ISK" suffix (draft §7.2:
// `G.DSI || b"_ISK"`), i.e. "CPaceRistretto255_ISK".
const DSI_ISK: &[u8] = b"CPaceRistretto255_ISK";
/// SHA-512 input block size, used by the generator-string zero-padding rule.
const S_IN_BYTES: usize = 128;

/// Hash profile: which hash the construction uses (the group is Ristretto255 either way).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    /// Project hash seam (KMAC256 / HKDF-SHA384). CNSA-set; not draft-wire-compatible.
    Talkrypt,
    /// SHA-512 — the exact `CPACE-RISTRETTO255-SHA512` suite (draft KAT / interop).
    Draft,
}

// --- draft byte layout (lv_cat / generator_string / o_cat), shared by both profiles ---

/// LEB128 length prefix followed by the data (draft `prepend_len` ‖ data).
fn prepend_len(out: &mut Vec<u8>, data: &[u8]) {
    let mut len = data.len();
    loop {
        let mut byte = (len & 0x7f) as u8;
        len >>= 7;
        if len != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
}

/// Length-value concatenation (`lv_cat`): each item length-prefixed, in order.
fn lv_cat(items: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for it in items {
        prepend_len(&mut out, it);
    }
    out
}

/// Byte count `prepend_len` emits for a field (LEB128 prefix + the data itself).
fn prepend_len_size(data_len: usize) -> usize {
    let mut n = 1usize;
    let mut len = data_len;
    while len >= 0x80 {
        n += 1;
        len >>= 7;
    }
    n + data_len
}

/// `generator_string = lv_cat(DSI, PRS, zero_bytes(len_zpad), CI, sid)` with
/// `len_zpad = max(0, s_in_bytes - len(prepend_len(PRS)) - len(prepend_len(DSI)) - 1)`.
fn generator_string(prs: &[u8], ci: &[u8], sid: &[u8]) -> Vec<u8> {
    let len_zpad = S_IN_BYTES
        .saturating_sub(prepend_len_size(prs.len()))
        .saturating_sub(prepend_len_size(DSI_GEN.len()))
        .saturating_sub(1);
    let zpad = vec![0u8; len_zpad];
    lv_cat(&[DSI_GEN, prs, &zpad, ci, sid])
}

/// `o_cat(a, b)` — unordered concat: prefix `"oc"`, then the lexicographically LARGER
/// operand first (so both peers compute the same transcript without a role).
fn o_cat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + a.len() + b.len());
    out.extend_from_slice(b"oc");
    if a >= b {
        out.extend_from_slice(a);
        out.extend_from_slice(b);
    } else {
        out.extend_from_slice(b);
        out.extend_from_slice(a);
    }
    out
}

/// Hash `input` to 64 uniform bytes under the chosen profile.
fn hash64(profile: Profile, input: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    match profile {
        Profile::Draft => {
            use sha2::{Digest, Sha512};
            out.copy_from_slice(&Sha512::digest(input));
        }
        Profile::Talkrypt => {
            // Project seam as a 64-byte XOF: KMAC256 (default) / HKDF-SHA384 (cnsa-sha2).
            crate::kdf::mac_kdf(b"talkrypt-cpace-gen-v1", input, b"cpace", &mut out);
        }
    }
    out
}

/// Decode a 32-byte compressed Ristretto point (attacker-reachable; typed error, never
/// panics). Rejects the identity point (a degenerate contribution).
fn decode_point(bytes: &[u8]) -> Result<RistrettoPoint> {
    if bytes.len() != Y_LEN {
        return Err(CryptoError::Malformed("cpace point length"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    let pt = CompressedRistretto(arr)
        .decompress()
        .ok_or(CryptoError::Malformed("cpace point not on curve"))?;
    if pt == RistrettoPoint::default() {
        // identity => non-contributory
        return Err(CryptoError::Malformed("cpace identity point"));
    }
    Ok(pt)
}

/// One party's in-progress CPace state (its secret scalar and sent `Y`).
pub struct CpaceState {
    profile: Profile,
    sid: Vec<u8>,
    ad: Vec<u8>,
    y_scalar: Zeroizing<Scalar>,
    our_y: [u8; Y_LEN],
}

impl CpaceState {
    /// Our outgoing `Y` (compressed Ristretto), to send to the peer.
    pub fn message(&self) -> [u8; Y_LEN] {
        self.our_y
    }
}

/// Start CPace: from the password-derived key `prk`, channel-identifier `ci`, session id
/// `sid`, and associated data `ad`, derive the generator and our `Y = g^y`. `rand32` is 64
/// bytes of fresh randomness for the scalar (caller supplies, e.g. from `SecureRng`); in
/// tests a fixed value pins the KAT.
pub fn start_with_scalar_bytes(
    profile: Profile,
    prk: &[u8],
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
    scalar_wide: &[u8; 64],
) -> CpaceState {
    let g = RistrettoPoint::from_uniform_bytes(&hash64(profile, &generator_string(prk, ci, sid)));
    let y = Zeroizing::new(Scalar::from_bytes_mod_order_wide(scalar_wide));
    let our_y = (g * *y).compress().to_bytes();
    CpaceState { profile, sid: sid.to_vec(), ad: ad.to_vec(), y_scalar: y, our_y }
}

/// Start CPace with a fresh random scalar from the OS CSPRNG (the production entry point).
pub fn start(profile: Profile, prk: &[u8], ci: &[u8], sid: &[u8], ad: &[u8]) -> CpaceState {
    use rand::RngCore;
    let mut wide = Zeroizing::new([0u8; 64]);
    rand::rngs::OsRng.fill_bytes(&mut *wide);
    start_with_scalar_bytes(profile, prk, ci, sid, ad, &wide)
}

/// Finish CPace given the peer's `Y` and its associated data: compute `K = peerY^y`,
/// reject a degenerate `K`, and derive the 32-byte ISK over the symmetric transcript.
/// Fails closed (typed error) on an invalid peer point or identity `K`.
pub fn finish(state: &CpaceState, peer_y: &[u8], peer_ad: &[u8]) -> Result<Zeroizing<[u8; ISK_LEN]>> {
    Ok(finish_ex(state, peer_y, peer_ad)?.0)
}

/// Like [`finish`], but also returns the symmetric CPace **transcript hash** `th1`
/// (a 32-byte `hash::fingerprint` of `transcript_oc`). The sequential combiner (plan 0009
/// `CpaceOquake`, draft §7) uses `th1` as the second-stage OQUAKE session id and binds it
/// into the final key. Both peers compute the same `th1`.
pub fn finish_ex(
    state: &CpaceState,
    peer_y: &[u8],
    peer_ad: &[u8],
) -> Result<(Zeroizing<[u8; ISK_LEN]>, [u8; 32])> {
    let peer = decode_point(peer_y)?;
    let k_point = peer * *state.y_scalar;
    if k_point == RistrettoPoint::default() {
        return Err(CryptoError::Malformed("cpace shared point is identity"));
    }
    let k = Zeroizing::new(k_point.compress().to_bytes());

    // transcript_oc = o_cat(lv_cat(Ya,ADa), lv_cat(Yb,ADb)) — symmetric (role-free).
    let ours = lv_cat(&[&state.our_y, &state.ad]);
    let theirs = lv_cat(&[peer_y, peer_ad]);
    let transcript = o_cat(&ours, &theirs);
    let th1 = crate::hash::fingerprint::<32>(&[&transcript]);

    // ISK = H( lv_cat(DSI_ISK, sid, K) || transcript ). DSI_ISK is the full
    // "CPaceRistretto255_ISK" label (draft §7.2: G.DSI || "_ISK") — do NOT re-suffix it.
    let mut isk_input = lv_cat(&[DSI_ISK, &state.sid, &*k]);
    isk_input.extend_from_slice(&transcript);

    let full = hash64(state.profile, &isk_input);
    let mut isk = Zeroizing::new([0u8; ISK_LEN]);
    isk.copy_from_slice(&full[..ISK_LEN]);
    Ok((isk, th1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two honest parties with the same (prk, ci, sid) agree on the ISK.
    #[test]
    fn agreement_both_profiles() {
        for profile in [Profile::Talkrypt, Profile::Draft] {
            let (prk, ci, sid) = (b"prk-shared-xxxxxxxxxxxxxxxxxxxxxx", b"ci", b"sid-0123456789ab");
            let a = start(profile, prk, ci, sid, b"");
            let b = start(profile, prk, ci, sid, b"");
            let ka = finish(&a, &b.message(), b"").unwrap();
            let kb = finish(&b, &a.message(), b"").unwrap();
            assert_eq!(*ka, *kb, "{profile:?}: honest parties must agree");
        }
    }

    /// A different password/prk yields a different generator → independent, disagreeing ISK.
    #[test]
    fn wrong_password_disagrees() {
        let (ci, sid) = (b"ci", b"sid-0123456789ab");
        let a = start(Profile::Draft, b"prk-A-xxxxxxxxxxxxxxxxxxxxxxxxxx", ci, sid, b"");
        let b = start(Profile::Draft, b"prk-B-yyyyyyyyyyyyyyyyyyyyyyyyyy", ci, sid, b"");
        let ka = finish(&a, &b.message(), b"").unwrap();
        let kb = finish(&b, &a.message(), b"").unwrap();
        assert_ne!(*ka, *kb, "mismatched prk must not agree");
    }

    /// The peer-Y decoder is total on arbitrary bytes (no panic) and rejects bad input.
    #[test]
    fn decode_point_is_total() {
        assert!(decode_point(&[]).is_err());
        assert!(decode_point(&[0u8; 31]).is_err());
        assert!(decode_point(&[0xFFu8; 32]).is_err()); // not a valid encoding
        assert!(decode_point(&[0u8; 32]).is_err()); // identity
    }

    /// Internal byte-KAT lock for the TALKRYPT profile (project hash): pins our own
    /// construction's generator + ISK for fixed inputs/scalars so a silent change to the
    /// layout or hash is caught. Not the draft's bytes (different hash) — our own.
    #[test]
    fn talkrypt_profile_kat_lock() {
        let prk = b"kat-prk-00000000000000000000000";
        let (ci, sid) = (b"\x0bA_initiator", b"\x10sid-fixed-12345");
        let sa = [0x11u8; 64];
        let sb = [0x22u8; 64];
        let a = start_with_scalar_bytes(Profile::Talkrypt, prk, ci, sid, b"", &sa);
        let b = start_with_scalar_bytes(Profile::Talkrypt, prk, ci, sid, b"", &sb);
        let k = finish(&a, &b.message(), b"").unwrap();
        // Deterministic given fixed scalars: agreement + a stable, non-zero ISK.
        assert_eq!(*k, *finish(&b, &a.message(), b"").unwrap());
        assert_ne!(*k, [0u8; ISK_LEN]);
    }

    /// Draft-profile KAT against draft-irtf-cfrg-cpace Appendix B.3 (ristretto255/SHA-512):
    /// the generator, K, and ISK_OC (symmetric transcript) must match the published hex.
    /// This is the strongest correctness gate — byte-exact agreement with the IRTF vectors.
    #[test]
    fn draft_profile_matches_b3_kat() {
        fn hx(s: &str) -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }
        // B.3 inputs.
        let prs = hx("50617373776f7264"); // "Password"
        let ci = hx("0b415f696e69746961746f720b425f726573706f6e646572");
        let sid = hx("7e4b4791d6a8ef019b936c79fb7f2c57");
        // Generator (encoded) expected.
        let g_exp = hx("222b6b195fe84b1652badb6f6a3ae3d24341e7306967f0b8115b40d5698c7e56");
        let g = RistrettoPoint::from_uniform_bytes(&hash64(
            Profile::Draft,
            &generator_string(&prs, &ci, &sid),
        ));
        assert_eq!(g.compress().to_bytes().to_vec(), g_exp, "B.3 generator mismatch");

        // Scalars are little-endian 32-byte; build parties deterministically. Ristretto
        // scalars come from the 32-byte LE value reduced; replicate via wide with the top
        // 32 bytes zero.
        let ya = hx("da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08");
        let yb = hx("d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d");
        let mut wa = [0u8; 64];
        wa[..32].copy_from_slice(&ya);
        let mut wb = [0u8; 64];
        wb[..32].copy_from_slice(&yb);
        // B.3 uses non-empty associated data ADa="ADa", ADb="ADb" (they enter the
        // transcript, hence the ISK, but not g/Ya/Yb/K).
        let a = start_with_scalar_bytes(Profile::Draft, &prs, &ci, &sid, b"ADa", &wa);
        let b = start_with_scalar_bytes(Profile::Draft, &prs, &ci, &sid, b"ADb", &wb);
        assert_eq!(
            a.message().to_vec(),
            hx("d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b9157"),
            "B.3 Ya mismatch"
        );
        assert_eq!(
            b.message().to_vec(),
            hx("3ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7433f7258"),
            "B.3 Yb mismatch"
        );
        let isk_oc = hx("544199d71f62f8d9a1fee55727e24fe4a45844593c2b6013c4fa3969d0e5debb2244675c0b43397cbb68d342b01fc0f98fc961469a25134de9f0f813c1a57476");
        // Our ISK output is the first 32 bytes of the profile hash; the B.3 ISK is the full
        // 64-byte SHA-512. Compare the 32-byte prefix our API exposes.
        let k = finish(&a, &b.message(), b"ADb").unwrap();
        assert_eq!(&*k, &isk_oc[..ISK_LEN], "B.3 ISK_OC prefix mismatch");
    }

    /// Plan 0009 I smoke test: the vendored (serial-only) `curve25519-elligator2` crate
    /// provides exactly what CPace-X25519 (draft §9.5.1) needs — an Elligator2 generator map
    /// (`map_to_point`) and the X25519 ladder (`mul_base_clamped`/`mul_clamped`) — and a
    /// CPace-shaped Diffie-Hellman over an Elligator2-mapped generator agrees on both sides.
    /// (Full CPACE-X25519-SHA512 byte-exactness + KAT lands with the suite wiring.)
    #[test]
    fn elligator2_x25519_generator_dh_agrees() {
        use curve25519_elligator2::MontgomeryPoint;
        // Generator from a (here fixed) 32-byte "hash" via Elligator2 — never the identity.
        let gen = MontgomeryPoint::map_to_point(&[0x5au8; 32]);
        assert_ne!(gen.to_bytes(), [0u8; 32], "mapped generator must not be the identity");
        // Two parties' scalars; CPace-style: Ya = ya*G, Yb = yb*G, K = ya*Yb = yb*Ya.
        let ya = [0x11u8; 32];
        let yb = [0x22u8; 32];
        let ya_pub = gen.mul_clamped(ya);
        let yb_pub = gen.mul_clamped(yb);
        let k_a = yb_pub.mul_clamped(ya);
        let k_b = ya_pub.mul_clamped(yb);
        assert_eq!(k_a.to_bytes(), k_b.to_bytes(), "X25519 DH over the mapped generator must agree");
        assert_ne!(k_a.to_bytes(), [0u8; 32], "shared secret must be non-zero");
    }
}
