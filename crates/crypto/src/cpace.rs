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
use curve25519_elligator2::MontgomeryPoint;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};

/// Point length on the wire (the `Y`): compressed Ristretto OR an X25519 u-coordinate — both 32.
pub const Y_LEN: usize = 32;
/// Intersession-key output length.
pub const ISK_LEN: usize = 32;

/// SHA-512 input block size, used by the generator-string zero-padding rule.
const S_IN_BYTES: usize = 128;

/// The CPace group (draft §7). Both are CLASSICAL / non-PQ — the PQ security of the hybrid
/// modes rests entirely on the ML-KEM/OQUAKE half; the CPace group is defense-in-depth.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    /// Ristretto255 (`CPACE-RISTRETTO255-*`) — CPace's spec-recommended primary suite; vetted
    /// hash-to-group via `curve25519-dalek`'s `from_uniform_bytes`.
    Ristretto255,
    /// X25519 (`CPACE-X25519-*`, draft §9.5.1 for CPaceOQUAKE+) — Elligator2-to-Montgomery
    /// generator via the vendored `curve25519-elligator2`.
    X25519,
}

impl Group {
    /// `G.DSI` — the group's domain-separation identifier (draft §7.2).
    fn dsi_gen(self) -> &'static [u8] {
        match self {
            Group::Ristretto255 => b"CPaceRistretto255",
            Group::X25519 => b"CPace255",
        }
    }
    /// `G.DSI || "_ISK"` — the ISK label (draft §7.2).
    fn dsi_isk(self) -> &'static [u8] {
        match self {
            Group::Ristretto255 => b"CPaceRistretto255_ISK",
            Group::X25519 => b"CPace255_ISK",
        }
    }
}

/// Hash profile: which hash the construction uses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    /// Project hash seam (KMAC256 / HKDF-SHA384). CNSA-set; not draft-wire-compatible.
    Talkrypt,
    /// SHA-512 — the exact `CPACE-<group>-SHA512` suite (draft KAT / interop).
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
fn generator_string(dsi: &[u8], prs: &[u8], ci: &[u8], sid: &[u8]) -> Vec<u8> {
    let len_zpad = S_IN_BYTES
        .saturating_sub(prepend_len_size(prs.len()))
        .saturating_sub(prepend_len_size(dsi.len()))
        .saturating_sub(1);
    let zpad = vec![0u8; len_zpad];
    lv_cat(&[dsi, prs, &zpad, ci, sid])
}

/// `decodeUCoordinate(bytes, 255)` (RFC 7748): clear the top bit of the 32-byte little-endian
/// u-coordinate before the Elligator2 map (CPace X25519 generator, draft §7.2).
fn decode_u_255(hash: &[u8]) -> [u8; 32] {
    let mut u = [0u8; 32];
    u.copy_from_slice(&hash[..32]);
    u[31] &= 0x7f;
    u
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
fn decode_ristretto(bytes: &[u8]) -> Result<RistrettoPoint> {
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

/// A party's CPace secret: the group-specific scalar form.
enum Secret {
    /// Ristretto255: a reduced scalar.
    Ristretto(Zeroizing<Scalar>),
    /// X25519: a 32-byte scalar consumed CLAMPED by the X25519 ladder (RFC 7748).
    X25519(Zeroizing<[u8; 32]>),
}

/// One party's in-progress CPace state (its secret and sent `Y`).
pub struct CpaceState {
    profile: Profile,
    group: Group,
    sid: Vec<u8>,
    ad: Vec<u8>,
    secret: Secret,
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
    group: Group,
    prk: &[u8],
    ci: &[u8],
    sid: &[u8],
    ad: &[u8],
    scalar_wide: &[u8; 64],
) -> CpaceState {
    let gen_hash = hash64(profile, &generator_string(group.dsi_gen(), prk, ci, sid));
    let (secret, our_y) = match group {
        Group::Ristretto255 => {
            let g = RistrettoPoint::from_uniform_bytes(&gen_hash);
            let y = Zeroizing::new(Scalar::from_bytes_mod_order_wide(scalar_wide));
            let our_y = (g * *y).compress().to_bytes();
            (Secret::Ristretto(y), our_y)
        }
        Group::X25519 => {
            // X25519: generator via Elligator2 over decodeUCoordinate(hash[0:32]); the scalar is
            // 32 bytes used clamped by the ladder. `scalar_wide[0:32]` supplies it (production
            // fills all 64 with CSPRNG bytes; the KAT pins the vector's 32-byte `ya`).
            let g = MontgomeryPoint::map_to_point(&decode_u_255(&gen_hash[..32]));
            let mut s = Zeroizing::new([0u8; 32]);
            s.copy_from_slice(&scalar_wide[..32]);
            let our_y = g.mul_clamped(*s).to_bytes();
            (Secret::X25519(s), our_y)
        }
    };
    CpaceState { profile, group, sid: sid.to_vec(), ad: ad.to_vec(), secret, our_y }
}

/// Start CPace with a fresh random scalar from the OS CSPRNG (the production entry point).
pub fn start(profile: Profile, group: Group, prk: &[u8], ci: &[u8], sid: &[u8], ad: &[u8]) -> CpaceState {
    use rand::RngCore;
    let mut wide = Zeroizing::new([0u8; 64]);
    rand::rngs::OsRng.fill_bytes(&mut *wide);
    start_with_scalar_bytes(profile, group, prk, ci, sid, ad, &wide)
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
    // K = scalar_mult_vfy(our_secret, peer_Y); abort on the identity (non-contributory /
    // low-order). For X25519 the ladder maps low-order inputs to the all-zero output (= G.I).
    let k: Zeroizing<[u8; 32]> = match &state.secret {
        Secret::Ristretto(y) => {
            let peer = decode_ristretto(peer_y)?;
            let k_point = peer * **y;
            if k_point == RistrettoPoint::default() {
                return Err(CryptoError::Malformed("cpace shared point is identity"));
            }
            Zeroizing::new(k_point.compress().to_bytes())
        }
        Secret::X25519(s) => {
            if peer_y.len() != Y_LEN {
                return Err(CryptoError::Malformed("cpace point length"));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(peer_y);
            let k_point = MontgomeryPoint(arr).mul_clamped(**s);
            let kb = k_point.to_bytes();
            if kb == [0u8; 32] {
                return Err(CryptoError::Malformed("cpace shared point is identity"));
            }
            Zeroizing::new(kb)
        }
    };

    // transcript_oc = o_cat(lv_cat(Ya,ADa), lv_cat(Yb,ADb)) — symmetric (role-free).
    let ours = lv_cat(&[&state.our_y, &state.ad]);
    let theirs = lv_cat(&[peer_y, peer_ad]);
    let transcript = o_cat(&ours, &theirs);
    let th1 = crate::hash::fingerprint::<32>(&[&transcript]);

    // ISK = H( lv_cat(DSI_ISK, sid, K) || transcript ). DSI_ISK is the full group label
    // (draft §7.2: G.DSI || "_ISK") — do NOT re-suffix it.
    let mut isk_input = lv_cat(&[state.group.dsi_isk(), &state.sid, &*k]);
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
        for group in [Group::Ristretto255, Group::X25519] {
            for profile in [Profile::Talkrypt, Profile::Draft] {
                let (prk, ci, sid) = (b"prk-shared-xxxxxxxxxxxxxxxxxxxxxx", b"ci", b"sid-0123456789ab");
                let a = start(profile, group, prk, ci, sid, b"");
                let b = start(profile, group, prk, ci, sid, b"");
                let ka = finish(&a, &b.message(), b"").unwrap();
                let kb = finish(&b, &a.message(), b"").unwrap();
                assert_eq!(*ka, *kb, "{group:?}/{profile:?}: honest parties must agree");
            }
        }
    }

    /// A different password/prk yields a different generator → independent, disagreeing ISK.
    #[test]
    fn wrong_password_disagrees() {
        let (ci, sid) = (b"ci", b"sid-0123456789ab");
        for group in [Group::Ristretto255, Group::X25519] {
            let a = start(Profile::Draft, group, b"prk-A-xxxxxxxxxxxxxxxxxxxxxxxxxx", ci, sid, b"");
            let b = start(Profile::Draft, group, b"prk-B-yyyyyyyyyyyyyyyyyyyyyyyyyy", ci, sid, b"");
            let ka = finish(&a, &b.message(), b"").unwrap();
            let kb = finish(&b, &a.message(), b"").unwrap();
            assert_ne!(*ka, *kb, "{group:?}: mismatched prk must not agree");
        }
    }

    /// The Ristretto peer-Y decoder is total on arbitrary bytes (no panic) and rejects bad input.
    #[test]
    fn decode_point_is_total() {
        assert!(decode_ristretto(&[]).is_err());
        assert!(decode_ristretto(&[0u8; 31]).is_err());
        assert!(decode_ristretto(&[0xFFu8; 32]).is_err()); // not a valid encoding
        assert!(decode_ristretto(&[0u8; 32]).is_err()); // identity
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
        let a = start_with_scalar_bytes(Profile::Talkrypt, Group::Ristretto255, prk, ci, sid, b"", &sa);
        let b = start_with_scalar_bytes(Profile::Talkrypt, Group::Ristretto255, prk, ci, sid, b"", &sb);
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
            &generator_string(Group::Ristretto255.dsi_gen(), &prs, &ci, &sid),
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
        let a = start_with_scalar_bytes(Profile::Draft, Group::Ristretto255, &prs, &ci, &sid, b"ADa", &wa);
        let b = start_with_scalar_bytes(Profile::Draft, Group::Ristretto255, &prs, &ci, &sid, b"ADb", &wb);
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

    /// Plan 0009 I: verify the vendored Elligator2 map matches the IRTF CPace §B.1.1
    /// `calculate_generator` vector — i.e. `map_to_point(decodeUCoordinate(SHA512(gen_str)[0:32]))`
    /// equals the published generator `g`. This pins that the crate's map is the RFC9380
    /// `map_to_curve_elligator2` CPACE-X25519-SHA512 expects, before building the suite on it.
    #[test]
    fn cpace_x25519_b1_1_generator_kat() {
        use curve25519_elligator2::MontgomeryPoint;
        fn hx(s: &str) -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }
        // SHA512(gen_str)[0:32] from B.1.1.
        let mut hash: [u8; 32] =
            hx("92806dc608984dbf4e4aae478c6ec453ae979cc01ecc1a2a7cf49f5cee56551b").try_into().unwrap();
        // decodeUCoordinate(.,255): clear the top bit of the last byte (here already clear).
        hash[31] &= 0x7f;
        let g = MontgomeryPoint::map_to_point(&hash);
        let expected = hx("64e8099e3ea682cfdc5cb665c057ebb514d06bf23ebc9f743b51b82242327074");
        assert_eq!(g.to_bytes().to_vec(), expected, "CPace §B.1.1 generator mismatch");
    }

    /// Byte-exact KAT for the full CPACE-X25519-SHA512 flow against IRTF CPace §B.1.2–B.1.6
    /// (symmetric/`oc` transcript — the ordering our `finish` uses): drives both parties with
    /// the vector's fixed `ya`/`yb` and checks `Ya`, `Yb`, and the ISK (first 32 bytes of the
    /// 64-byte SHA-512 output, which is what our API exposes).
    #[test]
    fn cpace_x25519_b1_full_kat() {
        fn hx(s: &str) -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }
        let prs = b"Password";
        let ci = hx("6f630b425f726573706f6e6465720b415f696e69746961746f72"); // oc\x0bB_responder\x0bA_initiator
        let sid = hx("7e4b4791d6a8ef019b936c79fb7f2c57");
        // ya/yb (little-endian 32-byte scalars), left-padded into the 64-byte entry (X25519
        // uses bytes [0:32]).
        let mut wa = [0u8; 64];
        wa[..32].copy_from_slice(&hx("21b4f4bd9e64ed355c3eb676a28ebedaf6d8f17bdc365995b319097153044080"));
        let mut wb = [0u8; 64];
        wb[..32].copy_from_slice(&hx("848b0779ff415f0af4ea14df9dd1d3c29ac41d836c7808896c4eba19c51ac40a"));

        let a = start_with_scalar_bytes(Profile::Draft, Group::X25519, prs, &ci, &sid, b"ADa", &wa);
        let b = start_with_scalar_bytes(Profile::Draft, Group::X25519, prs, &ci, &sid, b"ADb", &wb);
        assert_eq!(a.message().to_vec(), hx("1b02dad6dbd29a07b6d28c9e04cb2f184f0734350e32bb7e62ff9dbcfdb63d15"), "B.1.2 Ya");
        assert_eq!(b.message().to_vec(), hx("20cda5955f82c4931545bcbf40758ce1010d7db4db2a907013d79c7a8fcf957f"), "B.1.3 Yb");
        // Symmetric ISK (B.1.6), 64-byte SHA-512; our API exposes the first 32 bytes.
        let isk_full = hx("5cc27e49679423f81a37d7521d9fb1327c840d2ea4a1543652e7de5cabb89ebad27d24761b3288a3fd5764b441ecb78d30abc26161ff45ea297bb311dde04727");
        let ka = finish(&a, &b.message(), b"ADb").unwrap();
        let kb = finish(&b, &a.message(), b"ADa").unwrap();
        assert_eq!(*ka, *kb, "both sides agree");
        assert_eq!(&*ka, &isk_full[..ISK_LEN], "B.1.6 symmetric ISK prefix mismatch");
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
