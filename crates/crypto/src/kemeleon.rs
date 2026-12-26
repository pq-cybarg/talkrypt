//! Kemeleon uniform encoding of ML-KEM-1024 encapsulation keys (EXPERIMENTAL).
//!
//! Part of the OQUAKE+ PQ-PAKE channel-password mode (Onyx L-1 true fix, plan 0008).
//! An ML-KEM public key is a vector of coefficients mod `q = 3329` plus a 32-byte seed
//! `rho`; its standard byte form is NOT uniform, so an EKE/ideal-cipher step over it
//! would leak (an attacker tests password guesses by checking for a well-formed key).
//! Kemeleon encodes the coefficient vector into a (near-)uniform byte string so the
//! password-encryption step reveals nothing testable offline.
//!
//! Spec (locked in docs/plans/0008-pq-pake.md, from draft-irtf-cfrg-kemeleon +
//! draft-vos-cfrg-pqpake): `q=3329, n=256, k=4, b=ceil(n*log2 q)=2996`, OQUAKE+
//! statistical-distance parameter `t=132` → per-polynomial target `2^(b+t)=2^3128`
//! (391 bytes), `Npk = k*391 + 32 = 1596`. Only the encapsulation key is encoded;
//! ciphertexts are not (they stay the standard 1568 bytes for ML-KEM-1024).
//!
//! `VectorEncode(a)`:  `r = Σ a[i]·q^(i-1)` (a[0] least significant); `m ← uniform
//! [0, ⌊(2^(b+t)-r)/q^n⌋]`; `r += m·q^n`; output `r` as 391 LE bytes.
//! `VectorDecode(r)`:  `r %= q^n`; `a[i] = (r mod q)`, `r /= q`.
//!
//! EXPERIMENTAL / not externally audited. The hiding randomness `m` MUST stay secret
//! (it is drawn from the health-gated secure RNG). This module is the first increment;
//! the ideal-cipher EKE and OQUAKE+ flow build on it. See the plan for the FV gate.

use crypto_bigint::{NonZero, Uint};

use crate::error::{CryptoError, Result};
use crate::rng::fill_secure;

/// ML-KEM field modulus.
const Q: u32 = 3329;
/// Coefficients per polynomial.
const N: usize = 256;
/// Polynomials in an ML-KEM-1024 key (k).
const K: usize = 4;
/// OQUAKE+ statistical-distance parameter (bits). Larger than Kemeleon's own t=76 for
/// a tighter 2^-132 distance, per draft-vos-cfrg-pqpake.
const T: usize = 132;
/// b = ceil(n*log2 q) = ceil(256 * log2 3329) = 2996.
const B: usize = 2996;
/// Target bit length per polynomial, 2^(b+t). Must be a byte multiple: 2996+132=3128.
const TARGET_BITS: usize = B + T; // 3128
/// Encoded bytes per polynomial: 3128/8 = 391.
pub const POLY_ENC_LEN: usize = TARGET_BITS / 8; // 391
/// Standard ML-KEM-1024 `byteEncode_12` bytes per polynomial: 256*12/8 = 384.
const POLY_STD_LEN: usize = N * 12 / 8; // 384
/// Seed (rho) length appended unchanged.
const RHO_LEN: usize = 32;
/// Standard ML-KEM-1024 encapsulation-key length (`as_bytes()`).
pub const EK_STD_LEN: usize = K * POLY_STD_LEN + RHO_LEN; // 1568
/// Kemeleon-encoded encapsulation-key length.
pub const EK_ENC_LEN: usize = K * POLY_ENC_LEN + RHO_LEN; // 1596

// Big-integer width: must hold values < 2^3128 with headroom for intermediate
// products (r*q during Horner stays < q^256 < 2^3029). 50 limbs = 3200 bits.
type Big = Uint<50>;
const BIG_BYTES: usize = 50 * 8; // 400

fn big_from_u32(x: u32) -> Big {
    Big::from_u64(x as u64)
}

/// `q^N` as a big integer (the modulus that strips the hiding term on decode).
fn q_pow_n() -> Big {
    let q = big_from_u32(Q);
    let mut acc = Big::ONE;
    for _ in 0..N {
        acc = acc.wrapping_mul(&q);
    }
    acc
}

/// `2^(b+t)` as a big integer (the per-polynomial uniform target bound).
fn target() -> Big {
    // TARGET_BITS (3128) < Big width (3200), so the shift is in range.
    Big::ONE
        .overflowing_shl_vartime(TARGET_BITS as u32)
        .expect("2^(b+t) fits in the big-integer width")
}

// ---- 12-bit coefficient (un)packing of the standard ML-KEM byteEncode_12 form ----

/// Unpack 384 bytes (`byteEncode_12`) into 256 coefficients in [0, q). Two coefficients
/// occupy three bytes, little-endian: `c0 = b0 | (b1&0x0f)<<8`, `c1 = (b1>>4) | b2<<4`.
fn unpack_poly(bytes: &[u8]) -> Result<[u16; N]> {
    if bytes.len() != POLY_STD_LEN {
        return Err(CryptoError::Malformed("kemeleon: bad poly length"));
    }
    let mut out = [0u16; N];
    for i in 0..(N / 2) {
        let b0 = bytes[3 * i] as u16;
        let b1 = bytes[3 * i + 1] as u16;
        let b2 = bytes[3 * i + 2] as u16;
        let c0 = b0 | ((b1 & 0x0f) << 8);
        let c1 = (b1 >> 4) | (b2 << 4);
        // A well-formed ML-KEM key has every coefficient < q; reject otherwise so a
        // decode round-trip is exact and VectorEncode's digit assumption holds.
        if c0 >= Q as u16 || c1 >= Q as u16 {
            return Err(CryptoError::Malformed("kemeleon: coefficient >= q"));
        }
        out[2 * i] = c0;
        out[2 * i + 1] = c1;
    }
    Ok(out)
}

/// Repack 256 coefficients into 384 bytes (`byteEncode_12`), the inverse of
/// [`unpack_poly`].
fn pack_poly(coeffs: &[u16; N]) -> [u8; POLY_STD_LEN] {
    let mut out = [0u8; POLY_STD_LEN];
    for i in 0..(N / 2) {
        let c0 = coeffs[2 * i];
        let c1 = coeffs[2 * i + 1];
        out[3 * i] = (c0 & 0xff) as u8;
        out[3 * i + 1] = (((c0 >> 8) & 0x0f) as u8) | (((c1 & 0x0f) as u8) << 4);
        out[3 * i + 2] = ((c1 >> 4) & 0xff) as u8;
    }
    out
}

// ---- VectorEncode / VectorDecode ----

/// Sample a secret `m` uniform in `[0, max_inclusive]` using the health-gated RNG.
/// `max_inclusive` is ~100 bits, so reducing a full-width (3200-bit) secure draw mod
/// `(max_inclusive + 1)` has bias < 2^-3000 — negligible. `m` is the encoding's hiding
/// randomness and must stay secret; the draw never leaves this function.
fn sample_m(max_inclusive: &Big) -> Big {
    let modulus = max_inclusive.wrapping_add(&Big::ONE); // max_m + 1 >= 1
    let nz = NonZero::new(modulus).expect("max_m + 1 is non-zero");
    let mut buf = [0u8; BIG_BYTES];
    fill_secure(&mut buf);
    let draw = Big::from_le_slice(&buf);
    draw.rem(&nz)
}

/// `VectorEncode`: 256 coefficients → 391 uniform little-endian bytes. Samples the secret
/// hiding term `m` from the health-gated RNG.
fn vector_encode(coeffs: &[u16; N]) -> [u8; POLY_ENC_LEN] {
    let (base, max_m) = vector_encode_base(coeffs);
    vector_encode_finish(base, &sample_m(&max_m))
}

/// The deterministic part of `VectorEncode`: Horner-fold the coefficients into the base
/// integer `r` and return `(r, max_m)` where `max_m = floor((2^(b+t) - r) / q^n)` bounds the
/// hiding term.
fn vector_encode_base(coeffs: &[u16; N]) -> (Big, Big) {
    let q = big_from_u32(Q);
    let mut r = Big::ZERO;
    for &c in coeffs.iter().rev() {
        r = r.wrapping_mul(&q).wrapping_add(&big_from_u32(c as u32));
    }
    let qn = q_pow_n();
    let span = target().wrapping_sub(&r); // 2^(b+t) - r  (r < 2^(b+t), no underflow)
    let max_m = span.div_rem(&NonZero::new(qn).expect("q^n != 0")).0;
    (r, max_m)
}

/// Add the hiding term and serialize: `r += m * q^n`, little-endian to `POLY_ENC_LEN`.
fn vector_encode_finish(mut r: Big, m: &Big) -> [u8; POLY_ENC_LEN] {
    r = r.wrapping_add(&m.wrapping_mul(&q_pow_n()));
    let le = r.to_le_bytes();
    let mut out = [0u8; POLY_ENC_LEN];
    out.copy_from_slice(&le[..POLY_ENC_LEN]);
    out
}

/// Test-only (KAT): encode with the EXACT hiding terms `ms[i]` per polynomial, so a
/// draft Appendix-E `kemeleon_m` vector can be reproduced byte-for-byte. `ms` are decimal
/// strings (as the draft prints them). Not for production — production samples `m`.
#[cfg(test)]
pub(crate) fn encode_ek_with_ms(ek_std: &[u8], ms: &[&str; K]) -> Result<[u8; EK_ENC_LEN]> {
    if ek_std.len() != EK_STD_LEN {
        return Err(CryptoError::Malformed("kemeleon: bad ek length"));
    }
    let mut out = [0u8; EK_ENC_LEN];
    for i in 0..K {
        let poly = &ek_std[i * POLY_STD_LEN..(i + 1) * POLY_STD_LEN];
        let coeffs = unpack_poly(poly)?;
        let (base, _max_m) = vector_encode_base(&coeffs);
        let enc = vector_encode_finish(base, &big_from_decimal(ms[i]));
        out[i * POLY_ENC_LEN..(i + 1) * POLY_ENC_LEN].copy_from_slice(&enc);
    }
    out[K * POLY_ENC_LEN..].copy_from_slice(&ek_std[K * POLY_STD_LEN..]);
    Ok(out)
}

/// Parse a decimal string into a `Big` (test helper for the `kemeleon_m` vectors).
#[cfg(test)]
fn big_from_decimal(s: &str) -> Big {
    let ten = big_from_u32(10);
    let mut acc = Big::ZERO;
    for ch in s.bytes() {
        debug_assert!(ch.is_ascii_digit());
        acc = acc.wrapping_mul(&ten).wrapping_add(&big_from_u32((ch - b'0') as u32));
    }
    acc
}

/// `VectorDecode`: 391 bytes → 256 coefficients in [0, q).
fn vector_decode(bytes: &[u8]) -> Result<[u16; N]> {
    if bytes.len() != POLY_ENC_LEN {
        return Err(CryptoError::Malformed("kemeleon: bad encoded poly length"));
    }
    let mut buf = [0u8; BIG_BYTES];
    buf[..POLY_ENC_LEN].copy_from_slice(bytes);
    let mut r = Big::from_le_slice(&buf);
    // Strip the hiding term: r mod q^n.
    let qn = NonZero::new(q_pow_n()).expect("q^n != 0");
    r = r.rem(&qn);
    let q = NonZero::new(big_from_u32(Q)).expect("q != 0");
    let mut out = [0u16; N];
    for coeff in out.iter_mut() {
        let (quot, rem) = r.div_rem(&q);
        // rem < q < 2^16, so the low limb (truncated to u16) is the coefficient.
        *coeff = rem.as_words()[0] as u16;
        r = quot;
    }
    Ok(out)
}

// ---- EncodeEk / DecodeEk ----

/// Kemeleon-encode a standard ML-KEM-1024 encapsulation key (`as_bytes()`, 1568 bytes)
/// into its uniform form (1596 bytes): each of the k polynomials is `VectorEncode`d and
/// the 32-byte `rho` seed is appended unchanged.
pub fn encode_ek(ek_std: &[u8]) -> Result<[u8; EK_ENC_LEN]> {
    if ek_std.len() != EK_STD_LEN {
        return Err(CryptoError::Malformed("kemeleon: bad ek length"));
    }
    let mut out = [0u8; EK_ENC_LEN];
    for i in 0..K {
        let poly = &ek_std[i * POLY_STD_LEN..(i + 1) * POLY_STD_LEN];
        let coeffs = unpack_poly(poly)?;
        let enc = vector_encode(&coeffs);
        out[i * POLY_ENC_LEN..(i + 1) * POLY_ENC_LEN].copy_from_slice(&enc);
    }
    // rho (last 32 bytes of the standard ek) appended unchanged.
    out[K * POLY_ENC_LEN..].copy_from_slice(&ek_std[K * POLY_STD_LEN..]);
    Ok(out)
}

/// Decode a Kemeleon-encoded encapsulation key (1596 bytes) back to the standard
/// ML-KEM-1024 form (1568 bytes). Inverse of [`encode_ek`].
pub fn decode_ek(ek_enc: &[u8]) -> Result<[u8; EK_STD_LEN]> {
    if ek_enc.len() != EK_ENC_LEN {
        return Err(CryptoError::Malformed("kemeleon: bad encoded ek length"));
    }
    let mut out = [0u8; EK_STD_LEN];
    for i in 0..K {
        let block = &ek_enc[i * POLY_ENC_LEN..(i + 1) * POLY_ENC_LEN];
        let coeffs = vector_decode(block)?;
        let poly = pack_poly(&coeffs);
        out[i * POLY_STD_LEN..(i + 1) * POLY_STD_LEN].copy_from_slice(&poly);
    }
    out[K * POLY_STD_LEN..].copy_from_slice(&ek_enc[K * POLY_ENC_LEN..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::{EncodedSizeUser, KemCore, MlKem1024};

    fn sample_ek() -> Vec<u8> {
        let mut rng = rand::rngs::OsRng;
        let (_dk, ek) = MlKem1024::generate(&mut rng);
        ek.as_bytes().as_slice().to_vec()
    }

    #[test]
    fn sizes_match_spec() {
        assert_eq!(POLY_ENC_LEN, 391);
        assert_eq!(EK_STD_LEN, 1568);
        assert_eq!(EK_ENC_LEN, 1596);
    }

    #[test]
    fn poly_pack_unpack_roundtrips() {
        // A real ek's first polynomial has valid (<q) coefficients.
        let ek = sample_ek();
        let coeffs = unpack_poly(&ek[..POLY_STD_LEN]).unwrap();
        assert_eq!(&pack_poly(&coeffs)[..], &ek[..POLY_STD_LEN]);
    }

    #[test]
    fn encode_decode_roundtrips_real_keys() {
        for _ in 0..8 {
            let ek = sample_ek();
            let enc = encode_ek(&ek).unwrap();
            assert_eq!(enc.len(), EK_ENC_LEN);
            let dec = decode_ek(&enc).unwrap();
            assert_eq!(dec.as_slice(), ek.as_slice(), "encode->decode must round-trip");
            // The decoded key must still decapsulate (i.e. is a valid ML-KEM ek).
            let enc2 = ml_kem::Encoded::<<MlKem1024 as KemCore>::EncapsulationKey>::try_from(
                dec.as_slice(),
            )
            .expect("decoded ek is a valid ML-KEM encoding");
            let _ek = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(&enc2);
        }
    }

    #[test]
    fn encoding_is_randomized_but_decodes_equal() {
        // Two encodings of the same key differ (the hiding m is random) yet both decode
        // back to the same standard key.
        let ek = sample_ek();
        let a = encode_ek(&ek).unwrap();
        let b = encode_ek(&ek).unwrap();
        assert_ne!(a, b, "encoding must be randomized by the hiding term m");
        assert_eq!(decode_ek(&a).unwrap(), decode_ek(&b).unwrap());
    }

    #[test]
    fn high_bytes_look_uniform() {
        // Weak smoke test for uniformity of the top encoded byte of poly 0 across many
        // encodings: the standard form's top byte is far from uniform; Kemeleon's should
        // spread. Checks the max bucket isn't wildly dominant (not a formal test).
        let ek = sample_ek();
        let mut buckets = [0u32; 256];
        let iters = 512;
        for _ in 0..iters {
            let enc = encode_ek(&ek).unwrap();
            buckets[enc[POLY_ENC_LEN - 1] as usize] += 1;
        }
        let max = *buckets.iter().max().unwrap();
        assert!(max < iters / 4, "top encoded byte looks non-uniform (max bucket {max})");
    }

    /// QROM-assumption test (fv-gap O-a; docs/formal/oquake-uc-proof.md assumption (A)).
    ///
    /// The post-quantum security of OQUAKE+ in the QROM reduces to a STATISTICAL property:
    /// the Kemeleon encoding of an ML-KEM public key is within statistical distance
    /// <= 2^-128 of uniform (draft-vos-cfrg-pqpake App. A.2). Statistical distance is
    /// information-theoretic — it bounds EVERY distinguisher, quantum access to the random
    /// oracle included — so unlike a computational property it is directly, honestly
    /// TESTABLE on classical hardware: a measurable bias here is a bias against a quantum
    /// adversary too. We encode many FRESH random ML-KEM-1024 keys and check the aggregate
    /// byte-mean (~127.5) and one-bit fraction (~0.5) of the encodings. Tolerances are set
    /// ~20-60 sigma loose (so no flakiness) yet still reject the standard ML-KEM encoding,
    /// whose bytes are visibly non-uniform — which is exactly what Kemeleon exists to fix.
    #[test]
    fn encoding_statistically_near_uniform_qrom_assumption() {
        let n_keys = 200usize;
        let mut ones: u64 = 0;
        let mut bits: u64 = 0;
        let mut byte_sum: u64 = 0;
        let mut bytes: u64 = 0;
        for _ in 0..n_keys {
            let ek = sample_ek(); // a fresh random ML-KEM-1024 key each iteration
            let enc = encode_ek(&ek).unwrap();
            for &b in enc.iter() {
                ones += b.count_ones() as u64;
                bits += 8;
                byte_sum += b as u64;
                bytes += 1;
            }
        }
        let p1 = ones as f64 / bits as f64;
        let mean = byte_sum as f64 / bytes as f64;
        // Over ~2.5M bits the one-fraction std is ~3e-4; 0.02 is ~64 sigma.
        assert!(
            (p1 - 0.5).abs() < 0.02,
            "Kemeleon encoding bit-balance {p1} deviates from uniform 0.5 (QROM assumption (A) at risk)"
        );
        // Over ~3.2e5 bytes the byte-mean std is ~0.13; 3.0 is ~23 sigma. The STANDARD
        // ML-KEM encoding's byte-mean is far from 127.5, so this rejects a regression that
        // accidentally shipped the un-encoded key.
        assert!(
            (mean - 127.5).abs() < 3.0,
            "Kemeleon encoding byte-mean {mean} deviates from uniform 127.5 (QROM assumption (A) at risk)"
        );
    }
}
