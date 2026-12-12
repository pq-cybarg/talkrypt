//! OQUAKE+ ideal-cipher EKE over the Kemeleon encoding (EXPERIMENTAL).
//!
//! Increment 2 of the PQ-PAKE channel-password mode (plan 0008, Onyx L-1 true fix).
//! A PAKE from a KEM (OCAKE/OQUAKE+) "password-encrypts" the KEM encapsulation key so
//! that the transcript carries nothing an offline guesser can test: with the right
//! password you recover a valid key, with a wrong one you recover uniform garbage that
//! is indistinguishable from a real encoding. This requires (a) a near-uniform encoding
//! of the key (Kemeleon — see [`crate::kemeleon`]) and (b) an ideal cipher over it.
//! draft-vos-cfrg-pqpake realises (b) with a **2-round Feistel network** whose round
//! pads are produced by a KDF (modeled as a random oracle).
//!
//! This module implements that Feistel EKE over the 1596-byte Kemeleon-encoded
//! ML-KEM-1024 encapsulation key, split into the halves the draft names: `ut` (the
//! 1564-byte encoded coefficient part) and `rho` (the 32-byte seed). The round pads
//! come from the project-standard keyed KDF ([`crate::kdf::mac_kdf`] = KMAC256, or
//! HKDF-SHA384 under `cnsa-sha2`), keyed by the password-derived key `prk`.
//!
//! ```text
//!   mask:   ut' = ut  XOR KDF(prk, rho, L_UT)
//!           rho'= rho XOR KDF(prk, ut', L_RHO)        # Feistel: rho masked under ut'
//!   unmask: rho = rho'XOR KDF(prk, ut', L_RHO)
//!           ut  = ut' XOR KDF(prk, rho, L_UT)
//! ```
//!
//! Security rests on `prk` secrecy and the KDF being a good PRF/RO, and on the input
//! being the uniform Kemeleon encoding (a non-uniform input would let an attacker
//! distinguish). Reversible for any `prk` (a wrong `prk` yields a different, still
//! uniform-looking, encoding — which is exactly the PAKE property: not offline-testable).
//!
//! EXPERIMENTAL / not externally audited. `prk` is the password-derived key; the KSF
//! and the full OQUAKE+ message flow that consume this are later increments. The round
//! pads and `prk` are secret and live only for the call.

use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::kdf::mac_kdf;
use crate::kemeleon::{EK_ENC_LEN, POLY_ENC_LEN};

/// Length of the `ut` half (the Kemeleon-encoded coefficient part): k·391 = 1564.
const UT_LEN: usize = 4 * POLY_ENC_LEN; // 1564
/// Length of the `rho` half (the ML-KEM seed), appended unchanged by Kemeleon EncodeEk.
const RHO_LEN: usize = EK_ENC_LEN - UT_LEN; // 32

const L_UT: &[u8] = b"talkrypt-oquake-eke-ut-v1";
const L_RHO: &[u8] = b"talkrypt-oquake-eke-rho-v1";

fn xor_into(dst: &mut [u8], pad: &[u8]) {
    for (d, p) in dst.iter_mut().zip(pad.iter()) {
        *d ^= *p;
    }
}

/// Password-encrypt (EKE) a Kemeleon-encoded ML-KEM-1024 encapsulation key under the
/// password-derived key `prk`. Input and output are both [`EK_ENC_LEN`] (1596) bytes.
/// Without `prk`, the output is indistinguishable from a fresh Kemeleon encoding, so a
/// passive observer learns nothing testable about the password (the PAKE property).
pub fn eke_mask(prk: &[u8], encoded_ek: &[u8]) -> Result<[u8; EK_ENC_LEN]> {
    if encoded_ek.len() != EK_ENC_LEN {
        return Err(CryptoError::Malformed("oquake: bad encoded ek length"));
    }
    let mut out = [0u8; EK_ENC_LEN];
    out.copy_from_slice(encoded_ek);
    let (ut, rho) = out.split_at_mut(UT_LEN);

    // Round 1: ut' = ut XOR KDF(prk, rho, L_UT).
    let mut pad_ut = Zeroizing::new([0u8; UT_LEN]);
    mac_kdf(prk, rho, L_UT, pad_ut.as_mut_slice());
    xor_into(ut, pad_ut.as_slice());

    // Round 2: rho' = rho XOR KDF(prk, ut', L_RHO)  (rho masked under the masked ut).
    let mut pad_rho = Zeroizing::new([0u8; RHO_LEN]);
    mac_kdf(prk, ut, L_RHO, pad_rho.as_mut_slice());
    xor_into(rho, pad_rho.as_slice());

    Ok(out)
}

/// Inverse of [`eke_mask`]: recover the Kemeleon-encoded encapsulation key from a
/// password-encrypted blob under `prk`. With the correct `prk` this yields the original
/// encoding (decodable to a valid ML-KEM key); with a wrong `prk` it yields a different
/// uniform-looking encoding — not distinguishable offline.
pub fn eke_unmask(prk: &[u8], masked: &[u8]) -> Result<[u8; EK_ENC_LEN]> {
    if masked.len() != EK_ENC_LEN {
        return Err(CryptoError::Malformed("oquake: bad masked ek length"));
    }
    let mut out = [0u8; EK_ENC_LEN];
    out.copy_from_slice(masked);
    let (ut, rho) = out.split_at_mut(UT_LEN);

    // Undo round 2 first: rho = rho' XOR KDF(prk, ut', L_RHO).
    let mut pad_rho = Zeroizing::new([0u8; RHO_LEN]);
    mac_kdf(prk, ut, L_RHO, pad_rho.as_mut_slice());
    xor_into(rho, pad_rho.as_slice());

    // Undo round 1: ut = ut' XOR KDF(prk, rho, L_UT).
    let mut pad_ut = Zeroizing::new([0u8; UT_LEN]);
    mac_kdf(prk, rho, L_UT, pad_ut.as_mut_slice());
    xor_into(ut, pad_ut.as_slice());

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kemeleon::{decode_ek, encode_ek};
    use ml_kem::{EncodedSizeUser, KemCore, MlKem1024};

    fn sample_encoded_ek() -> [u8; EK_ENC_LEN] {
        let mut rng = rand::rngs::OsRng;
        let (_dk, ek) = MlKem1024::generate(&mut rng);
        encode_ek(ek.as_bytes().as_slice()).unwrap()
    }

    #[test]
    fn eke_roundtrips_with_correct_prk() {
        let prk = b"password-derived-key-32-bytes!!!";
        let enc = sample_encoded_ek();
        let masked = eke_mask(prk, &enc).unwrap();
        assert_ne!(masked, enc, "masking must change the encoding");
        let back = eke_unmask(prk, &masked).unwrap();
        assert_eq!(back, enc, "unmask(mask(x)) must be identity under the same prk");
        // And the recovered encoding still decodes to a valid ML-KEM key.
        let std = decode_ek(&back).unwrap();
        let enc2 =
            ml_kem::Encoded::<<MlKem1024 as KemCore>::EncapsulationKey>::try_from(std.as_slice())
                .expect("valid ML-KEM ek");
        let _ = <MlKem1024 as KemCore>::EncapsulationKey::from_bytes(&enc2);
    }

    #[test]
    fn wrong_prk_does_not_recover_the_key() {
        let enc = sample_encoded_ek();
        let masked = eke_mask(b"the-real-password-key-000000000!", &enc).unwrap();
        // An attacker unmasking under a WRONG prk gets a different encoding — the PAKE
        // property: a wrong guess is not detectable as wrong from the unmasked bytes.
        let wrong = eke_unmask(b"a-wrong-password-guess-key-00000!", &masked).unwrap();
        assert_ne!(wrong, enc, "a wrong prk must not recover the real encoding");
    }

    #[test]
    fn mask_is_deterministic_under_fixed_prk() {
        let prk = b"fixed-prk-for-determinism-check!";
        let enc = sample_encoded_ek();
        assert_eq!(eke_mask(prk, &enc).unwrap(), eke_mask(prk, &enc).unwrap());
    }

    #[test]
    fn rejects_wrong_lengths() {
        assert!(eke_mask(b"k", &[0u8; 10]).is_err());
        assert!(eke_unmask(b"k", &[0u8; 10]).is_err());
    }
}
