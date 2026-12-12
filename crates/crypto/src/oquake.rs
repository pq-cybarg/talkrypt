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

use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem1024};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::kdf::mac_kdf;
use crate::kemeleon::{decode_ek, encode_ek, EK_ENC_LEN, POLY_ENC_LEN};

type KemEk = <MlKem1024 as KemCore>::EncapsulationKey;
type KemDk = <MlKem1024 as KemCore>::DecapsulationKey;

/// ML-KEM-1024 ciphertext length.
const CT_LEN: usize = 1568;
/// Derived session-key length.
pub const SK_LEN: usize = 32;
/// Key-confirmation tag length.
const CONFIRM_LEN: usize = 48;
/// `server_respond` output = ciphertext ‖ server confirmation tag.
pub const MSG2_LEN: usize = CT_LEN + CONFIRM_LEN;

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

// ===================================================================================
// OQUAKE+ 3-message symmetric PAKE (OCAKE-style), increment 3.
//
//   client_init(prk)                 -> (ClientState, msg1 = EKE-masked Kemeleon ek)
//   server_respond(prk, msg1, ctx)   -> (ServerPending, msg2 = ct ‖ server_confirm)
//   client_finalize(state, msg2,ctx) -> (sk, msg3 = client_confirm)   [verifies server]
//   server_verify(pending, msg3)     -> sk                             [verifies client]
//
// Both sides derive the same session key SK = KDF(kem_ss, transcript) IFF they share the
// password (via `prk`); a mismatch yields different KEM shared secrets and the key
// confirmation fails. No value is offline-testable: msg1 is the EKE-masked (uniform)
// key, msg2's ct is a KEM ciphertext to the server-recovered key, and the confirmation
// tags are keyed by SK (which needs the live KEM secret). The caller supplies `prk` from
// a memory-hard KSF over the password (increment 4 / the descriptor).
// ===================================================================================

const TX_CTX: &[u8] = b"talkrypt-oquake-transcript-v1";
const SK_LABEL: &[u8] = b"talkrypt-oquake-sk-v1";
const CONFIRM_SERVER: &[u8] = b"talkrypt-oquake-confirm-server-v1";
const CONFIRM_CLIENT: &[u8] = b"talkrypt-oquake-confirm-client-v1";

/// Copy an ML-KEM shared secret (a 32-byte `Array`) into a zeroizing `[u8; 32]`.
fn ss_to_32(ss: &[u8]) -> Zeroizing<[u8; SK_LEN]> {
    let mut out = Zeroizing::new([0u8; SK_LEN]);
    out.copy_from_slice(&ss[..SK_LEN]);
    out
}

/// Transcript binding: a hash over the context and both wire messages' key material.
fn transcript(ctx: &[u8], masked_ek: &[u8], ct: &[u8]) -> [u8; 48] {
    crate::hash::fingerprint::<48>(&[TX_CTX, ctx, masked_ek, ct])
}

/// SK = KDF(kem_ss, transcript).
fn derive_sk(kem_ss: &[u8], tx: &[u8; 48]) -> Zeroizing<[u8; SK_LEN]> {
    let mut sk = Zeroizing::new([0u8; SK_LEN]);
    mac_kdf(kem_ss, tx, SK_LABEL, sk.as_mut_slice());
    sk
}

/// A directional key-confirmation tag keyed by SK over the transcript.
fn confirm_tag(sk: &[u8; SK_LEN], tx: &[u8; 48], dir: &[u8]) -> [u8; CONFIRM_LEN] {
    let mut out = [0u8; CONFIRM_LEN];
    mac_kdf(sk, tx, dir, &mut out);
    out
}

/// Client state carried between `client_init` and `client_finalize`.
pub struct OquakeClient {
    dk: KemDk,
    masked_ek: [u8; EK_ENC_LEN],
}

/// Server state carried between `server_respond` and `server_verify`.
pub struct OquakeServerPending {
    sk: Zeroizing<[u8; SK_LEN]>,
    expected_client_confirm: [u8; CONFIRM_LEN],
}

/// Client step 1: generate an ephemeral ML-KEM-1024 keypair, Kemeleon-encode its public
/// key, and EKE-mask it under `prk`. Returns the client state (holding the secret key)
/// and `msg1` (the masked encoding, [`EK_ENC_LEN`] bytes) to send to the server.
pub fn client_init(prk: &[u8]) -> Result<(OquakeClient, Vec<u8>)> {
    let (dk, ek) = MlKem1024::generate(&mut crate::rng::SecureRng::new());
    let enc = encode_ek(ek.as_bytes().as_slice())?;
    let masked = eke_mask(prk, &enc)?;
    Ok((
        OquakeClient {
            dk,
            masked_ek: masked,
        },
        masked.to_vec(),
    ))
}

/// Server step: EKE-unmask `msg1` under `prk`, recover an ML-KEM key, encapsulate to it,
/// derive SK, and emit `msg2` (ciphertext ‖ server confirmation). `ctx` binds the PAKE to
/// a session/channel identifier the two sides agree on out of band. Returns the server's
/// pending state (SK + the expected client confirmation) and `msg2`.
pub fn server_respond(prk: &[u8], msg1: &[u8], ctx: &[u8]) -> Result<(OquakeServerPending, Vec<u8>)> {
    if msg1.len() != EK_ENC_LEN {
        return Err(CryptoError::Malformed("oquake: bad msg1 length"));
    }
    let enc = eke_unmask(prk, msg1)?;
    let ek_std = decode_ek(&enc)?;
    let encoded = Encoded::<KemEk>::try_from(ek_std.as_slice())
        .map_err(|_| CryptoError::Malformed("oquake: recovered ek length"))?;
    let ek = KemEk::from_bytes(&encoded);
    let (ct, ss) = ek
        .encapsulate(&mut crate::rng::SecureRng::new())
        .map_err(|_| CryptoError::Malformed("oquake: encapsulation failed"))?;
    let ct_bytes = ct.as_slice().to_vec();
    let ss = ss_to_32(ss.as_slice());

    let tx = transcript(ctx, msg1, &ct_bytes);
    let sk = derive_sk(ss.as_slice(), &tx);
    let server_confirm = confirm_tag(&sk, &tx, CONFIRM_SERVER);
    let expected_client_confirm = confirm_tag(&sk, &tx, CONFIRM_CLIENT);

    let mut msg2 = ct_bytes;
    msg2.extend_from_slice(&server_confirm);
    Ok((
        OquakeServerPending {
            sk,
            expected_client_confirm,
        },
        msg2,
    ))
}

/// Client step 2: decapsulate the server's ciphertext, derive SK, VERIFY the server's
/// confirmation (fails closed on a password mismatch), and emit `msg3` (the client
/// confirmation). Returns the shared session key and `msg3`.
pub fn client_finalize(state: &OquakeClient, msg2: &[u8], ctx: &[u8]) -> Result<([u8; SK_LEN], Vec<u8>)> {
    if msg2.len() != MSG2_LEN {
        return Err(CryptoError::Malformed("oquake: bad msg2 length"));
    }
    let (ct_bytes, server_confirm) = msg2.split_at(CT_LEN);
    let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct_bytes)
        .map_err(|_| CryptoError::Malformed("oquake: ciphertext length"))?;
    let ss = state
        .dk
        .decapsulate(&ct)
        .map_err(|_| CryptoError::Malformed("oquake: decapsulation failed"))?;
    let ss = ss_to_32(ss.as_slice());

    let tx = transcript(ctx, &state.masked_ek, ct_bytes);
    let sk = derive_sk(ss.as_slice(), &tx);

    // Key confirmation: a password mismatch yields a different SK here, so the server's
    // tag will not verify — the PAKE fails closed, revealing nothing offline-testable.
    let expect_server = confirm_tag(&sk, &tx, CONFIRM_SERVER);
    if expect_server.ct_eq(server_confirm).unwrap_u8() != 1 {
        return Err(CryptoError::BadSignature);
    }
    let client_confirm = confirm_tag(&sk, &tx, CONFIRM_CLIENT);
    Ok((*sk, client_confirm.to_vec()))
}

/// Server step 2: verify the client's confirmation and release the shared session key.
pub fn server_verify(pending: &OquakeServerPending, msg3: &[u8]) -> Result<[u8; SK_LEN]> {
    if msg3.len() != CONFIRM_LEN
        || pending
            .expected_client_confirm
            .ct_eq(msg3)
            .unwrap_u8()
            != 1
    {
        return Err(CryptoError::BadSignature);
    }
    Ok(*pending.sk)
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

    // ---- OQUAKE+ flow (increment 3) ----

    #[test]
    fn oquake_flow_matching_password_agrees_and_confirms() {
        let prk = b"shared-password-derived-key-0001";
        let ctx = b"chan:#secret|ssid:42";
        let (client, msg1) = client_init(prk).unwrap();
        let (pending, msg2) = server_respond(prk, &msg1, ctx).unwrap();
        let (sk_c, msg3) = client_finalize(&client, &msg2, ctx).unwrap();
        let sk_s = server_verify(&pending, &msg3).unwrap();
        assert_eq!(sk_c, sk_s, "matching passwords must derive the same session key");
    }

    #[test]
    fn oquake_flow_mismatched_password_fails_closed() {
        let ctx = b"chan:#secret|ssid:42";
        let (client, msg1) = client_init(b"client-password-key-AAAAAAAAAAA1").unwrap();
        // Server holds a DIFFERENT password-derived key.
        let (pending, msg2) = server_respond(b"server-password-key-BBBBBBBBBBB2", &msg1, ctx).unwrap();
        // The client must reject the server's confirmation (different SK) — fail closed,
        // no session key, nothing offline-testable.
        assert!(
            matches!(client_finalize(&client, &msg2, ctx), Err(CryptoError::BadSignature)),
            "mismatched password must fail client confirmation"
        );
        // And a forged/empty client confirm must not satisfy the server either.
        assert!(server_verify(&pending, &[0u8; CONFIRM_LEN]).is_err());
    }

    #[test]
    fn oquake_flow_wrong_context_fails() {
        let prk = b"shared-password-derived-key-0001";
        let (client, msg1) = client_init(prk).unwrap();
        let (_pending, msg2) = server_respond(prk, &msg1, b"ctx-A").unwrap();
        // Client binds a different context -> different transcript -> confirmation fails.
        assert!(client_finalize(&client, &msg2, b"ctx-B").is_err());
    }

    #[test]
    fn oquake_flow_tampered_ciphertext_fails() {
        let prk = b"shared-password-derived-key-0001";
        let ctx = b"ctx";
        let (client, msg1) = client_init(prk).unwrap();
        let (_pending, mut msg2) = server_respond(prk, &msg1, ctx).unwrap();
        msg2[0] ^= 0x01; // flip a ciphertext byte
        assert!(client_finalize(&client, &msg2, ctx).is_err());
    }

    #[test]
    fn oquake_flow_rejects_bad_message_lengths() {
        let (client, _m1) = client_init(b"k-0000000000000000000000000000001").unwrap();
        assert!(server_respond(b"k", &[0u8; 10], b"c").is_err());
        assert!(client_finalize(&client, &[0u8; 10], b"c").is_err());
    }
}
