//! X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem) on **vetted primitives** — ML-KEM-768
//! (`ml-kem`) ⊕ X25519 (`x25519-dalek`), with X-Wing's SHA3-256 combiner. Used as the hybrid
//! password-confirmation KEM for the augmented PAKEs (draft-vos-cfrg-pqpake §9.5.1:
//! CPaceOQUAKE+ uses X-Wing), so a confirmation challenge stays hidden against both a
//! classical and a quantum attacker.
//!
//! Sizes: `Nseed = 32`, `Npk = 1216` (= ML-KEM-768 ek 1184 ‖ X25519 pk 32), `Nct = 1120`
//! (= ML-KEM-768 ct 1088 ‖ X25519 ct 32), shared secret 32. We implement the **derandomized**
//! key-gen and encaps (the draft's `GenerateKeyPairDerand`/`EncapsulateDerand`), which is what
//! draft-vos-cfrg-pqpake §4.1 requires (`DeriveKeyPair` uses the seed directly, NOT the
//! HPKE-style hashed `DeriveKeyPair`). Byte-exact to the X-Wing draft KAT (`draft_kat`).

use ml_kem::kem::Decapsulate;
use ml_kem::{EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem768};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};

type Ek768 = <MlKem768 as KemCore>::EncapsulationKey;
type Dk768 = <MlKem768 as KemCore>::DecapsulationKey;

/// X-Wing decapsulation-key seed length.
pub const NSEED: usize = 32;
/// X-Wing encapsulation-key (public key) length.
pub const NPK: usize = 1216;
/// X-Wing ciphertext length.
pub const NCT: usize = 1120;
/// Encapsulation randomness length (`eseed = m(32) ‖ ek_X(32)`).
pub const NESEED: usize = 64;

const PK_M_LEN: usize = 1184; // ML-KEM-768 encapsulation key
const CT_M_LEN: usize = 1088; // ML-KEM-768 ciphertext
/// `XWingLabel` = ASCII `\.//^\` (draft §5.3), hex `5c2e2f2f5e5c`.
const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

/// An X-Wing decapsulation key — just the 32-byte seed (the draft's `sk`); the expanded
/// components are re-derived on each decapsulation.
pub struct XWingSecret(Zeroizing<[u8; NSEED]>);

impl XWingSecret {
    /// Wrap a 32-byte X-Wing seed as a decapsulation key (the draft's `sk` IS the seed). Used
    /// by the aPAKE, which re-derives the seed from the registered verifier each time.
    pub fn from_seed(seed: &[u8; NSEED]) -> Self {
        XWingSecret(Zeroizing::new(*seed))
    }
}

struct Expanded {
    dk_m: Dk768,
    sk_x: StaticSecret,
    pk_m: Vec<u8>,
    pk_x: [u8; 32],
}

/// `expandDecapsulationKey(sk)` (draft §5.2): `SHAKE256(sk, 96)` → ML-KEM-768 keypair from
/// the first 64 bytes (`KeyGen_internal(d, z)`) and the X25519 secret from the last 32.
fn expand(sk: &[u8; NSEED]) -> Expanded {
    let mut xof = Shake256::default();
    xof.update(sk);
    let mut reader = xof.finalize_xof();
    let mut expanded = Zeroizing::new([0u8; 96]);
    reader.read(&mut *expanded);
    let d = ml_kem::B32::try_from(&expanded[0..32]).expect("32");
    let z = ml_kem::B32::try_from(&expanded[32..64]).expect("32");
    let (dk_m, ek_m) = MlKem768::generate_deterministic(&d, &z);
    let mut sk_x_bytes = Zeroizing::new([0u8; 32]);
    sk_x_bytes.copy_from_slice(&expanded[64..96]);
    let sk_x = StaticSecret::from(*sk_x_bytes);
    let pk_x = PublicKey::from(&sk_x).to_bytes();
    Expanded { dk_m, sk_x, pk_m: ek_m.as_bytes().as_slice().to_vec(), pk_x }
}

/// `Combiner(ss_M, ss_X, ct_X, pk_X)` = `SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)`.
fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_m);
    Digest::update(&mut h, ss_x);
    Digest::update(&mut h, ct_x);
    Digest::update(&mut h, pk_x);
    Digest::update(&mut h, XWING_LABEL);
    let out = h.finalize();
    let mut ss = Zeroizing::new([0u8; 32]);
    ss.copy_from_slice(&out);
    ss
}

/// `GenerateKeyPairDerand(seed)` (draft §5.2.1): returns `(pk, sk)` where `pk = pk_M ‖ pk_X`
/// (1216 bytes) and `sk` is the 32-byte seed.
pub fn generate_keypair_derand(seed: &[u8; NSEED]) -> ([u8; NPK], XWingSecret) {
    let e = expand(seed);
    let mut pk = [0u8; NPK];
    pk[0..PK_M_LEN].copy_from_slice(&e.pk_m);
    pk[PK_M_LEN..].copy_from_slice(&e.pk_x);
    (pk, XWingSecret(Zeroizing::new(*seed)))
}

/// `EncapsulateDerand(pk, eseed)` (draft §5.4.1): `eseed[0:32]` = ML-KEM-768 message,
/// `eseed[32:64]` = the X25519 ephemeral secret. Returns `(ct, shared_secret)`.
pub fn encapsulate_derand(pk: &[u8], eseed: &[u8; NESEED]) -> Result<([u8; NCT], Zeroizing<[u8; 32]>)> {
    if pk.len() != NPK {
        return Err(CryptoError::Malformed("xwing: bad pk length"));
    }
    let (pk_m, pk_x) = pk.split_at(PK_M_LEN);

    // X25519 ephemeral: ct_X = X25519(ek_X, base), ss_X = X25519(ek_X, pk_X).
    let mut ek_x_bytes = Zeroizing::new([0u8; 32]);
    ek_x_bytes.copy_from_slice(&eseed[32..64]);
    let ek_x = StaticSecret::from(*ek_x_bytes);
    let ct_x = PublicKey::from(&ek_x).to_bytes();
    let pk_x_pub = PublicKey::from(<[u8; 32]>::try_from(pk_x).expect("32"));
    let ss_x = ek_x.diffie_hellman(&pk_x_pub);

    // ML-KEM-768 encaps, derandomized with eseed[0:32].
    let encoded = Encoded::<Ek768>::try_from(pk_m)
        .map_err(|_| CryptoError::Malformed("xwing: bad ML-KEM ek"))?;
    let ek = Ek768::from_bytes(&encoded);
    let m: [u8; 32] = eseed[0..32].try_into().expect("32");
    let (ct_m, ss_m) = ek
        .encapsulate_deterministic(&m.into())
        .map_err(|_| CryptoError::Malformed("xwing: ML-KEM encaps"))?;

    let ss = combiner(ss_m.as_slice(), ss_x.as_bytes(), &ct_x, pk_x);
    let mut ct = [0u8; NCT];
    ct[0..CT_M_LEN].copy_from_slice(ct_m.as_slice());
    ct[CT_M_LEN..].copy_from_slice(&ct_x);
    Ok((ct, ss))
}

/// `Decapsulate(ct, sk)` (draft §5.5): fails closed on a bad ciphertext length or ML-KEM
/// decapsulation error.
pub fn decapsulate(ct: &[u8], sk: &XWingSecret) -> Result<Zeroizing<[u8; 32]>> {
    if ct.len() != NCT {
        return Err(CryptoError::Malformed("xwing: bad ct length"));
    }
    let e = expand(&sk.0);
    let (ct_m, ct_x) = ct.split_at(CT_M_LEN);
    let ct_m_arr = ml_kem::Ciphertext::<MlKem768>::try_from(ct_m)
        .map_err(|_| CryptoError::Malformed("xwing: ML-KEM ct"))?;
    let ss_m = e.dk_m.decapsulate(&ct_m_arr).map_err(|_| CryptoError::DecryptionFailed)?;
    let ct_x_pub = PublicKey::from(<[u8; 32]>::try_from(ct_x).expect("32"));
    let ss_x = e.sk_x.diffie_hellman(&ct_x_pub);
    Ok(combiner(ss_m.as_slice(), ss_x.as_bytes(), ct_x, &e.pk_x))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hx(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn kat() -> std::collections::HashMap<String, Vec<u8>> {
        include_str!("testdata/xwing_kat.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let (k, v) = l.split_once(' ').unwrap();
                (k.to_string(), hx(v))
            })
            .collect()
    }

    /// Byte-exact KAT against the X-Wing draft test vector: seed→pk, (pk,eseed)→(ct,ss), and
    /// decaps(ct, seed)→ss.
    #[test]
    fn draft_kat() {
        let d = kat();
        let seed: [u8; 32] = d["seed"].clone().try_into().unwrap();
        let eseed: [u8; 64] = d["eseed"].clone().try_into().unwrap();
        let (pk, sk) = generate_keypair_derand(&seed);
        assert_eq!(&pk[..], &d["pk"][..], "X-Wing pk mismatch");
        let (ct, ss) = encapsulate_derand(&pk, &eseed).unwrap();
        assert_eq!(&ct[..], &d["ct"][..], "X-Wing ct mismatch");
        assert_eq!(&ss[..], &d["ss"][..], "X-Wing ss (encaps) mismatch");
        let ss_d = decapsulate(&ct, &sk).unwrap();
        assert_eq!(&ss_d[..], &d["ss"][..], "X-Wing ss (decaps) mismatch");
    }

    /// Honest round-trip with fresh randomness (encaps ss == decaps ss); a corrupted ct does
    /// not reproduce the shared secret.
    #[test]
    fn round_trip_and_tamper() {
        let mut seed = [0u8; 32];
        crate::fill_secure(&mut seed);
        let (pk, sk) = generate_keypair_derand(&seed);
        let mut eseed = [0u8; 64];
        crate::fill_secure(&mut eseed);
        let (ct, ss) = encapsulate_derand(&pk, &eseed).unwrap();
        assert_eq!(*decapsulate(&ct, &sk).unwrap(), *ss);
        let mut bad = ct;
        bad[0] ^= 1;
        // Decaps still returns a (different) secret — X-Wing has no explicit reject; the PC
        // confirmation MAC is what rejects. Just assert it differs.
        assert_ne!(*decapsulate(&bad, &sk).unwrap(), *ss);
    }

    #[test]
    fn length_errors_are_typed() {
        let sk = XWingSecret(Zeroizing::new([0u8; 32]));
        assert!(decapsulate(&[0u8; 10], &sk).is_err());
        assert!(encapsulate_derand(&[0u8; 10], &[0u8; 64]).is_err());
    }
}
