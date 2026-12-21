//! Key-derivation helpers for the ratchet and the rest of talkrypt's native
//! crypto.
//!
//! Three domains, each with a distinct customization label so outputs are
//! cryptographically separated:
//!   * `kdf_rk` — root-key step: (new_root, chain_key) from (root, hybrid_ss)
//!   * `kdf_ck` — symmetric chain step: (next_chain_key, message_key_seed)
//!   * `kdf_mk` — message-key expansion: (aead_key, aead_nonce)
//!
//! **MAC construction.** The default (SHA-3) build uses **KMAC256** (NIST
//! SP 800-185) — the Keccak-native keyed function — rather than HMAC layered
//! over SHA-3, which is the right primitive when the hash family is Keccak.
//! Under the `cnsa-sha2` feature the family is SHA-2, where HMAC is the correct
//! construction, so it uses HKDF-HMAC-SHA384. The single [`mac_kdf`] primitive
//! abstracts both. (The RFC 9420 MLS modules deliberately keep HKDF-SHA256, as
//! that is mandated for conformance with the official MLS test vectors.)

use zeroize::{Zeroize, Zeroizing};

/// 32-byte symmetric key material (AES-256 key, chain key, root key).
pub const KEY_LEN: usize = 32;
/// 96-bit AEAD nonce.
pub const NONCE_LEN: usize = 12;

const INFO_RK: &[u8] = b"talkrypt/v1/rk";
const INFO_CK: &[u8] = b"talkrypt/v1/ck";
const INFO_MK: &[u8] = b"talkrypt/v1/mk";

/// Keyed KDF over `(key, msg)` with domain-separation `label`, filling `out`.
///
/// Default (SHA-3): **KMAC256** with `label` as the customization string.
/// `cnsa-sha2`: HKDF-HMAC-SHA384 (Extract(`key` as salt, `msg`) then
/// Expand(`label`)), which tolerates short keys.
#[cfg(not(feature = "cnsa-sha2"))]
pub fn mac_kdf(key: &[u8], msg: &[u8], label: &[u8], out: &mut [u8]) {
    use tiny_keccak::{Hasher, Kmac};
    let mut k = Kmac::v256(key, label);
    k.update(msg);
    k.finalize(out);
}

#[cfg(feature = "cnsa-sha2")]
pub fn mac_kdf(key: &[u8], msg: &[u8], label: &[u8], out: &mut [u8]) {
    use hkdf::Hkdf;
    use sha2::Sha384;
    let hk = Hkdf::<Sha384>::new(Some(key), msg);
    hk.expand(label, out).expect("hkdf expand");
}

/// Root-key ratchet step. `root` keys the KDF; `ikm` is the fresh hybrid
/// shared secret from a DH+KEM step. Returns `(new_root, chain_key)`, each in
/// [`Zeroizing`] so the caller's copies are wiped on drop (no need to remember).
pub fn kdf_rk(root: &[u8; KEY_LEN], ikm: &[u8]) -> (Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; KEY_LEN]>) {
    let mut out = [0u8; KEY_LEN * 2];
    mac_kdf(root, ikm, INFO_RK, &mut out);
    let mut new_root = Zeroizing::new([0u8; KEY_LEN]);
    let mut chain = Zeroizing::new([0u8; KEY_LEN]);
    new_root.copy_from_slice(&out[..KEY_LEN]);
    chain.copy_from_slice(&out[KEY_LEN..]);
    out.zeroize();
    (new_root, chain)
}

/// Symmetric chain-key step. Returns `(next_chain_key, message_key_seed)`, each
/// in [`Zeroizing`].
pub fn kdf_ck(chain: &[u8; KEY_LEN]) -> (Zeroizing<[u8; KEY_LEN]>, Zeroizing<[u8; KEY_LEN]>) {
    let mut next = Zeroizing::new([0u8; KEY_LEN]);
    let mut mk_seed = Zeroizing::new([0u8; KEY_LEN]);
    mac_kdf(chain, &[], &[INFO_CK, b"/next"].concat(), &mut *next);
    mac_kdf(chain, &[], &[INFO_CK, b"/mk"].concat(), &mut *mk_seed);
    (next, mk_seed)
}

/// Expand a message-key seed into an AEAD `(key, nonce)` pair. The `key` is
/// secret (returned in [`Zeroizing`]); the `nonce` is not.
pub fn kdf_mk(mk_seed: &[u8; KEY_LEN]) -> (Zeroizing<[u8; KEY_LEN]>, [u8; NONCE_LEN]) {
    let mut okm = [0u8; KEY_LEN + NONCE_LEN];
    mac_kdf(mk_seed, &[], INFO_MK, &mut okm);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    let mut nonce = [0u8; NONCE_LEN];
    key.copy_from_slice(&okm[..KEY_LEN]);
    nonce.copy_from_slice(&okm[KEY_LEN..]);
    okm.zeroize();
    (key, nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rk_is_deterministic_and_separated() {
        let root = [7u8; KEY_LEN];
        let ikm = b"shared-secret";
        let (r1, c1) = kdf_rk(&root, ikm);
        let (r2, c2) = kdf_rk(&root, ikm);
        assert_eq!(*r1, *r2);
        assert_eq!(*c1, *c2);
        // new root and chain key must differ (domain separation within output)
        assert_ne!(*r1, *c1);
        // different ikm -> different outputs
        let (r3, _) = kdf_rk(&root, b"other");
        assert_ne!(*r1, *r3);
    }

    #[test]
    fn ck_advances_and_separates_message_key() {
        let ck = [3u8; KEY_LEN];
        let (next, mk_seed) = kdf_ck(&ck);
        assert_ne!(*next, ck); // chain advanced
        assert_ne!(*next, *mk_seed); // chain output != message-key seed
                                     // deterministic
        let (next2, mk2) = kdf_ck(&ck);
        assert_eq!(*next, *next2);
        assert_eq!(*mk_seed, *mk2);
    }

    #[test]
    fn mk_expands_to_key_and_nonce() {
        let seed = [9u8; KEY_LEN];
        let (k, n) = kdf_mk(&seed);
        let (k2, n2) = kdf_mk(&seed);
        assert_eq!(*k, *k2);
        assert_eq!(n, n2);
        // key and nonce are not trivially equal/zero
        assert_ne!(*k, [0u8; KEY_LEN]);
        assert_ne!(n, [0u8; NONCE_LEN]);
    }

    /// Known-answer lock (Onyx D-5): pin the FULL output BYTES of the KDF
    /// construction, not just lengths, so ANY silent change to the MAC primitive,
    /// the domain-separation labels, or the output slicing is caught — not merely a
    /// length change. The vectors are the construction's own output for fixed
    /// inputs (`root = [0u8; 32]`, `ikm = b"kat"`, then feed the chain key into
    /// `kdf_mk`); they must never change across refactors. The expected bytes are
    /// backend-specific: the default build is KMAC256 (Keccak), `cnsa-sha2` is
    /// HKDF-HMAC-SHA384 — distinct primitives, hence distinct vectors.
    #[test]
    fn kdf_known_answer_lock() {
        // hex helper kept local so the vectors read as plain strings.
        fn h(s: &str) -> Vec<u8> {
            (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
        }

        #[cfg(not(feature = "cnsa-sha2"))]
        let (exp_r, exp_c, exp_k, exp_n) = (
            "1cc5b5adec3a1ab41d15f83c6c4f6a66a1914f760409b7bb52cf8475b3610e2c",
            "92a841cbe0c8f40e8203911d18ffc6e8b43a25c2784bc5678f69cda647a5ec48",
            "a4736b3abcdb303aa652e4265dad59ead3900c7df6d316bb636150511e8a78a7",
            "07caa713ad9afc2ce7779054",
        );
        #[cfg(feature = "cnsa-sha2")]
        let (exp_r, exp_c, exp_k, exp_n) = (
            "df9b44e26b3cc1bf835fd781f03d696f7839815ae45757c40156475c6bdf0a26",
            "cd37c423683b7a36403bc2abb35003c794591b4520dd7943b11df8f4adcbfbb6",
            "65e30d695b3e5fbf740e98cef89080d4976553cc8953ea8a59ae471137ff1460",
            "1bf7c9c0080d1e895d3bba43",
        );

        let root = [0u8; KEY_LEN];
        let (r, c) = kdf_rk(&root, b"kat");
        assert_eq!(&r[..], &h(exp_r)[..], "kdf_rk new_root KAT drifted");
        assert_eq!(&c[..], &h(exp_c)[..], "kdf_rk chain_key KAT drifted");
        let (k, n) = kdf_mk(&c);
        assert_eq!(&k[..], &h(exp_k)[..], "kdf_mk aead_key KAT drifted");
        assert_eq!(&n[..], &h(exp_n)[..], "kdf_mk aead_nonce KAT drifted");
    }
}
