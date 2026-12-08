//! Central hash choice for the KDF and identity fingerprint.
//!
//! Default: **SHA3-384** (FIPS 202). ML-KEM and ML-DSA are already Keccak-based
//! internally, so SHA3-384 keeps the whole key-derivation/fingerprint stack on
//! one primitive family. Both options produce 48-byte output (192-bit level),
//! so [`crate::identity::FINGERPRINT_LEN`] is unchanged either way.
//!
//! Enable the `cnsa-sha2` feature to switch to **SHA-384** (SHA-2) for strict
//! CNSA 2.0 hash alignment.

/// The identity-fingerprint / safety-number hash (SHA3-384 by default). The
/// default KDF is KMAC256 (see `kdf`), not HKDF; HKDF-HMAC-SHA384 is used only
/// under `cnsa-sha2`.
#[cfg(not(feature = "cnsa-sha2"))]
pub type Hash = sha3::Sha3_384;

/// The identity-fingerprint hash and, under `cnsa-sha2`, the HKDF/HMAC hash
/// (CNSA-2.0 SHA-2 variant).
#[cfg(feature = "cnsa-sha2")]
pub type Hash = sha2::Sha384;

/// Short token naming the active hash, used in suite identifiers.
#[cfg(not(feature = "cnsa-sha2"))]
pub const HASH_TOKEN: &str = "sha3-384";
#[cfg(feature = "cnsa-sha2")]
pub const HASH_TOKEN: &str = "sha384";

#[cfg(not(feature = "cnsa-sha2"))]
use sha3::Digest as _HashDigest;
#[cfg(feature = "cnsa-sha2")]
use sha2::Digest as _HashDigest;

/// A length-extension-RESISTANT fingerprint of `parts` (concatenated in order),
/// truncated to `N` bytes, using the project hash — **SHA3-384** by default (a
/// Keccak sponge) or **SHA-384** under `cnsa-sha2` (truncated SHA-512). BOTH are
/// immune to the length-extension attack that makes raw **SHA-256** unsafe for a
/// `H(secret ‖ message)` construction. Use this for every internal content
/// fingerprint and any context hash that mixes in a secret; never raw SHA-256.
/// (For a value whose SOLE purpose is to authenticate under a secret key, prefer
/// the keyed `kdf::mac_kdf` / KMAC256; this is for fingerprints + defense-in-depth.)
pub fn fingerprint<const N: usize>(parts: &[&[u8]]) -> [u8; N] {
    const _: () = ();
    assert!(N <= 48, "the project hash produces 48 bytes");
    let mut h = Hash::new();
    for p in parts {
        _HashDigest::update(&mut h, p);
    }
    let d = h.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&d[..N]);
    out
}
