//! talkrypt-crypto — the security-critical core.
//!
//! CNSA 2.0 algorithm set, all pure-Rust (RustCrypto):
//!   * KEM:        ML-KEM-1024 (FIPS 203) + X25519, combined as a hybrid
//!   * Signature:  ML-DSA-87 (FIPS 204)
//!   * AEAD:       AES-256-GCM
//!   * KDF:        KMAC256 by default; HKDF-HMAC-SHA384 under `cnsa-sha2`
//!   * Hash:       SHA3-384 fingerprints by default; SHA-384 under `cnsa-sha2`
//!
//! Forward secrecy and post-compromise recovery come from a Double Ratchet whose
//! asymmetric step is ML-KEM-1024 by default (PQ-pure) and the hybrid KEM when the
//! hybrid posture is selected (see `ratchet`, `hybrid`, `kdf`).
//!
//! **Honesty:** these are the CNSA 2.0 *algorithms*; this crate is not a
//! FIPS-validated module. The workspace `fips` feature routes the inner AEAD
//! through the vendor-validated aws-lc-rs backend (backend validation only — the
//! app itself is still not validated).

pub mod account;
pub mod aead;
pub mod attest;
pub mod beacon;
pub mod error;
pub mod group;
pub mod grouping;
pub mod harden;
pub mod hash;
pub mod hybrid;
pub mod identity;
pub mod kdf;
/// Experimental (feature `pq-pake`): Kemeleon uniform encoding of ML-KEM keys for the
/// OQUAKE+ PQ-PAKE channel-password mode. Off by default; see docs/plans/0008-pq-pake.md.
#[cfg(feature = "pq-pake")]
pub mod kemeleon;
pub mod mem;
/// Experimental (feature `pq-pake`): OQUAKE+ ideal-cipher EKE over the Kemeleon
/// encoding (plan 0008). Off by default; builds on [`kemeleon`].
#[cfg(feature = "pq-pake")]
pub mod oquake;
/// Experimental (feature `pq-pake`): CPace balanced PAKE over Ristretto255 — the CLASSICAL
/// (non-post-quantum, non-load-bearing) half of the hybrid `CpaceOquake*` password modes
/// (plan 0009). Built on vetted curve25519-dalek group ops.
#[cfg(feature = "pq-pake")]
pub mod cpace;
/// Experimental (feature `pq-pake`): CpaceOquake — the sequential CPace ∘ OQUAKE hybrid
/// PAKE (plan 0009 §7). CPace is the classical half; OQUAKE (ML-KEM) carries PQ security.
#[cfg(feature = "pq-pake")]
pub mod cpace_oquake;
/// Experimental (feature `pq-pake`): Tempo-OQUAKE — the draft §6 balanced PQ-PAKE on
/// off-the-shelf ML-KEM (public seed in clear, split t-part password-masked). Plan 0010.
#[cfg(feature = "pq-pake")]
pub mod oquake_tempo;
/// Experimental (feature `pq-pake`): OQUAKE+ — the augmented (host-stores-verifier) aPAKE
/// obtained by the draft §8.1 PAKE-to-aPAKE transform over Tempo-OQUAKE. Off by default;
/// see docs/plans/0009-ietf-pqpake-alignment.md.
#[cfg(feature = "pq-pake")]
pub mod oquake_plus;
/// Experimental (feature `pq-pake`): CpaceOquakePlus — the hybrid augmented aPAKE
/// `CPace ∘ OQUAKE+` (draft §8.3). Off by default; see docs/plans/0009-ietf-pqpake-alignment.md.
#[cfg(feature = "pq-pake")]
pub mod cpace_oquake_plus;
/// Experimental (feature `pq-pake`): X-Wing hybrid KEM (ML-KEM-768 ⊕ X25519) — the hybrid
/// password-confirmation KEM option for the augmented PAKEs (draft §9.5.1). Off by default.
#[cfg(feature = "pq-pake")]
pub mod xwing;
pub mod mls;
pub mod noise;
pub mod ratchet;
pub mod rng;
pub mod selftest;
pub mod suite;
pub mod treekem;

pub use account::{
    belongs_to_account, cross_compare, IdentityChain, Revocation, SignedCert, SignedClaim,
    UsernameClaim, CLOCK_SKEW_TOLERANCE,
};
pub use beacon::BeaconBody;
pub use error::{CryptoError, Result};
pub use group::{GroupSession, MemberId};
pub use grouping::{verify_grouping_cert, GroupingKey};
pub use hybrid::{KemPosture, KemProfile};
pub use identity::{IdentityKeyPair, IdentityPublic, FINGERPRINT_LEN};
pub use mem::{deny_debugger, ensure_hardened, harden_process, HardeningReport, LockedBox};
pub use noise::NoiseSession;
pub use ratchet::{Session, MAX_SKIP};
pub use rng::{fill_secure, health_check_entropy};
pub use selftest::{ensure_self_tested, self_test};
pub use suite::{
    dr_suite_id, noise_suite_id, offered_profiles, scheme_hash, CryptoSuite, DoubleRatchetSuite,
    NoiseSuite, SecurityLevel, SuiteDescriptor, SuiteRegistry, DEFAULT_SUITE_ID, NOISE_SUITE_ID,
    SCHEME_HASH_LEN,
};
pub use treekem::{Commit, KeyPackage, LeafKeyPair, TreeKemGroup, Welcome};

/// Test-only helper: soundly verify that a value's `Drop` zeroed an inline
/// secret field (SECURITY-AUDIT F-3). Heap-allocates the value, runs its `Drop`
/// glue with `drop_in_place` — which does NOT free the allocation — then reads
/// the field bytes from the still-live allocation (no use-after-free) and
/// asserts they are zero, before freeing the memory itself. Under Miri
/// (`cargo +nightly miri test`) this verifies both the wipe and that the drop
/// path is free of undefined behavior; `zeroize` guarantees the volatile write
/// is not optimized away. Pass `field_off` via `core::mem::offset_of!` (field
/// order is not guaranteed without `#[repr(C)]`). The field pointer is re-derived
/// from the allocation pointer after the drop to respect Miri's aliasing model.
///
/// # Safety
/// `field_off..field_off+len` must lie within `T` and name plain-byte secret
/// state (no invalid bit patterns) that `T::drop` zeroes.
#[cfg(test)]
pub(crate) unsafe fn assert_drop_zeroes<T>(value: T, field_off: usize, len: usize) {
    let raw = Box::into_raw(Box::new(value));
    let base = raw as *const u8;
    assert!(
        (0..len).any(|i| *base.add(field_off + i) != 0),
        "precondition: secret field was already all-zero before drop"
    );
    core::ptr::drop_in_place(raw); // runs T::drop (the zeroizing Drop impl)
    let p = (raw as *const u8).add(field_off); // re-derive after drop
    for i in 0..len {
        assert_eq!(*p.add(i), 0, "secret byte {i} not wiped on drop");
    }
    std::alloc::dealloc(raw as *mut u8, std::alloc::Layout::new::<T>());
}
