//! RFC 9420 (MLS) standards-track building blocks, validated against the MLS
//! working group's official test vectors.
//!
//! This brings the actual MLS layout/crypto online — distinct from talkrypt's
//! shipped PQ group ([`crate::treekem`]). Conformance status is tracked in
//! `docs/CONFORMANCE.md`; each module here passes the corresponding official
//! `mls-implementations` test vectors.
//!
//! LEGACY-HASH POLICY (see `docs/POSTURE.md` §"Prior-generation hash usage"): the
//! RFC 9420 base ciphersuite 1 mandates **SHA-256 / HKDF-SHA-256**, which is
//! prior-generation and NOT CNSA 2.0 (CNSA 2.0 requires SHA-384). SHA-256 is used
//! HERE, and only here in the crypto core, **solely** because the MLS wire
//! ciphersuite fixes it — i.e. for interoperability with other RFC 9420
//! implementations. It is confined to this interop module and is NOT on talkrypt's
//! live chat path, which uses SHA3-384 / KMAC256 (or SHA-384 under `cnsa-sha2`).
//! Prefer an RFC 9420 SHA-384 ciphersuite where a peer supports one.

pub mod hpke;
pub mod schedule;
pub mod secret_tree;
pub mod sign;
pub mod treemath;
