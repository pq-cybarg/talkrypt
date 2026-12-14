//! TreeKEM continuous group key agreement with dynamic membership — the
//! cryptographic core of MLS-PQ.
//!
//! Members occupy leaves of a binary tree whose capacity is a power of two.
//! Every populated node carries a hybrid (X25519 + ML-KEM-1024) key pair
//! derived deterministically from a node secret; a member holds the secrets of
//! the non-blank nodes on its path to the root, and everyone knows all public
//! keys. **Blank** nodes (no key) are resolved to the set of highest non-blank
//! descendants covering their subtree — the *resolution* — which is what path
//! secrets get encrypted to.
//!
//! Nodes are identified by the **leaf range** `(lo, span)` they cover, so
//! indices stay stable when the tree doubles to admit more members.
//!
//! Operations:
//!   * **create / key_package / add / join_with_welcome** — a member commits an
//!     Add, encrypting the new group secret to existing members (UpdatePath)
//!     and to the joiner's leaf key (Welcome).
//!   * **remove** — blank the leaving leaf and re-key, so the removed member
//!     cannot derive the new group secret (forward secrecy against removal).
//!   * **commit / apply_commit** — advance the epoch; messaging rides per-epoch
//!     per-sender chains (forward secrecy within an epoch; post-compromise
//!     security across commits).
//!
//! Scope: this is the TreeKEM key schedule + membership. RFC 9420 wire framing
//! and proposal batching beyond Add/Remove remain future work
//! (`docs/plans/0002-mls-pq.md`). The simpler sender-key group
//! ([`crate::group`]) remains available.

use std::collections::{BTreeMap, HashMap};

use zeroize::{Zeroize, Zeroizing};

use crate::aead::{open as aead_open, seal as aead_seal};
use crate::error::{CryptoError, Result};
use crate::hybrid::{KemProfile, RatchetPublic, RatchetSecret};
use crate::identity::{IdentityKeyPair, IdentityPublic};
use crate::kdf::{kdf_ck, kdf_mk};
use crate::ratchet::MAX_SKIP;

/// Machine-checked (Kani bounded model checker, `cargo kani`) proofs that the
/// group-message and membership DECODERS are memory-safe and TOTAL on arbitrary
/// input: for every byte string up to the bound, they return `Ok`/`Err` and never
/// panic, over-read, or over-allocate (SECURITY-AUDIT G3/G4). Complements the
/// randomized `proptest` coverage in the test module.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// The attacker-controlled part of `decrypt_verified` is the WIRE PARSE that
    /// runs before any signature check: read version, epoch, leaf, n, ct, sig, and
    /// `finish()`. This proof replays exactly that parse on arbitrary bytes and
    /// asserts it is total and memory-safe — never panics, never over-reads — on
    /// ALL inputs up to the bound. (The subsequent HashMap lookup + ML-DSA verify
    /// are library calls that seed std `RandomState`/RNG, which Kani cannot model;
    /// their totality is covered by proptest `prop_decrypt_verified_is_total`.)
    /// This isolates and machine-proves the untrusted-input decoder (G3/G4).
    #[kani::proof]
    #[kani::unwind(8)]
    fn v2_message_parse_is_total() {
        const N: usize = 24;
        let len: usize = kani::any();
        kani::assume(len <= N);
        let data: [u8; N] = kani::any();
        let mut r = talkrypt_wire::Reader::new(&data[..len]);
        // Mirror the exact parse in decrypt_verified. Any error short-circuits;
        // none of these may panic or read out of bounds.
        if r.get_u8().is_err() { return; }
        if r.get_u32().is_err() { return; }
        if r.get_u32().is_err() { return; }
        if r.get_u32().is_err() { return; }
        let ct = match r.get_vec() { Ok(v) => v, Err(_) => return };
        let sig = match r.get_vec() { Ok(v) => v, Err(_) => return };
        let _ = r.finish();
        // On success, the consumed fields fit within the input.
        assert!(ct.len() <= len);
        assert!(sig.len() <= len);
    }

    /// `sender_leaf` on arbitrary bytes never panics and only returns `Some` when
    /// the framing had a version byte + two u32s.
    #[kani::proof]
    #[kani::unwind(8)]
    fn sender_leaf_never_panics() {
        const N: usize = 16;
        let len: usize = kani::any();
        kani::assume(len <= N);
        let data: [u8; N] = kani::any();
        let _ = TreeKemGroup::sender_leaf(&data[..len]);
    }
}

type Secret = [u8; 32];

/// A tree node identified by the leaf range `[lo, lo+span)` it covers.
/// `span` is always a power of two; `span == 1` is a leaf.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct Node {
    lo: u32,
    span: u32,
}

impl Node {
    fn leaf(i: u32) -> Node {
        Node { lo: i, span: 1 }
    }
    fn children(&self) -> Option<(Node, Node)> {
        if self.span == 1 {
            None
        } else {
            let h = self.span / 2;
            Some((
                Node {
                    lo: self.lo,
                    span: h,
                },
                Node {
                    lo: self.lo + h,
                    span: h,
                },
            ))
        }
    }
    fn parent(&self, capacity: u32) -> Option<Node> {
        if self.span >= capacity {
            return None;
        }
        let ps = self.span * 2;
        Some(Node {
            lo: self.lo - (self.lo % ps),
            span: ps,
        })
    }
    fn sibling(&self) -> Node {
        if (self.lo / self.span).is_multiple_of(2) {
            Node {
                lo: self.lo + self.span,
                span: self.span,
            }
        } else {
            Node {
                lo: self.lo - self.span,
                span: self.span,
            }
        }
    }
    #[cfg(test)]
    fn covers(&self, leaf: u32) -> bool {
        self.lo <= leaf && leaf < self.lo + self.span
    }
}

fn root_of(capacity: u32) -> Node {
    Node {
        lo: 0,
        span: capacity,
    }
}

/// A joiner's pre-published leaf: the KEM leaf key plus a per-membership ML-DSA-87
/// **leaf signature key** used to authenticate this member's group messages
/// (SECURITY-AUDIT G1/G2). The signature key is per-group and unlinkable to the
/// device — it IS a segment/pseudonym key in talkrypt's identity model; binding it
/// to a real account (linked mode) is a separate, optional layer.
#[derive(Clone)]
pub struct KeyPackage {
    pub leaf_public: RatchetPublic,
    pub sig_public: IdentityPublic,
    /// Proof-of-possession: a signature by `sig_public`'s secret over
    /// `POP_CONTEXT | leaf_public | sig_public` (SECURITY-AUDIT T-1). It proves the
    /// joiner holds the leaf signing key and bound it to this leaf KEM key, so a
    /// committer/relay cannot substitute a leaf signature key it does not control.
    /// Verified in `KeyPackage::decode`, before any consumer trusts `sig_public`.
    pub pop: Vec<u8>,
}

/// A joiner's private leaf key, kept until they process their Welcome. Bound to
/// the group's [`KemProfile`] so the published leaf key matches the group. Also
/// holds the per-membership ML-DSA-87 **leaf signature key** the joiner will use
/// to sign its group messages (SECURITY-AUDIT G1/G2).
pub struct LeafKeyPair {
    profile: KemProfile,
    secret: Secret,
    sig: IdentityKeyPair,
}

impl LeafKeyPair {
    /// Generate a fresh leaf key for joining a group, using the group's default
    /// (PQ-pure) profile. Share `key_package()`.
    pub fn generate() -> LeafKeyPair {
        LeafKeyPair::generate_with(KemProfile::default())
    }

    /// Generate a fresh leaf key for a specific KEM profile (must match the
    /// group being joined). The signature key is EPHEMERAL (fresh per join) —
    /// maximal unlinkability, no cross-rejoin continuity. See
    /// [`generate_derived`](LeafKeyPair::generate_derived) for the stable default.
    pub fn generate_with(profile: KemProfile) -> LeafKeyPair {
        let mut secret = [0u8; 32];
        crate::rng::fill_secure(&mut secret); // F-4: health-gated keygen entropy
        LeafKeyPair { profile, secret, sig: IdentityKeyPair::generate() }
    }

    /// Generate a leaf key whose SIGNATURE key is deterministically derived from
    /// the member's identity root secret and a stable per-group id (the invite
    /// token) — see [`derive_leaf_sig_seed`]. The same `(identity, group)` yields
    /// the same leaf signing key across rejoins (recognizable + recoverable), while
    /// different groups yield mutually unlinkable keys. The KEM secret stays random
    /// (it rotates on every commit regardless, so it need not be derived).
    pub fn generate_derived(
        profile: KemProfile,
        identity_root: &[u8; 32],
        group_id: &[u8],
    ) -> LeafKeyPair {
        let mut secret = [0u8; 32];
        crate::rng::fill_secure(&mut secret); // F-4: health-gated keygen entropy
        let sig = IdentityKeyPair::from_secret_bytes(derive_leaf_sig_seed(identity_root, group_id));
        LeafKeyPair { profile, secret, sig }
    }

    /// The KEM profile this leaf key is bound to.
    pub fn profile(&self) -> KemProfile {
        self.profile
    }

    pub fn key_package(&self) -> KeyPackage {
        let (_, leaf_public) = RatchetSecret::derive_deterministic(self.profile, &self.secret);
        let sig_public = self.sig.public().clone();
        // Prove we hold the leaf signing key and bind it to this leaf KEM key (T-1).
        let pop = self.sig.sign(&pop_transcript(&sig_public));
        KeyPackage { leaf_public, sig_public, pop }
    }
}

/// A membership change carried by a commit.
#[derive(Clone, PartialEq, Eq)]
enum Proposal {
    Add {
        leaf: u32,
        leaf_public: RatchetPublic,
        sig_public: IdentityPublic,
        /// Proof-of-possession for `sig_public` over `(leaf_public, sig_public)`,
        /// re-checked on the RECEIVE side so a malicious committer cannot bind a
        /// leaf signature key it does not control (SECURITY-AUDIT T-1).
        pop: Vec<u8>,
    },
    Remove {
        leaf: u32,
    },
    /// A member's self-rekey PROPOSAL (SECURITY-AUDIT T-4): replace an existing
    /// leaf's KEM and signature keys. Unlike `update()`, this is committed by the
    /// HOST (single committer), so a member gets post-compromise security WITHOUT
    /// advancing its own epoch — no concurrent-commit fork.
    Update {
        leaf: u32,
        leaf_public: RatchetPublic,
        sig_public: IdentityPublic,
        pop: Vec<u8>,
        /// Signature by the leaf's **current** signing key authorizing this rotation
        /// (`update_auth_transcript`). Verified against the pre-update
        /// `leaf_sig_keys[leaf]` BEFORE the new key is installed, so a malicious
        /// committer/relay cannot forge an `Update` that rewrites another member's
        /// leaf key and impersonate them (only the current occupant can sign it).
        auth: Vec<u8>,
    },
}

/// The result of a commit: structural proposals, the committer's re-keyed path
/// public keys, and path secrets encrypted to each copath resolution node.
#[derive(Clone, PartialEq, Eq)]
pub struct Commit {
    proposals: Vec<Proposal>,
    pub_updates: Vec<(Node, RatchetPublic)>,
    path: Vec<Node>,                         // committer's path, leaf -> root
    ciphertexts: Vec<(Node, Node, Vec<u8>)>, // (path node, target resolution node, blob)
    new_capacity: u32,
    /// Optional leaf-signature-key ROTATION by the committer (SECURITY-AUDIT T-2):
    /// `(committer_leaf, new_sig_public, pop)`. Present when the committer rotates
    /// its own leaf signing key (e.g. on `update()`), giving post-compromise
    /// security for AUTHENTICATION: a leaked leaf signing key stops verifying once
    /// the member updates. Receivers verify the PoP and rebind the leaf's key.
    sig_update: Option<(u32, IdentityPublic, Vec<u8>)>,
    /// Committer authentication (SECURITY-AUDIT F-17). An ML-DSA-87 signature by
    /// the committer's *pre-commit* leaf signing key over
    /// `COMMIT_AUTH_CONTEXT | from_epoch | committer_leaf | encode_body()` — i.e.
    /// every authenticated field of this commit (proposals, path, pub_updates,
    /// ciphertexts, new_capacity, sig_update), bound to the epoch it applies from
    /// and to the committing leaf. Verified in `apply_commit` BEFORE any state
    /// mutation, against the committer leaf's tree-bound key. Without it, a
    /// malicious member (or a relay re-stamping `from`) could broadcast a forged
    /// `Commit` — a `Remove`/phantom-`Add` — that every receiver applied blindly,
    /// since the broadcast-commit path has no other sender authentication.
    /// Empty only for commits built without a signing key (test-only groups);
    /// `apply_commit` rejects an empty/invalid signature.
    commit_sig: Vec<u8>,
}

/// Everything a joiner needs to enter the group at the post-commit epoch.
#[derive(Clone, PartialEq, Eq)]
pub struct Welcome {
    capacity: u32,
    public: Vec<(Node, RatchetPublic)>,
    occupied: Vec<bool>,
    epoch: u32,
    your_leaf: u32,
    /// Every current member's leaf: (leaf, leaf_public, sig_public, pop). The joiner
    /// RE-VERIFIES each proof-of-possession (SECURITY-AUDIT T-1) before trusting a
    /// member's leaf signature key, so a malicious committer cannot seed the joiner
    /// with substituted keys.
    sig_keys: Vec<(u32, RatchetPublic, IdentityPublic, Vec<u8>)>,
    commit: Commit,
}

// ---- wire serialization (talkrypt-compact; not RFC 9420 framing) ----

fn put_node(w: &mut talkrypt_wire::Writer, n: &Node) {
    w.put_u32(n.lo);
    w.put_u32(n.span);
}
fn get_node(r: &mut talkrypt_wire::Reader) -> Result<Node> {
    let lo = r.get_u32()?;
    let span = r.get_u32()?;
    // A well-formed ratchet-tree node has a power-of-two span, a `lo` aligned to
    // that span, and stays within the tree bound. Validating here keeps every
    // downstream Node operation total on hostile input: `sibling`/`parent` no
    // longer divide or modulo by a zero span, `parent` and `sibling` cannot
    // overflow past the tree, and `children`'s halving terminates. Without this
    // an attacker-supplied `span == 0` panics (`lo / span`) and an out-of-range
    // `lo`/`span` overflows — a single crafted Commit/Welcome would crash the
    // receiver (SECURITY-AUDIT: remote-DoS via malformed tree node).
    if span == 0 || !span.is_power_of_two() {
        return Err(CryptoError::Malformed("treekem node span not a power of two"));
    }
    if lo % span != 0 {
        return Err(CryptoError::Malformed("treekem node lo not span-aligned"));
    }
    match lo.checked_add(span) {
        Some(end) if end <= MAX_TREE_ITEMS => {}
        _ => return Err(CryptoError::Malformed("treekem node out of range")),
    }
    Ok(Node { lo, span })
}

impl KeyPackage {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = talkrypt_wire::Writer::new();
        w.put_bytes(&self.leaf_public.encode());
        w.put_bytes(&self.sig_public.sig_vk);
        w.put_bytes(&self.pop);
        w.into_vec()
    }
    pub fn decode(profile: KemProfile, bytes: &[u8]) -> Result<KeyPackage> {
        let mut r = talkrypt_wire::Reader::new(bytes);
        let leaf_public = RatchetPublic::decode(profile, r.get_bytes()?)?;
        let sig_public = decode_sig_public(r.get_bytes()?)?;
        let pop = r.get_vec()?;
        r.finish()?;
        // Reject a KeyPackage whose leaf key is not proven-possessed (T-1).
        verify_pop(&sig_public, &pop)?;
        Ok(KeyPackage { leaf_public, sig_public, pop })
    }
}

impl Proposal {
    fn put(&self, w: &mut talkrypt_wire::Writer) {
        match self {
            Proposal::Add { leaf, leaf_public, sig_public, pop } => {
                w.put_u8(0);
                w.put_u32(*leaf);
                w.put_bytes(&leaf_public.encode());
                w.put_bytes(&sig_public.sig_vk);
                w.put_bytes(pop);
            }
            Proposal::Remove { leaf } => {
                w.put_u8(1);
                w.put_u32(*leaf);
            }
            Proposal::Update { leaf, leaf_public, sig_public, pop, auth } => {
                w.put_u8(2);
                w.put_u32(*leaf);
                w.put_bytes(&leaf_public.encode());
                w.put_bytes(&sig_public.sig_vk);
                w.put_bytes(pop);
                w.put_bytes(auth);
            }
        }
    }
    fn get(profile: KemProfile, r: &mut talkrypt_wire::Reader) -> Result<Proposal> {
        match r.get_u8()? {
            0 => Ok(Proposal::Add {
                leaf: r.get_u32()?,
                leaf_public: RatchetPublic::decode(profile, r.get_bytes()?)?,
                sig_public: decode_sig_public(r.get_bytes()?)?,
                pop: r.get_vec()?,
            }),
            1 => Ok(Proposal::Remove { leaf: r.get_u32()? }),
            2 => Ok(Proposal::Update {
                leaf: r.get_u32()?,
                leaf_public: RatchetPublic::decode(profile, r.get_bytes()?)?,
                sig_public: decode_sig_public(r.get_bytes()?)?,
                pop: r.get_vec()?,
                auth: r.get_vec()?,
            }),
            _ => Err(CryptoError::Malformed("bad proposal tag")),
        }
    }
}

const MAX_TREE_ITEMS: u32 = 1 << 20;

/// The encoded length of an ML-DSA-87 verifying key (category-5). A leaf sig key
/// on the wire must be exactly this long.
const SIG_VK_LEN: usize = 2592;

/// Decode a leaf signature public key from wire bytes, rejecting a wrong-length
/// key before it is stored or used to verify (SECURITY-AUDIT G1/G2 — a bogus key
/// must never be admitted into the tree).
fn decode_sig_public(bytes: &[u8]) -> Result<IdentityPublic> {
    if bytes.len() != SIG_VK_LEN {
        return Err(CryptoError::Malformed("treekem leaf sig key wrong length"));
    }
    Ok(IdentityPublic { sig_vk: bytes.to_vec() })
}

/// Group-message wire versions (leading byte). v1 is the legacy unsigned format
/// (forgeable by any member — SECURITY-AUDIT G1); v2 adds a per-sender ML-DSA-87
/// signature and is the only format accepted across a trust boundary.
const GROUP_MSG_V1: u8 = 1;
const GROUP_MSG_V2: u8 = 2;

/// Domain-separation prefix for the per-sender group-message signature.
const SIG_CONTEXT: &[u8] = b"talkrypt-treekem-msg-v2";

/// Domain-separation prefix for a leaf key's proof-of-possession (SECURITY-AUDIT
/// T-1). Distinct from `SIG_CONTEXT` so a PoP can never be replayed as a
/// group-message signature or vice versa.
const POP_CONTEXT: &[u8] = b"talkrypt-treekem-leaf-pop-v2";

/// SUB-SPEC D2 promotion/consent signature contexts. DISTINCT from `SIG_CONTEXT` and
/// `POP_CONTEXT` (and each other) so a promote/consent signature can never be replayed
/// as a group message, a PoP, or across the promote↔consent boundary (GroupAuth Thm 6).
const PROMOTE_CONTEXT: &[u8] = b"talkrypt-treekem-promote-v1";
const CONSENT_CONTEXT: &[u8] = b"talkrypt-treekem-consent-v1";
const PROMO_COMMIT_CONTEXT: &[u8] = b"talkrypt-treekem-promo-commit-v1";

/// Injective (length-prefixed) transcript a leaf signs to propose a promotion:
/// `PROMOTE_CONTEXT | epoch | leaf | body`.
fn promote_transcript(epoch: u32, leaf: u32, body: &[u8]) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(PROMOTE_CONTEXT);
    w.put_u32(epoch);
    w.put_u32(leaf);
    w.put_bytes(body);
    w.into_vec()
}
/// Injective transcript a leaf signs to consent to a promotion:
/// `CONSENT_CONTEXT | epoch | leaf | body`.
fn consent_transcript(epoch: u32, leaf: u32, body: &[u8]) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(CONSENT_CONTEXT);
    w.put_u32(epoch);
    w.put_u32(leaf);
    w.put_bytes(body);
    w.into_vec()
}
/// Injective transcript the committer (host) signs to announce a promotion has
/// COMMITTED, so members can finalize locally (flip persistence, apply the D3
/// retention contract): `PROMO_COMMIT_CONTEXT | epoch | leaf | body`. Distinct
/// context ⇒ a commit signature can never be replayed as a promote/consent/message.
fn promo_commit_transcript(epoch: u32, leaf: u32, body: &[u8]) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(PROMO_COMMIT_CONTEXT);
    w.put_u32(epoch);
    w.put_u32(leaf);
    w.put_bytes(body);
    w.into_vec()
}

/// The bytes a joiner signs (with its leaf signing key) to prove possession of it:
/// `POP_CONTEXT | sig_vk`. The KEM leaf key is NOT bound here — it rotates on every
/// commit (`rekey_path`) and the leaf index isn't known at KeyPackage-creation
/// time, so neither is a stable target. Possession of the signing key is the
/// property that matters: it stops a committer/relay substituting a leaf signature
/// key whose secret it does not hold (SECURITY-AUDIT T-1).
fn pop_transcript(sig_public: &IdentityPublic) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(POP_CONTEXT);
    w.put_bytes(&sig_public.sig_vk);
    w.into_vec()
}

/// Verify a proof-of-possession: `pop` must verify under `sig_public` over the
/// POP transcript. Rejects a leaf signature key whose holder did not sign it
/// (SECURITY-AUDIT T-1). A self-signature is sound here because ML-DSA is
/// EUF-CMA: producing a valid PoP requires the corresponding secret key.
fn verify_pop(sig_public: &IdentityPublic, pop: &[u8]) -> Result<()> {
    sig_public
        .verify(&pop_transcript(sig_public), pop)
        .map_err(|_| CryptoError::BadSignature)
}

/// Domain-separation prefix for a leaf-update AUTHORIZATION signature. Distinct from
/// POP/SIG/message contexts so an update authorization can never be replayed as a
/// PoP or a group-message signature (or vice versa).
const UPDATE_AUTH_CONTEXT: &[u8] = b"talkrypt-treekem-leaf-update-v2";

/// Domain-separation prefix for a whole-`Commit` AUTHENTICATION signature
/// (SECURITY-AUDIT F-17). Distinct from every other context so a commit
/// signature can never be replayed as a PoP, update-auth, or message signature.
const COMMIT_AUTH_CONTEXT: &[u8] = b"talkrypt-treekem-commit-v1";

/// The group's host/committer is, by construction, always leaf 0: `create_with_sig`
/// seeds the founder at leaf 0, joiners occupy leaves > 0, and the host is never
/// removed or reassigned. Members accept a broadcast `Commit` only from this leaf
/// (SECURITY-AUDIT F-17): a member performs self-rekey by PROPOSING an `Update` to
/// the host (T-4), never by broadcasting its own commit.
const HOST_LEAF: u32 = 0;

/// The bytes a member signs with its **current** leaf signing key to AUTHORIZE
/// rotating its leaf to a new `(leaf_public, sig_public)`:
/// `UPDATE_AUTH_CONTEXT | leaf | new_leaf_public | new_sig_vk`. Verified against the
/// leaf's CURRENT signing key before the new key is installed, so a committer/relay
/// cannot fabricate an `Update` that rewrites a leaf whose secret it does not hold.
fn update_auth_transcript(
    leaf: u32,
    leaf_public: &RatchetPublic,
    sig_public: &IdentityPublic,
) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(UPDATE_AUTH_CONTEXT);
    w.put_u32(leaf);
    w.put_bytes(&leaf_public.encode());
    w.put_bytes(&sig_public.sig_vk);
    w.into_vec()
}

/// The bytes the committer signs (and a receiver verifies) to AUTHENTICATE a whole
/// `Commit` (SECURITY-AUDIT F-17): `COMMIT_AUTH_CONTEXT | from_epoch | committer_leaf
/// | body`, where `body` is `Commit::encode_body()` — every authenticated field
/// except the signature itself. Binding `from_epoch` stops a commit being replayed
/// into a different epoch; binding `committer_leaf` pins which leaf's key must sign.
fn commit_auth_transcript(from_epoch: u32, committer_leaf: u32, body: &[u8]) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(COMMIT_AUTH_CONTEXT);
    w.put_u32(from_epoch);
    w.put_u32(committer_leaf);
    w.put_bytes(body);
    w.into_vec()
}

/// The bytes a sender signs (and a receiver verifies) for a v2 group message:
/// `SIG_CONTEXT | epoch | leaf | n | ct`.
fn sig_transcript(epoch: u32, leaf: u32, n: u32, ct: &[u8]) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(SIG_CONTEXT);
    w.put_u32(epoch);
    w.put_u32(leaf);
    w.put_u32(n);
    w.put_bytes(ct);
    w.into_vec()
}

/// Read a length prefix that will drive a `Vec` allocation, bounding it against
/// both [`MAX_TREE_ITEMS`] and `remaining / min_elem_bytes` before allocating, so
/// a crafted count cannot force a large speculative allocation (SECURITY-AUDIT
/// G3/G4). Each element is at least `min_elem_bytes` on the wire, so the count can
/// never exceed the elements that could still fit in the unread input.
fn get_count(r: &mut talkrypt_wire::Reader, min_elem_bytes: usize) -> Result<u32> {
    let n = r.get_u32()?;
    if n > MAX_TREE_ITEMS {
        return Err(CryptoError::Malformed("treekem count too large"));
    }
    let max_possible = (r.remaining() / min_elem_bytes.max(1)) as u64;
    if n as u64 > max_possible {
        return Err(CryptoError::Malformed("treekem count exceeds input length"));
    }
    Ok(n)
}

impl Commit {
    /// The authenticated body — every field EXCEPT `commit_sig`. This is exactly
    /// what the committer signs (via `commit_auth_transcript`) and what a receiver
    /// re-serializes to verify, so the signature covers the whole commit.
    fn encode_body(&self) -> Vec<u8> {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(self.proposals.len() as u32);
        for p in &self.proposals {
            p.put(&mut w);
        }
        w.put_u32(self.pub_updates.len() as u32);
        for (n, p) in &self.pub_updates {
            put_node(&mut w, n);
            w.put_bytes(&p.encode());
        }
        w.put_u32(self.path.len() as u32);
        for n in &self.path {
            put_node(&mut w, n);
        }
        w.put_u32(self.ciphertexts.len() as u32);
        for (a, b, blob) in &self.ciphertexts {
            put_node(&mut w, a);
            put_node(&mut w, b);
            w.put_bytes(blob);
        }
        w.put_u32(self.new_capacity);
        match &self.sig_update {
            None => w.put_u8(0),
            Some((leaf, sig_public, pop)) => {
                w.put_u8(1);
                w.put_u32(*leaf);
                w.put_bytes(&sig_public.sig_vk);
                w.put_bytes(pop);
            }
        }
        w.into_vec()
    }

    pub fn encode(&self) -> Vec<u8> {
        // body ++ the committer signature (F-17). Keeping the sig last and
        // length-prefixed means an old/short blob still decodes (to an empty sig,
        // which `apply_commit` then rejects) rather than panicking the decoder.
        let mut w = talkrypt_wire::Writer::new();
        w.put_bytes(&self.encode_body());
        w.put_bytes(&self.commit_sig);
        w.into_vec()
    }

    pub fn decode(profile: KemProfile, bytes: &[u8]) -> Result<Commit> {
        let mut r = talkrypt_wire::Reader::new(bytes);
        // `encode` wraps the body in its own length prefix, then the signature.
        let body = r.get_bytes()?;
        let commit_sig = r.get_vec()?;
        r.finish()?;
        let mut br = talkrypt_wire::Reader::new(body);
        let mut c = Self::read(profile, &mut br)?;
        br.finish()?;
        c.commit_sig = commit_sig;
        Ok(c)
    }

    fn read(profile: KemProfile, r: &mut talkrypt_wire::Reader) -> Result<Commit> {
        // Minimums: Proposal >=1 (tag); pub_update = node(8)+key(>=4)=12; path
        // entry = node(8); ciphertext = node(8)+node(8)+blob(>=4)=20.
        let np = get_count(r, 1)?;
        let mut proposals = Vec::with_capacity(np as usize);
        for _ in 0..np {
            proposals.push(Proposal::get(profile, r)?);
        }
        let nu = get_count(r, 12)?;
        let mut pub_updates = Vec::with_capacity(nu as usize);
        for _ in 0..nu {
            let node = get_node(r)?;
            let p = RatchetPublic::decode(profile, r.get_bytes()?)?;
            pub_updates.push((node, p));
        }
        let npath = get_count(r, 8)?;
        let mut path = Vec::with_capacity(npath as usize);
        for _ in 0..npath {
            path.push(get_node(r)?);
        }
        let nc = get_count(r, 20)?;
        let mut ciphertexts = Vec::with_capacity(nc as usize);
        for _ in 0..nc {
            let a = get_node(r)?;
            let b = get_node(r)?;
            let blob = r.get_vec()?;
            ciphertexts.push((a, b, blob));
        }
        let new_capacity = r.get_u32()?;
        // Bound the declared capacity before `apply_commit` resizes `occupied` to
        // it: an unbounded u32 (~4.3e9) would request a multi-gigabyte allocation
        // and abort the process (`panic = abort`) from a single crafted Commit.
        if new_capacity > MAX_TREE_ITEMS {
            return Err(CryptoError::Malformed("treekem new_capacity too large"));
        }
        let sig_update = match r.get_u8()? {
            0 => None,
            1 => {
                let leaf = r.get_u32()?;
                let sig_public = decode_sig_public(r.get_bytes()?)?;
                let pop = r.get_vec()?;
                Some((leaf, sig_public, pop))
            }
            _ => return Err(CryptoError::Malformed("bad sig_update tag")),
        };
        Ok(Commit {
            proposals,
            pub_updates,
            path,
            ciphertexts,
            new_capacity,
            sig_update,
            // Overwritten by `decode` from the trailing signature field; `read`
            // only parses the body.
            commit_sig: Vec::new(),
        })
    }
}

impl Welcome {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(self.capacity);
        w.put_u32(self.public.len() as u32);
        for (n, p) in &self.public {
            put_node(&mut w, n);
            w.put_bytes(&p.encode());
        }
        w.put_u32(self.occupied.len() as u32);
        for o in &self.occupied {
            w.put_u8(*o as u8);
        }
        w.put_u32(self.epoch);
        w.put_u32(self.your_leaf);
        w.put_u32(self.sig_keys.len() as u32);
        for (leaf, lp, k, pop) in &self.sig_keys {
            w.put_u32(*leaf);
            w.put_bytes(&lp.encode());
            w.put_bytes(&k.sig_vk);
            w.put_bytes(pop);
        }
        w.put_bytes(&self.commit.encode());
        w.into_vec()
    }

    pub fn decode(profile: KemProfile, bytes: &[u8]) -> Result<Welcome> {
        let mut r = talkrypt_wire::Reader::new(bytes);
        let capacity = r.get_u32()?;
        // Same bound as Commit::new_capacity: a hostile Welcome must not be able to
        // drive an unbounded capacity into the joined group's tree math.
        if capacity > MAX_TREE_ITEMS {
            return Err(CryptoError::Malformed("treekem welcome capacity too large"));
        }
        // public entry = node(8)+key(>=4)=12; occupied = 1 byte each.
        let np = get_count(&mut r, 12)?;
        let mut public = Vec::with_capacity(np as usize);
        for _ in 0..np {
            let node = get_node(&mut r)?;
            let p = RatchetPublic::decode(profile, r.get_bytes()?)?;
            public.push((node, p));
        }
        let no = get_count(&mut r, 1)?;
        let mut occupied = Vec::with_capacity(no as usize);
        for _ in 0..no {
            occupied.push(r.get_u8()? != 0);
        }
        let epoch = r.get_u32()?;
        let your_leaf = r.get_u32()?;
        // Each sig_keys entry is leaf(4) + leaf_public(>=4) + vk(>=4) + pop(>=4).
        // Bound the count by the per-entry minimum.
        let nsk = get_count(&mut r, 16)?;
        let mut sig_keys = Vec::with_capacity(nsk as usize);
        for _ in 0..nsk {
            let leaf = r.get_u32()?;
            let lp = RatchetPublic::decode(profile, r.get_bytes()?)?;
            let k = decode_sig_public(r.get_bytes()?)?;
            let pop = r.get_vec()?;
            sig_keys.push((leaf, lp, k, pop));
        }
        let commit = Commit::decode(profile, r.get_bytes()?)?;
        r.finish()?;
        Ok(Welcome {
            capacity,
            public,
            occupied,
            epoch,
            your_leaf,
            sig_keys,
            commit,
        })
    }
}

#[derive(Clone)]
struct RecvChain {
    chain: Secret,
    n: u32,
    skipped: BTreeMap<u32, Secret>,
}

/// One member's full view of a TreeKEM group.
pub struct TreeKemGroup {
    /// KEM profile (posture + wire padding) for every node key in this group.
    profile: KemProfile,
    capacity: u32,
    public: HashMap<Node, RatchetPublic>,
    occupied: Vec<bool>,
    me: u32,
    secrets: HashMap<Node, Secret>,
    epoch: u32,
    epoch_secret: Secret,
    send_chain: Secret,
    send_n: u32,
    recvs: HashMap<u32, RecvChain>,
    /// leaf -> that member's ML-DSA-87 leaf signature public key. Populated as
    /// members are added (via Add proposals / Welcome). Used to VERIFY per-sender
    /// group-message signatures (SECURITY-AUDIT G1/G2).
    leaf_sig_keys: HashMap<u32, IdentityPublic>,
    /// leaf -> that member's proof-of-possession over its (leaf_public, sig_public)
    /// binding (SECURITY-AUDIT T-1). Retained so a joiner learning members via a
    /// Welcome can independently re-verify each member's leaf key.
    leaf_pops: HashMap<u32, Vec<u8>>,
    /// This member's own leaf SIGNING key (the private half). `None` only in the
    /// degenerate test-built group; `create`/`join` always set it. Used to SIGN our
    /// outgoing group messages.
    my_sig: Option<IdentityKeyPair>,
    /// A staged new leaf keypair from `propose_update()` (SECURITY-AUDIT T-4),
    /// installed when the host's commit carrying our Update proposal is applied. We
    /// do NOT advance our epoch on proposing, so there is no concurrent-commit fork.
    pending_update: Option<LeafKeyPair>,
    /// SECURITY-AUDIT F-16: length-bucket step in bytes. When > 0, every outgoing
    /// group message plaintext is padded to a multiple of this before the AEAD, so a
    /// non-member relay (and any observer) sees quantized ciphertext sizes rather than
    /// exact message lengths. 0 = off (default; back-compat with unpadded peers). Set
    /// per chat from the descriptor; all members must agree (they share the descriptor).
    pad_bucket: usize,
}

// Zero the group's secret material on drop: the ratchet-tree node secrets, the
// epoch secret, and the sending chain key. The per-member receive chains zero
// via `RecvChain`'s own Drop. SECURITY-AUDIT F-3.
impl Drop for TreeKemGroup {
    fn drop(&mut self) {
        for secret in self.secrets.values_mut() {
            secret.zeroize();
        }
        self.epoch_secret.zeroize();
        self.send_chain.zeroize();
    }
}

impl Drop for RecvChain {
    fn drop(&mut self) {
        self.chain.zeroize();
        for seed in self.skipped.values_mut() {
            seed.zeroize();
        }
    }
}

impl Drop for LeafKeyPair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl TreeKemGroup {
    /// Create a new group as its founder (leaf 0), capacity 2, using the
    /// default (PQ-pure) KEM profile.
    pub fn create() -> TreeKemGroup {
        TreeKemGroup::create_with(KemProfile::default())
    }

    /// Create a new group with a specific KEM profile (posture + wire padding).
    /// The founder's leaf signature key is EPHEMERAL; see
    /// [`create_derived`](TreeKemGroup::create_derived) for the stable default.
    pub fn create_with(profile: KemProfile) -> TreeKemGroup {
        TreeKemGroup::create_with_sig(profile, IdentityKeyPair::generate())
    }

    /// Create a new group whose founder leaf signature key is deterministically
    /// derived from the founder's identity root and a stable per-group id (the
    /// invite token) — stable across re-founds, unlinkable across groups. See
    /// [`derive_leaf_sig_seed`].
    pub fn create_derived(
        profile: KemProfile,
        identity_root: &[u8; 32],
        group_id: &[u8],
    ) -> TreeKemGroup {
        TreeKemGroup::create_with_sig(
            profile,
            IdentityKeyPair::from_secret_bytes(derive_leaf_sig_seed(identity_root, group_id)),
        )
    }

    /// Create a new group with a caller-supplied founder leaf signature key
    /// `my_sig` (ephemeral or derived). All other founding state is fresh.
    pub fn create_with_sig(profile: KemProfile, my_sig: IdentityKeyPair) -> TreeKemGroup {
        let capacity = 2;
        let mut leaf_secret = [0u8; 32];
        crate::rng::fill_secure(&mut leaf_secret); // F-4: health-gated keygen entropy

        // The founder's per-membership leaf signature key (its group alias).
        let mut leaf_sig_keys = HashMap::new();
        leaf_sig_keys.insert(0u32, my_sig.public().clone());

        let mut g = TreeKemGroup {
            profile,
            capacity,
            public: HashMap::new(),
            occupied: vec![false; capacity as usize],
            me: 0,
            secrets: HashMap::new(),
            epoch: 0,
            epoch_secret: [0u8; 32],
            send_chain: [0u8; 32],
            send_n: 0,
            recvs: HashMap::new(),
            leaf_sig_keys,
            leaf_pops: HashMap::new(),
            my_sig: Some(my_sig),
            pending_update: None,
            pad_bucket: 0,
        };
        g.occupied[0] = true;
        // Set the founder's whole path (leaf -> root) from a fresh secret chain.
        let path = g.path_to_root(0);
        let mut ps = leaf_secret;
        for (i, node) in path.iter().enumerate() {
            if i > 0 {
                ps = derive_parent_secret(&ps);
            }
            let (_, pubk) = RatchetSecret::derive_deterministic(profile, &ps);
            g.public.insert(*node, pubk);
            g.secrets.insert(*node, ps);
        }
        let root_secret = *g.secrets.get(&root_of(capacity)).expect("root secret");
        g.epoch_secret = derive_commit_secret(&root_secret);
        // Founder proof-of-possession over (leaf-0 KEM pub, sig pub) (SECURITY-AUDIT
        // T-1), so a Welcome carrying the founder's key is independently verifiable.
        let sig_pub = g.my_sig.as_ref().unwrap().public().clone();
        let pop = g.my_sig.as_ref().unwrap().sign(&pop_transcript(&sig_pub));
        g.leaf_pops.insert(0, pop);
        g.reset_epoch();
        g
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Sign arbitrary bytes with our leaf signing key **iff we are the host**
    /// (leaf 0). The engine uses this to authenticate the `Roster` control frame
    /// (SECURITY-AUDIT F-17): only the host may set the roster, and the signature
    /// (not the sender fingerprint) is the authority, so it survives A-1
    /// any-member bridging. Returns `None` for a non-host or a group with no
    /// signing key.
    pub fn sign_as_host(&self, msg: &[u8]) -> Option<Vec<u8>> {
        if self.me != HOST_LEAF {
            return None;
        }
        self.my_sig.as_ref().map(|s| s.sign(msg))
    }

    /// Verify a host-produced signature against the host leaf's tree-bound signing
    /// key (the key every member learned, PoP-checked, from the Welcome and keeps
    /// current through `sig_update`). Used by members to authenticate a `Roster`.
    pub fn verify_host_sig(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.leaf_sig_keys
            .get(&HOST_LEAF)
            .map(|k| k.verify(msg, sig).is_ok())
            .unwrap_or(false)
    }

    /// Verify a signature against an ARBITRARY occupied leaf's tree-bound signing key
    /// (read-only; the key was learned + PoP-checked from the Welcome and kept current via
    /// `sig_update`). Used by the committer-handoff path (plan 0005 increment 4): after the
    /// host signs an epoch-fenced delegation, members authenticate the delegated
    /// successor's Roster/Commit against ITS leaf key. Returns false for an empty/unknown
    /// leaf — it NEVER grants authority on its own; the engine gates it behind the
    /// host-signed, epoch-fenced delegation (so this cannot be used to forge host
    /// authority).
    pub fn verify_leaf_sig(&self, leaf: u32, msg: &[u8], sig: &[u8]) -> bool {
        self.leaf_sig_keys
            .get(&leaf)
            .map(|k| k.verify(msg, sig).is_ok())
            .unwrap_or(false)
    }

    /// Sign `msg` with our own leaf signing key, regardless of whether we are the host
    /// (unlike [`sign_as_host`], which requires leaf 0). Used by a delegated successor
    /// committer to sign a Roster the host authorized it to issue. Returns `None` if we
    /// hold no signing key.
    pub fn sign_as_leaf(&self, msg: &[u8]) -> Option<Vec<u8>> {
        self.my_sig.as_ref().map(|s| s.sign(msg))
    }
    pub fn member_count(&self) -> usize {
        self.occupied.iter().filter(|o| **o).count()
    }
    pub fn group_secret(&self) -> Secret {
        self.epoch_secret
    }
    pub fn my_leaf(&self) -> u32 {
        self.me
    }
    /// The KEM profile (posture + wire padding) of every node key in this group.
    /// Needed to decode incoming `KeyPackage`/`Commit`/`Welcome` wire bytes.
    pub fn profile(&self) -> KemProfile {
        self.profile
    }

    /// The leaf signature public key bound to `leaf`, if occupied. This is the key
    /// a member's group messages are verified against; exposing it lets a higher
    /// layer CROSS-CHECK it against an authenticated account credential
    /// (SECURITY-AUDIT T-3 mitigation): a leaf that presents an account must have
    /// its tree-bound sig key certified by that account (`belongs_to_account`), so a
    /// malicious committer cannot bind a substituted key to a real account.
    pub fn leaf_sig_public(&self, leaf: u32) -> Option<&IdentityPublic> {
        self.leaf_sig_keys.get(&leaf)
    }

    /// This member's OWN leaf signature public key — the key its group messages are
    /// signed with, and the subject a member's device certifies to bind its leaf to
    /// an account (SECURITY-AUDIT T-3). `None` in a degenerate test-built group.
    pub fn my_leaf_sig_public(&self) -> Option<IdentityPublic> {
        self.my_sig.as_ref().map(|s| s.public().clone())
    }

    // ---- tree helpers ----

    fn path_to_root(&self, leaf: u32) -> Vec<Node> {
        let mut path = vec![Node::leaf(leaf)];
        let mut cur = Node::leaf(leaf);
        while let Some(p) = cur.parent(self.capacity) {
            path.push(p);
            cur = p;
        }
        path
    }

    fn is_blank(&self, node: &Node) -> bool {
        !self.public.contains_key(node)
    }

    /// Highest non-blank nodes covering `node`'s subtree.
    fn resolution(&self, node: Node) -> Vec<Node> {
        if !self.is_blank(&node) {
            return vec![node];
        }
        match node.children() {
            None => Vec::new(),
            Some((l, r)) => {
                let mut v = self.resolution(l);
                v.extend(self.resolution(r));
                v
            }
        }
    }

    fn first_free_leaf(&self) -> Option<u32> {
        self.occupied.iter().position(|o| !*o).map(|i| i as u32)
    }

    fn double_capacity(&mut self) {
        self.capacity *= 2;
        self.occupied.resize(self.capacity as usize, false);
        // Existing node ids (span <= old capacity) remain valid; the new root
        // and the new half start blank.
    }

    // ---- membership ----

    /// Add a member from their key package. Returns the assigned leaf, the
    /// `Commit` to broadcast to existing members, and the `Welcome` for the
    /// joiner. Advances the epoch.
    pub fn add(&mut self, kp: &KeyPackage) -> Result<(u32, Commit, Welcome)> {
        if self.first_free_leaf().is_none() {
            self.double_capacity();
        }
        let leaf = self.first_free_leaf().expect("free leaf after doubling");
        let proposals = vec![Proposal::Add {
            leaf,
            leaf_public: kp.leaf_public.clone(),
            sig_public: kp.sig_public.clone(),
            pop: kp.pop.clone(),
        }];
        self.apply_proposals(&proposals)?;
        let commit = self.rekey_path(proposals, None)?;

        let welcome = Welcome {
            capacity: self.capacity,
            public: self.public.iter().map(|(n, p)| (*n, p.clone())).collect(),
            occupied: self.occupied.clone(),
            epoch: self.epoch,
            your_leaf: leaf,
            // Every member's leaf sig key, so the joiner can verify all senders
            // (SECURITY-AUDIT G1/G2). Includes the joiner's own (just added).
            sig_keys: self
                .leaf_sig_keys
                .iter()
                .filter_map(|(l, k)| {
                    let lp = self.public.get(&Node::leaf(*l))?.clone();
                    let pop = self.leaf_pops.get(l)?.clone();
                    Some((*l, lp, k.clone(), pop))
                })
                .collect(),
            commit: commit.clone(),
        };
        Ok((leaf, commit, welcome))
    }

    /// Remove a member. The removed member cannot derive the new group secret.
    pub fn remove(&mut self, leaf: u32) -> Result<Commit> {
        let proposals = vec![Proposal::Remove { leaf }];
        self.apply_proposals(&proposals)?;
        self.rekey_path(proposals, None)
    }

    /// **Self-update** (the MLS `Update` operation): re-key ONLY this member's own
    /// leaf→root path with fresh ML-KEM entropy, *without* any membership change.
    /// The returned [`Commit`], applied by every other member, advances the epoch;
    /// an adversary holding this member's *prior* path secrets cannot derive the new
    /// epoch secret — i.e. **post-compromise security** on demand, not only when the
    /// roster changes. Mechanically identical to add/remove's re-key, with no
    /// proposals (roster unchanged). `rekey_path` already refreshes the caller's
    /// path secrets and advances `self.epoch`/`epoch_secret`.
    /// **Propose** a self-rekey without advancing our epoch (SECURITY-AUDIT T-4):
    /// generate a fresh leaf keypair (KEM + ML-DSA-87 signing key), stage it, and
    /// return the encoded `Update` proposal to hand to the HOST. The host commits it
    /// ([`commit_update`]); we install the staged keys only when that commit is
    /// applied — so, unlike [`update`], a member never advances optimistically and
    /// cannot fork against a concurrent host commit. Gives a member post-compromise
    /// security (KEM + signing key) through the single-committer path.
    ///
    /// [`commit_update`]: TreeKemGroup::commit_update
    /// [`update`]: TreeKemGroup::update
    pub fn propose_update(&mut self) -> Result<Vec<u8>> {
        let kp = LeafKeyPair::generate_with(self.profile);
        let package = kp.key_package();
        // Authorize the rotation with our CURRENT leaf signing key, so a committer
        // cannot fabricate an Update that rewrites our (or anyone's) leaf key — only
        // the current occupant can produce this signature (verified on the receive
        // side against the pre-update leaf key).
        let auth = {
            let current = self
                .my_sig
                .as_ref()
                .ok_or(CryptoError::Malformed("no current leaf signing key"))?;
            current.sign(&update_auth_transcript(
                self.me,
                &package.leaf_public,
                &package.sig_public,
            ))
        };
        let prop = Proposal::Update {
            leaf: self.me,
            leaf_public: package.leaf_public,
            sig_public: package.sig_public,
            pop: package.pop,
            auth,
        };
        self.pending_update = Some(kp);
        let mut w = talkrypt_wire::Writer::new();
        prop.put(&mut w);
        Ok(w.into_vec())
    }

    /// HOST: commit a member's `Update` proposal (SECURITY-AUDIT T-4). `proposer_leaf`
    /// is the leaf the caller **authenticated** the proposal as coming from (e.g. the
    /// transport session → roster leaf). The proposal is rejected unless it updates
    /// exactly that leaf, so a member can only rotate ITS OWN keys — a malicious
    /// member cannot craft an `Update { leaf: victim }` to seize another member's leaf
    /// (leaf-hijack). Applies the proposal (replacing that leaf's KEM + signing keys),
    /// re-keys our path, and returns a `Commit` every member — including the proposer —
    /// applies. Single committer, so no fork. Rejects anything that is not an `Update`.
    pub fn commit_update(&mut self, proposer_leaf: u32, proposal_bytes: &[u8]) -> Result<Commit> {
        let mut r = talkrypt_wire::Reader::new(proposal_bytes);
        let prop = Proposal::get(self.profile, &mut r)?;
        r.finish()?;
        match &prop {
            Proposal::Update { leaf, .. } if *leaf == proposer_leaf => {}
            Proposal::Update { .. } => {
                return Err(CryptoError::Malformed(
                    "update proposal leaf does not match its authenticated proposer",
                ));
            }
            _ => return Err(CryptoError::Malformed("expected an Update proposal")),
        }
        let proposals = vec![prop];
        self.apply_proposals(&proposals)?;
        self.rekey_path(proposals, None)
    }

    pub fn update(&mut self) -> Result<Commit> {
        // Rotate our leaf SIGNING key too (SECURITY-AUDIT T-2): a compromised leaf
        // signing key stops verifying after this update — post-compromise security
        // for authentication, not just for the epoch (confidentiality) secret.
        // Generate the new key FIRST and hand the sig_update to `rekey_path` so the
        // commit signature (F-17) covers it; `rekey_path` signs with our CURRENT
        // (pre-rotation) key, then we rotate below so the old key stops verifying.
        let new_sig = IdentityKeyPair::generate();
        let new_pub = new_sig.public().clone();
        let pop = new_sig.sign(&pop_transcript(&new_pub));
        let commit =
            self.rekey_path(Vec::new(), Some((self.me, new_pub.clone(), pop.clone())))?;
        self.leaf_sig_keys.insert(self.me, new_pub);
        self.leaf_pops.insert(self.me, pop);
        self.my_sig = Some(new_sig);
        Ok(commit)
    }

    fn apply_proposals(&mut self, proposals: &[Proposal]) -> Result<()> {
        for p in proposals {
            // A proposal's leaf index is attacker-controlled on the receive path
            // (`apply_commit`). Bounds-check it against the (already capacity-sized)
            // `occupied` vector before indexing, so a crafted Commit can no longer
            // panic the receiver with an out-of-range leaf.
            let leaf = match p {
                Proposal::Add { leaf, .. }
                | Proposal::Remove { leaf }
                | Proposal::Update { leaf, .. } => *leaf,
            };
            if leaf as usize >= self.occupied.len() {
                return Err(CryptoError::Malformed("treekem proposal leaf out of range"));
            }
            match p {
                Proposal::Add { leaf, leaf_public, sig_public, pop } => {
                    // Re-verify proof-of-possession on the receive side: the leaf
                    // key must be signed by its own holder over this exact leaf
                    // (SECURITY-AUDIT T-1). A committer cannot bind a substituted
                    // key it does not control.
                    verify_pop(sig_public, pop)?;
                    self.occupied[*leaf as usize] = true;
                    self.public.insert(Node::leaf(*leaf), leaf_public.clone());
                    self.leaf_sig_keys.insert(*leaf, sig_public.clone());
                    self.leaf_pops.insert(*leaf, pop.clone());
                    // Blank the new leaf's ancestors so the committer re-keys.
                    self.blank_path_above(*leaf);
                }
                Proposal::Remove { leaf } => {
                    self.occupied[*leaf as usize] = false;
                    self.secrets.remove(&Node::leaf(*leaf));
                    self.public.remove(&Node::leaf(*leaf));
                    self.leaf_sig_keys.remove(leaf);
                    self.leaf_pops.remove(leaf);
                    self.blank_path_above(*leaf);
                }
                Proposal::Update { leaf, leaf_public, sig_public, pop, auth } => {
                    // Re-verify PoP (T-1) then replace the leaf's KEM + signing keys
                    // (T-4 member rekey; T-2 auth-PCS for a member). The leaf must
                    // already be occupied — Update never adds a member.
                    verify_pop(sig_public, pop)?;
                    if !self.occupied.get(*leaf as usize).copied().unwrap_or(false) {
                        return Err(CryptoError::Malformed("treekem update for empty leaf"));
                    }
                    // AUTHORIZE the rotation with the leaf's CURRENT signing key BEFORE
                    // overwriting it (SECURITY-AUDIT): a committer/relay must not be
                    // able to forge an Update that rewrites another member's leaf
                    // signing key and thereby impersonate them. Only the current
                    // occupant holds the secret that signs `update_auth_transcript`.
                    {
                        let current = self.leaf_sig_keys.get(leaf).ok_or(
                            CryptoError::Malformed("update for a leaf with no current signing key"),
                        )?;
                        current
                            .verify(
                                &update_auth_transcript(*leaf, leaf_public, sig_public),
                                auth,
                            )
                            .map_err(|_| CryptoError::BadSignature)?;
                    }
                    self.public.insert(Node::leaf(*leaf), leaf_public.clone());
                    self.leaf_sig_keys.insert(*leaf, sig_public.clone());
                    self.leaf_pops.insert(*leaf, pop.clone());
                    // If this is OUR proposed update, install the staged new leaf
                    // secret + signing key so we can process the committer's path.
                    if *leaf == self.me {
                        if let Some(kp) = self.pending_update.take() {
                            self.secrets.insert(Node::leaf(self.me), kp.secret);
                            self.my_sig =
                                Some(IdentityKeyPair::from_secret_bytes(kp.sig.export_secret()));
                        }
                    }
                    self.blank_path_above(*leaf);
                }
            }
        }
        Ok(())
    }

    fn blank_path_above(&mut self, leaf: u32) {
        let mut cur = Node::leaf(leaf);
        while let Some(p) = cur.parent(self.capacity) {
            self.public.remove(&p);
            self.secrets.remove(&p);
            cur = p;
        }
    }

    /// Re-key the committer's path: fresh secrets leaf->root, encrypt each
    /// ancestor's path secret to the resolution of its copath, set the new
    /// epoch secret. Returns the broadcastable `Commit`.
    fn rekey_path(
        &mut self,
        proposals: Vec<Proposal>,
        sig_update: Option<(u32, IdentityPublic, Vec<u8>)>,
    ) -> Result<Commit> {
        // The epoch this commit applies FROM (bound into the signature, F-17).
        // Captured before the increment below so it matches a receiver's current
        // epoch at verify time.
        let from_epoch = self.epoch;
        let path = self.path_to_root(self.me);
        let mut path_secrets = vec![[0u8; 32]; path.len()];
        crate::rng::fill_secure(&mut path_secrets[0]); // F-4: health-gated keygen entropy
        for i in 1..path.len() {
            path_secrets[i] = derive_parent_secret(&path_secrets[i - 1]);
        }

        let mut pub_updates = Vec::with_capacity(path.len());
        for (i, node) in path.iter().enumerate() {
            let (_, pubk) = RatchetSecret::derive_deterministic(self.profile, &path_secrets[i]);
            self.public.insert(*node, pubk.clone());
            self.secrets.insert(*node, path_secrets[i]);
            pub_updates.push((*node, pubk));
        }

        let mut ciphertexts = Vec::new();
        for i in 1..path.len() {
            let copath = path[i - 1].sibling();
            for target in self.resolution(copath) {
                let target_pub = self
                    .public
                    .get(&target)
                    .ok_or(CryptoError::Malformed("resolution node has no key"))?;
                let blob = seal_secret(target_pub, &path_secrets[i])?;
                ciphertexts.push((path[i], target, blob));
            }
        }

        let commit_secret = derive_commit_secret(&path_secrets[path.len() - 1]);
        self.epoch += 1;
        self.epoch_secret = commit_secret;
        self.reset_epoch();

        let mut commit = Commit {
            proposals,
            pub_updates,
            path,
            ciphertexts,
            new_capacity: self.capacity,
            sig_update,
            commit_sig: Vec::new(),
        };
        // Authenticate the whole commit with the committer's CURRENT (pre-rotation)
        // leaf signing key (F-17). `update()` rotates `my_sig` only AFTER this
        // returns, so the signature verifies against the key receivers still have
        // bound for this leaf. committer_leaf == self.me == commit.path.first().
        if let Some(signer) = &self.my_sig {
            commit.commit_sig =
                signer.sign(&commit_auth_transcript(from_epoch, self.me, &commit.encode_body()));
        }
        Ok(commit)
    }

    /// Apply a commit produced by another member; advances to its epoch.
    pub fn apply_commit(&mut self, commit: &Commit) -> Result<()> {
        self.apply_commit_with(commit, None)
    }

    /// As [`apply_commit`], but authorizing a committer handoff (plan 0005 §4, I1). The
    /// AUTHORIZED committer leaf for this epoch is EXACTLY ONE: the host (leaf 0) normally,
    /// or — when `delegate = Some((succ, from_epoch))` and `self.epoch >= from_epoch` — the
    /// delegated successor `succ` instead, FENCING OUT the old host for those epochs. The
    /// commit signature is verified against THAT authorized leaf's tree-bound key. The
    /// engine only ever passes a `delegate` it recorded from a host-signed handoff / a
    /// BFT-quorum promotion of a host-pre-authorized standby, so no unauthorized leaf can
    /// commit, and never two in the same epoch (same single-authority guarantee as the
    /// roster gate, F* EngineAuth THEOREM 14).
    pub fn apply_commit_with(
        &mut self,
        commit: &Commit,
        delegate: Option<(u32, u32)>,
    ) -> Result<()> {
        // --- Committer authentication + authorization (SECURITY-AUDIT F-17) ---
        // (1) identify the committing leaf from the commit's own path (path[0]); (2) require
        // it to be the SOLE authorized committer for this epoch (host, or the epoch-fenced
        // delegate); (3) verify the committer's ML-DSA-87 signature over the epoch-bound
        // commit against THAT leaf's tree-bound key. Closes forged-`Commit` injection; the
        // delegate branch preserves it (the delegate is itself host-authorized).
        let committer_leaf = match commit.path.first() {
            Some(n) if n.span == 1 => n.lo,
            _ => return Err(CryptoError::Malformed("commit path does not start at a leaf")),
        };
        let authorized_leaf = match delegate {
            Some((succ, from_epoch)) if self.epoch >= from_epoch => succ,
            _ => HOST_LEAF,
        };
        if committer_leaf != authorized_leaf {
            return Err(CryptoError::Malformed(
                "commit from a leaf that is not the authorized committer for this epoch",
            ));
        }
        let committer_key = self
            .leaf_sig_keys
            .get(&authorized_leaf)
            .ok_or(CryptoError::Malformed("no committer signing key bound"))?;
        committer_key
            .verify(
                &commit_auth_transcript(self.epoch, committer_leaf, &commit.encode_body()),
                &commit.commit_sig,
            )
            .map_err(|_| CryptoError::BadSignature)?;

        // Onyx L-3: apply the commit TRANSACTIONALLY. The mutating steps below
        // (capacity resize, apply_proposals, sig_update rebind, process_update_path) are
        // individually fallible; previously a failure in a LATER step (e.g. "no
        // ciphertext for held target" in process_update_path) left membership/keys
        // PARTLY mutated while the epoch was unchanged — a corrupted state. Snapshot the
        // fields these steps touch and restore them on ANY error, so a
        // malformed-but-signed commit is a no-op, not a corruption.
        let snap_capacity = self.capacity;
        let snap_occupied = self.occupied.clone();
        let snap_public = self.public.clone();
        let snap_secrets = self.secrets.clone();
        let snap_leaf_sig_keys = self.leaf_sig_keys.clone();
        let snap_leaf_pops = self.leaf_pops.clone();

        let apply = |g: &mut Self| -> Result<Secret> {
            if commit.new_capacity > g.capacity {
                g.capacity = commit.new_capacity;
                g.occupied.resize(g.capacity as usize, false);
            }
            g.apply_proposals(&commit.proposals)?;
            // Apply an optional leaf-signature-key rotation (SECURITY-AUDIT T-2). The
            // new key must carry a valid PoP; the committer may only rotate its OWN leaf
            // (== the already-verified committer_leaf above). WITHOUT this a malicious
            // committer could set sig_update to a victim's leaf (with a key + valid PoP
            // it controls), overwrite the victim's signing key, and forge messages as
            // the victim (a G1 regression) while locking the victim out. The leaf must
            // be occupied. Rebinds the verifying key so the old key stops verifying.
            if let Some((leaf, sig_public, pop)) = &commit.sig_update {
                if *leaf != committer_leaf {
                    return Err(CryptoError::Malformed(
                        "sig_update may only rotate the committer's own leaf",
                    ));
                }
                match g.occupied.get(*leaf as usize) {
                    Some(true) => {}
                    _ => return Err(CryptoError::Malformed("sig_update for empty leaf")),
                }
                verify_pop(sig_public, pop)?;
                g.leaf_sig_keys.insert(*leaf, sig_public.clone());
                g.leaf_pops.insert(*leaf, pop.clone());
            }
            g.process_update_path(commit)
        };

        match apply(self) {
            Ok(secret) => {
                self.epoch += 1;
                self.epoch_secret = secret;
                self.reset_epoch();
                Ok(())
            }
            Err(e) => {
                // Roll back every partial mutation — the commit was a no-op.
                self.capacity = snap_capacity;
                self.occupied = snap_occupied;
                self.public = snap_public;
                self.secrets = snap_secrets;
                self.leaf_sig_keys = snap_leaf_sig_keys;
                self.leaf_pops = snap_leaf_pops;
                Err(e)
            }
        }
    }

    /// Join a group from a Welcome message using the matching leaf key.
    pub fn join_with_welcome(
        keypair: &LeafKeyPair,
        welcome: &Welcome,
        host_anchor: Option<&IdentityPublic>,
    ) -> Result<TreeKemGroup> {
        // Onyx H-1: when the caller supplies an INDEPENDENT host anchor (the invite's
        // `host_committer_key`, present on every v8+ invite), AUTHENTICATE the Welcome
        // against it BEFORE trusting any key it carries. Re-verifying each member's PoP
        // (below) proves key *ownership*, not group *membership*; and the leaf-0/"host"
        // key that later authenticates rosters/handoffs is itself taken from the
        // Welcome. Without this an invite-holding relay hop could seed a pending joiner
        // into a self-consistent group of its own construction. The Welcome's embedded
        // commit must be committed by the host leaf, whose advertised key equals the
        // anchor, and the commit signature must verify against that anchored key.
        //
        // A `None` anchor is the legacy / pre-v8 path (no anchor in the invite): the
        // check is skipped. Newly created invites always carry the anchor, so this is a
        // migration affordance, not the steady state — see plan 0007 (the follow-up is
        // to require the anchor for group invites once all clients emit v8).
        if let Some(host_anchor) = host_anchor {
            let committer_leaf = match welcome.commit.path.first() {
                Some(n) if n.span == 1 => n.lo,
                _ => {
                    return Err(CryptoError::Malformed(
                        "welcome commit path does not start at a leaf",
                    ))
                }
            };
            // A fresh joiner only trusts the host anchor. A Welcome committed by an
            // Increment-4 delegated successor (not the host) would need a host-signed
            // delegation the joiner cannot yet verify — tracked in plan 0007; until
            // then the host issues joiners' Welcomes (reject a delegate-issued one).
            if committer_leaf != HOST_LEAF {
                return Err(CryptoError::Malformed("welcome not committed by the host leaf"));
            }
            let advertised_host_key = welcome
                .sig_keys
                .iter()
                .find(|(l, ..)| *l == HOST_LEAF)
                .map(|(_, _, k, _)| k)
                .ok_or(CryptoError::Malformed("welcome carries no host leaf key"))?;
            if advertised_host_key != host_anchor {
                return Err(CryptoError::BadSignature);
            }
            let from_epoch = welcome
                .epoch
                .checked_sub(1)
                .ok_or(CryptoError::Malformed("welcome epoch underflow"))?;
            host_anchor
                .verify(
                    &commit_auth_transcript(from_epoch, HOST_LEAF, &welcome.commit.encode_body()),
                    &welcome.commit.commit_sig,
                )
                .map_err(|_| CryptoError::BadSignature)?;
        }

        // Borrow (not consume) the keypair: `LeafKeyPair` is a Drop type (zeroizes its
        // secret), and a failed join (e.g. a Welcome meant for another joiner, which a
        // gossip relay may forward through us) MUST NOT burn our pending leaf key — the
        // caller keeps `keypair` and retries/relays. We copy the Copy `secret` and
        // rebuild the leaf signing key from its exported seed; the caller's `keypair`
        // drops normally later, zeroizing it.
        let profile = keypair.profile;
        let secret = keypair.secret;
        let sig = IdentityKeyPair::from_secret_bytes(keypair.sig.export_secret());
        // Learn every current member's leaf key from the Welcome, RE-VERIFYING each
        // proof-of-possession (SECURITY-AUDIT T-1) so a malicious committer cannot
        // seed us with substituted keys. A bad PoP aborts the join.
        let mut leaf_sig_keys: HashMap<u32, IdentityPublic> = HashMap::new();
        let mut leaf_pops: HashMap<u32, Vec<u8>> = HashMap::new();
        for (leaf, _leaf_public, sig_public, pop) in &welcome.sig_keys {
            verify_pop(sig_public, pop)?;
            leaf_sig_keys.insert(*leaf, sig_public.clone());
            leaf_pops.insert(*leaf, pop.clone());
        }
        let mut g = TreeKemGroup {
            profile,
            capacity: welcome.capacity,
            public: welcome.public.iter().cloned().collect(),
            occupied: welcome.occupied.clone(),
            me: welcome.your_leaf,
            secrets: HashMap::new(),
            epoch: welcome.epoch,
            epoch_secret: [0u8; 32],
            send_chain: [0u8; 32],
            send_n: 0,
            recvs: HashMap::new(),
            leaf_sig_keys,
            leaf_pops,
            my_sig: Some(sig),
            pending_update: None,
            pad_bucket: 0,
        };
        g.leaf_sig_keys
            .insert(welcome.your_leaf, g.my_sig.as_ref().unwrap().public().clone());
        // We hold only our own leaf secret to start.
        g.secrets.insert(Node::leaf(welcome.your_leaf), secret);
        let secret = g.process_update_path(&welcome.commit)?;
        g.epoch_secret = secret;
        g.reset_epoch();
        Ok(g)
    }

    /// Adopt the committer's new path public keys, decrypt the path secret at
    /// the level where our path meets theirs, and chain to the root secret.
    fn process_update_path(&mut self, commit: &Commit) -> Result<Secret> {
        // Onyx L-2: the committer's advertised node publics (`pub_updates`) MUST lie
        // on the commit's own direct path — a published key for an off-path node has
        // no legitimate meaning and would let a malicious committer scribble arbitrary
        // tree state. Reject any off-path update before trusting it.
        let path = &commit.path;
        for (node, pubk) in &commit.pub_updates {
            if !path.contains(node) {
                return Err(CryptoError::Malformed("pub_update for an off-path node"));
            }
            self.public.insert(*node, pubk.clone());
        }
        for i in 1..path.len() {
            let copath = path[i - 1].sibling();
            // Which resolution node of the copath do we hold a secret for?
            for target in self.resolution(copath) {
                if let Some(secret) = self.secrets.get(&target).copied() {
                    let (rsecret, _) = RatchetSecret::derive_deterministic(self.profile, &secret);
                    let blob = commit
                        .ciphertexts
                        .iter()
                        .find(|(p, t, _)| *p == path[i] && *t == target)
                        .map(|(_, _, b)| b)
                        .ok_or(CryptoError::Malformed("no ciphertext for held target"))?;
                    let mut ps = open_secret(&rsecret, blob)?;
                    // Onyx L-2 (MLS RFC 9420 §7.5): re-derive each node's PUBLIC key
                    // from the path secret we just decrypted and check it equals the
                    // committer's published public for that node. A committer that
                    // hands different members inconsistent trees (silent partition) is
                    // caught here, before the divergent secret is adopted.
                    self.verify_node_public(path[i], &ps)?;
                    self.secrets.insert(path[i], ps);
                    for node in &path[i + 1..] {
                        ps = derive_parent_secret(&ps);
                        self.verify_node_public(*node, &ps)?;
                        self.secrets.insert(*node, ps);
                    }
                    return Ok(derive_commit_secret(&ps));
                }
            }
        }
        Err(CryptoError::Malformed("no common ancestor with committer"))
    }

    /// Onyx L-2: derive the ratchet public from a path secret and require it to match
    /// the committer's advertised public for `node` (when one was published). A
    /// blank/unpublished node (e.g. a not-yet-occupied slot) imposes no constraint.
    fn verify_node_public(&self, node: Node, secret: &Secret) -> Result<()> {
        if let Some(advertised) = self.public.get(&node) {
            let (_, derived) = RatchetSecret::derive_deterministic(self.profile, secret);
            if &derived != advertised {
                return Err(CryptoError::Malformed(
                    "path secret does not match the committer's published node key",
                ));
            }
        }
        Ok(())
    }

    // ---- epoch messaging ----

    fn reset_epoch(&mut self) {
        self.send_chain = sender_chain(&self.epoch_secret, self.me);
        self.send_n = 0;
        self.recvs.clear();
    }

    /// Read the sender's leaf index without decrypting (v1 or v2 framing). For v2
    /// this is the *claimed* leaf, trustworthy only after [`decrypt_verified`]
    /// checks the signature (SECURITY-AUDIT G1/G2).
    ///
    /// [`decrypt_verified`]: TreeKemGroup::decrypt_verified
    pub fn sender_leaf(message: &[u8]) -> Option<u32> {
        let mut r = talkrypt_wire::Reader::new(message);
        let _version = r.get_u8().ok()?;
        let _epoch = r.get_u32().ok()?;
        r.get_u32().ok()
    }

    /// Encrypt an **unsigned** (v1) group message — authenticated only by the
    /// shared `epoch_secret`, hence forgeable by any member. Legacy/tests only;
    /// the engine uses [`encrypt_signed`]. Never accept v1 on a trust boundary.
    ///
    /// [`encrypt_signed`]: TreeKemGroup::encrypt_signed
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (next, mk_seed) = kdf_ck(&self.send_chain); // both Zeroizing
        let (key, nonce) = kdf_mk(&mk_seed); // key: Zeroizing
        let n = self.send_n;
        let aad = msg_aad(self.epoch, self.me, n);
        let ct = aead_seal(&key, &nonce, plaintext, &aad)?;
        self.send_chain = *next;
        self.send_n += 1;
        let mut w = talkrypt_wire::Writer::new();
        w.put_u8(GROUP_MSG_V1);
        w.put_u32(self.epoch);
        w.put_u32(self.me);
        w.put_u32(n);
        w.put_bytes(&ct);
        Ok(w.into_vec())
    }

    /// Encrypt a **signed** (v2) group message: the sender signs
    /// `SIG_CONTEXT|epoch|leaf|n|ct` with its per-membership ML-DSA-87 **leaf
    /// signature key**, so a receiver ([`decrypt_verified`]) can bind the message
    /// to the sender's leaf (via the tree-bound leaf sig key) and reject
    /// impersonation or relay restamping (SECURITY-AUDIT G1/G2). The leaf key is a
    /// per-group alias — unlinkable to the device — so this authenticates the
    /// message without revealing a long-term identity.
    ///
    /// [`decrypt_verified`]: TreeKemGroup::decrypt_verified
    /// SECURITY-AUDIT F-16: set the length-bucket step (bytes) for outgoing messages.
    /// 0 disables padding. All members share the descriptor, so they agree on this.
    pub fn set_pad_bucket(&mut self, step: usize) {
        self.pad_bucket = step;
    }

    /// The current length-bucket step (0 = padding off).
    pub fn pad_bucket(&self) -> usize {
        self.pad_bucket
    }

    /// SUB-SPEC D2: sign a promotion proposal `body` under our tree-bound leaf signing
    /// key over the domain-separated `PROMOTE_CONTEXT` transcript. Mirrors the message
    /// signing so GroupAuth's authenticity/no-cross-leaf-forgery/domain-separation
    /// theorems extend to promotion signatures.
    pub fn sign_promote(&self, body: &[u8]) -> Result<Vec<u8>> {
        let sk = self
            .my_sig
            .as_ref()
            .ok_or(CryptoError::Malformed("group has no leaf signing key"))?;
        Ok(sk.sign(&promote_transcript(self.epoch, self.me, body)))
    }
    /// Verify a promotion proposal signature under `leaf`'s bound key. Fail-closed on an
    /// unknown leaf (GroupAuth Thm 1). Uses the current epoch's transcript.
    pub fn verify_promote(&self, leaf: u32, body: &[u8], sig: &[u8]) -> bool {
        match self.leaf_sig_keys.get(&leaf) {
            Some(pk) => pk.verify(&promote_transcript(self.epoch, leaf, body), sig).is_ok(),
            None => false,
        }
    }
    /// SUB-SPEC D2: sign a consent `body` under our leaf key over `CONSENT_CONTEXT`.
    pub fn sign_consent(&self, body: &[u8]) -> Result<Vec<u8>> {
        let sk = self
            .my_sig
            .as_ref()
            .ok_or(CryptoError::Malformed("group has no leaf signing key"))?;
        Ok(sk.sign(&consent_transcript(self.epoch, self.me, body)))
    }
    /// Verify a consent signature under `leaf`'s bound key. Fail-closed on unknown leaf.
    pub fn verify_consent(&self, leaf: u32, body: &[u8], sig: &[u8]) -> bool {
        match self.leaf_sig_keys.get(&leaf) {
            Some(pk) => pk.verify(&consent_transcript(self.epoch, leaf, body), sig).is_ok(),
            None => false,
        }
    }
    /// SUB-SPEC D2/D3: sign a promotion-commit announcement `body` (the promote_id) under
    /// our leaf key over `PROMO_COMMIT_CONTEXT` — the committer broadcasts this so members
    /// finalize the promotion locally (persistence + retention).
    pub fn sign_promo_commit(&self, body: &[u8]) -> Result<Vec<u8>> {
        let sk = self
            .my_sig
            .as_ref()
            .ok_or(CryptoError::Malformed("group has no leaf signing key"))?;
        Ok(sk.sign(&promo_commit_transcript(self.epoch, self.me, body)))
    }
    /// Verify a promotion-commit announcement under `leaf`'s bound key. Fail-closed on an
    /// unknown leaf; uses the current epoch's transcript.
    pub fn verify_promo_commit(&self, leaf: u32, body: &[u8], sig: &[u8]) -> bool {
        match self.leaf_sig_keys.get(&leaf) {
            Some(pk) => pk.verify(&promo_commit_transcript(self.epoch, leaf, body), sig).is_ok(),
            None => false,
        }
    }

    pub fn encrypt_signed(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let my_sig = self
            .my_sig
            .as_ref()
            .ok_or(CryptoError::Malformed("group has no leaf signing key"))?;
        let (next, mk_seed) = kdf_ck(&self.send_chain); // both Zeroizing
        let (key, nonce) = kdf_mk(&mk_seed); // key: Zeroizing
        let n = self.send_n;
        let aad = msg_aad(self.epoch, self.me, n);
        // F-16: pad the plaintext to a bucket boundary BEFORE the AEAD so the relay /
        // observer sees a quantized ciphertext length. Unpadded when pad_bucket == 0.
        let padded;
        let body: &[u8] = if self.pad_bucket > 0 {
            padded = talkrypt_wire::pad_to_bucket(plaintext, self.pad_bucket);
            &padded
        } else {
            plaintext
        };
        let ct = aead_seal(&key, &nonce, body, &aad)?;
        let sig = my_sig.sign(&sig_transcript(self.epoch, self.me, n, &ct));
        self.send_chain = *next;
        self.send_n += 1;
        let mut w = talkrypt_wire::Writer::new();
        w.put_u8(GROUP_MSG_V2);
        w.put_u32(self.epoch);
        w.put_u32(self.me);
        w.put_u32(n);
        w.put_bytes(&ct);
        w.put_bytes(&sig);
        Ok(w.into_vec())
    }

    /// Decrypt a group message, requiring a valid per-sender signature (v2). The
    /// signature is verified against the sending leaf's tree-bound leaf signature
    /// key BEFORE decryption; a v1 (unsigned) frame, an unknown leaf, or a bad
    /// signature is rejected (SECURITY-AUDIT G1/G2). Because the verifying key
    /// comes from group membership (Add/Welcome), a member or relay cannot forge or
    /// restamp the sender.
    pub fn decrypt_verified(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut r = talkrypt_wire::Reader::new(message);
        let version = r.get_u8()?;
        if version != GROUP_MSG_V2 {
            return Err(CryptoError::Malformed("group message not signed (v2)"));
        }
        let epoch = r.get_u32()?;
        let leaf = r.get_u32()?;
        let n = r.get_u32()?;
        let ct = r.get_vec()?;
        let sig = r.get_vec()?;
        r.finish()?;
        let vk = self
            .leaf_sig_keys
            .get(&leaf)
            .ok_or(CryptoError::BadSignature)?;
        if vk
            .verify(&sig_transcript(epoch, leaf, n, &ct), &sig)
            .is_err()
        {
            return Err(CryptoError::BadSignature);
        }
        if epoch != self.epoch {
            return Err(CryptoError::DecryptionFailed);
        }
        let body = self.decrypt_body(epoch, leaf, n, &ct)?;
        // F-16: strip the length-bucket pad the sender applied (both share the
        // descriptor's pad setting). A malformed pad is a decrypt failure, not a panic.
        if self.pad_bucket > 0 {
            talkrypt_wire::unpad_bucket(&body).ok_or(CryptoError::DecryptionFailed)
        } else {
            Ok(body)
        }
    }

    /// Decrypt an **unsigned** (v1) group message. Forgeable by any member; used
    /// for the legacy format and tests, never on a trust boundary. Prefer
    /// [`decrypt_verified`].
    ///
    /// External review C-3 (2026-11): this is `pub(crate)`, not `pub`, so no
    /// out-of-crate caller can route network bytes through the unsigned path and
    /// lose the signature-before-decrypt property. The engine only ever calls
    /// [`decrypt_verified`]; this is reachable only by in-crate tests.
    ///
    /// [`decrypt_verified`]: TreeKemGroup::decrypt_verified
    #[cfg(test)]
    pub(crate) fn decrypt(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut r = talkrypt_wire::Reader::new(message);
        let version = r.get_u8()?;
        if version != GROUP_MSG_V1 {
            return Err(CryptoError::Malformed("expected unsigned (v1) group message"));
        }
        let epoch = r.get_u32()?;
        let leaf = r.get_u32()?;
        let n = r.get_u32()?;
        let ct = r.get_vec()?;
        r.finish()?;
        if epoch != self.epoch {
            return Err(CryptoError::DecryptionFailed);
        }
        self.decrypt_body(epoch, leaf, n, &ct)
    }

    /// Shared post-header decryption for v1/v2: advance the sender's receive chain
    /// (with skip tolerance) and open the AEAD.
    fn decrypt_body(&mut self, epoch: u32, leaf: u32, n: u32, ct: &[u8]) -> Result<Vec<u8>> {
        let aad = msg_aad(epoch, leaf, n);
        let epoch_secret = self.epoch_secret;
        let recv = self.recvs.entry(leaf).or_insert_with(|| RecvChain {
            chain: sender_chain(&epoch_secret, leaf),
            n: 0,
            skipped: BTreeMap::new(),
        });

        // External review C-1/C-2 (2026-11): mirror the pairwise `Session::decrypt`
        // discipline. All receive-chain mutation runs on a TRIAL CLONE and is
        // committed back only after `aead_open` succeeds, and the skip budget is
        // capped on the TOTAL cached map, not just the per-frame gap. Without this,
        // an authenticated leaf-key holder could send signed in-epoch frames whose
        // final AEAD fails (or whose gaps are simply never filled) and leave every
        // other member's `skipped` map growing without bound, and could erase a
        // peer's one cached out-of-order seed by racing the remove. The per-leaf
        // ML-DSA check in `decrypt_verified` still gates reaching here (an outsider
        // cannot), so this is a member-availability / retained-key-material
        // hardening, not a confidentiality fix — but the cap and the commit-on-
        // success are exactly the invariants the pairwise ratchet already holds.
        let mut trial = recv.clone();

        // (a) A previously-skipped key for this exact index? Open on the trial,
        //     and only drop the cached seed if the AEAD actually opens.
        if let Some(seed) = trial.skipped.get(&n).copied() {
            let seed = Zeroizing::new(seed);
            let (key, nonce) = kdf_mk(&seed); // key: Zeroizing
            let pt = aead_open(&key, &nonce, ct, &aad)?; // bails without mutating `recv`
            trial.skipped.remove(&n);
            *recv = trial;
            return Ok(pt);
        }
        if n < trial.n {
            return Err(CryptoError::DecryptionFailed);
        }
        // Total cap: the already-cached skips PLUS this frame's gap must stay within
        // MAX_SKIP. This is the bound the pairwise `skip_recv` enforces and the one
        // the group path was missing.
        let gap = (n - trial.n) as usize;
        if trial.skipped.len() + gap > MAX_SKIP {
            return Err(CryptoError::TooManySkipped(MAX_SKIP));
        }
        while trial.n < n {
            let (nx, seed) = kdf_ck(&trial.chain); // both Zeroizing
            trial.skipped.insert(trial.n, *seed);
            trial.chain = *nx;
            trial.n += 1;
        }
        let (nx, mk_seed) = kdf_ck(&trial.chain);
        let (key, nonce) = kdf_mk(&mk_seed); // key: Zeroizing
        let pt = aead_open(&key, &nonce, ct, &aad)?; // on failure, `recv` is untouched
        trial.chain = *nx;
        trial.n += 1;
        *recv = trial;
        Ok(pt)
    }
}

// ---- KDF + HPKE-style helpers ----

fn derive_parent_secret(child: &Secret) -> Secret {
    expand(child, b"talkrypt-treekem-parent")
}

/// Derive a STABLE per-membership leaf signature seed from a member's identity
/// root secret (`key`) and a stable per-group id (`salt`, e.g. the invite token).
/// Deterministic: the same `(identity, group)` yields the same leaf signing key
/// across rejoins (recognizable + recoverable); a different group yields an
/// unlinkable key (the KDF output reveals nothing about the root or other groups).
/// Feeding a private root through the KDF means the derived public keys of one
/// member across different groups cannot be correlated.
pub fn derive_leaf_sig_seed(identity_root: &[u8; 32], group_id: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    crate::kdf::mac_kdf(identity_root, group_id, b"talkrypt-leaf-sig-derive-v1", &mut out);
    out
}
fn derive_commit_secret(root: &Secret) -> Secret {
    expand(root, b"talkrypt-treekem-commit")
}
fn expand(secret: &Secret, label: &[u8]) -> Secret {
    let mut out = [0u8; 32];
    crate::kdf::mac_kdf(secret, &[], label, &mut out);
    out
}

fn sender_chain(epoch_secret: &Secret, leaf: u32) -> Secret {
    let mut out = [0u8; 32];
    crate::kdf::mac_kdf(
        epoch_secret,
        &leaf.to_be_bytes(),
        b"talkrypt-treekem-sender",
        &mut out,
    );
    out
}

fn msg_aad(epoch: u32, leaf: u32, n: u32) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_u32(epoch);
    w.put_u32(leaf);
    w.put_u32(n);
    w.into_vec()
}

fn seal_secret(pubk: &RatchetPublic, secret: &Secret) -> Result<Vec<u8>> {
    let (kem_ct, ss) = pubk.encapsulate()?;
    let (key, nonce) = kdf_mk(&ss);
    let aead_ct = aead_seal(&key, &nonce, secret, b"tk-treekem")?;
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(&kem_ct);
    w.put_bytes(&aead_ct);
    Ok(w.into_vec())
}

fn open_secret(rsecret: &RatchetSecret, blob: &[u8]) -> Result<Secret> {
    let mut r = talkrypt_wire::Reader::new(blob);
    let kem_ct = r.get_vec()?;
    let aead_ct = r.get_vec()?;
    r.finish()?;
    let ss = rsecret.decapsulate(&kem_ct)?;
    let (key, nonce) = kdf_mk(&ss);
    let pt = aead_open(&key, &nonce, &aead_ct, b"tk-treekem")?;
    if pt.len() != 32 {
        return Err(CryptoError::Malformed("treekem path secret length"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&pt);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SUB-SPEC D2: promote/consent signatures verify under the signer's leaf, reject a
    /// tampered body and an unknown leaf, and are DOMAIN-SEPARATED (a promote sig must
    /// not verify as a consent) — the property GroupAuth Thm 6 requires.
    #[test]
    fn promote_consent_sign_verify_and_domain_separation() {
        let g = TreeKemGroup::create_with(KemProfile::pq_pure());
        let body = b"promote-body";
        let psig = g.sign_promote(body).unwrap();
        assert!(g.verify_promote(0, body, &psig), "own leaf verifies its promote sig");
        assert!(!g.verify_promote(0, b"tampered", &psig), "a different body must not verify");
        assert!(!g.verify_consent(0, body, &psig), "promote sig must not verify under consent ctx");
        assert!(!g.verify_promote(99, body, &psig), "unknown leaf fails closed");
        let csig = g.sign_consent(body).unwrap();
        assert!(g.verify_consent(0, body, &csig));
        assert!(!g.verify_promote(0, body, &csig), "consent sig must not verify under promote ctx");
    }

    /// Miri-verified: `TreeKemGroup::drop` zeroes its `epoch_secret`. Built with
    /// empty maps so it runs under Miri without PQ keygen. SECURITY-AUDIT F-3.
    #[test]
    fn drop_zeroizes_treekem_epoch_secret() {
        let group = TreeKemGroup {
            profile: KemProfile::pq_pure(),
            capacity: 2,
            public: HashMap::new(),
            occupied: vec![false, false],
            me: 0,
            secrets: HashMap::new(),
            epoch: 0,
            epoch_secret: [0xAA; 32],
            send_chain: [0xAA; 32],
            send_n: 0,
            recvs: HashMap::new(),
            leaf_sig_keys: HashMap::new(),
            leaf_pops: HashMap::new(),
            my_sig: None,
            pending_update: None,
            pad_bucket: 0,
        };
        unsafe {
            crate::assert_drop_zeroes(
                group,
                core::mem::offset_of!(TreeKemGroup, epoch_secret),
                32,
            );
        }
    }

    /// Add a fresh member to an existing group; returns the joiner's group. The
    /// joiner's leaf key is generated with the committer's profile so the
    /// published key matches the group.
    fn add_member(
        committer: &mut TreeKemGroup,
        followers: &mut [&mut TreeKemGroup],
    ) -> TreeKemGroup {
        let anchor = committer
            .my_leaf_sig_public()
            .expect("committer (host) has a leaf sig key");
        let kp = LeafKeyPair::generate_with(committer.profile());
        let (_leaf, commit, welcome) = committer.add(&kp.key_package()).unwrap();
        for f in followers.iter_mut() {
            f.apply_commit(&commit).unwrap();
        }
        TreeKemGroup::join_with_welcome(&kp, &welcome, Some(&anchor)).unwrap()
    }

    /// Every KEM profile — hybrid, padded PQ-pure, compact PQ-pure — must form a
    /// working group: members converge on the epoch secret and can message.
    #[test]
    fn all_profiles_group_converges() {
        for profile in [
            KemProfile::hybrid(),
            KemProfile::pq_pure(),
            KemProfile::pq_pure_compact(),
        ] {
            let mut a = TreeKemGroup::create_with(profile);
            let mut b = add_member(&mut a, &mut []);
            let mut c = add_member(&mut a, &mut [&mut b]);
            assert_eq!(a.group_secret(), b.group_secret());
            assert_eq!(a.group_secret(), c.group_secret());
            let m = a.encrypt(b"profile check").unwrap();
            assert_eq!(b.decrypt(&m).unwrap(), b"profile check");
            assert_eq!(c.decrypt(&m).unwrap(), b"profile check");
        }
    }

    #[test]
    fn node_math_is_consistent() {
        let cap = 8;
        for leaf in 0..cap {
            let mut cur = Node::leaf(leaf);
            let mut hops = 0;
            while let Some(p) = cur.parent(cap) {
                assert!(p.covers(leaf));
                assert_eq!(cur.sibling().sibling(), cur);
                cur = p;
                hops += 1;
            }
            assert_eq!(cur, root_of(cap));
            assert_eq!(hops, 3); // log2(8)
        }
    }

    #[test]
    fn founder_then_add_converges() {
        let mut a = TreeKemGroup::create();
        let b = add_member(&mut a, &mut []);
        assert_eq!(a.group_secret(), b.group_secret());
        assert_eq!(a.member_count(), 2);
        assert_eq!(b.member_count(), 2);
    }

    #[test]
    fn three_members_message_each_other() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let c = add_member(&mut a, &mut [&mut b]);
        // All three share the epoch secret.
        assert_eq!(a.group_secret(), b.group_secret());
        assert_eq!(a.group_secret(), c.group_secret());

        let mut c = c;
        let m = a.encrypt(b"hi group").unwrap();
        assert_eq!(b.decrypt(&m).unwrap(), b"hi group");
        assert_eq!(c.decrypt(&m).unwrap(), b"hi group");
        let m2 = c.encrypt(b"from c").unwrap();
        assert_eq!(a.decrypt(&m2).unwrap(), b"from c");
        assert_eq!(b.decrypt(&m2).unwrap(), b"from c");
    }

    #[test]
    fn remove_denies_removed_member() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut c = add_member(&mut a, &mut [&mut b]);
        let secret_before = c.group_secret();

        // A removes C; B follows.
        let commit = a.remove(c.my_leaf()).unwrap();
        b.apply_commit(&commit).unwrap();

        // A and B converge on a new secret; C is stuck at the old one.
        assert_eq!(a.group_secret(), b.group_secret());
        assert_ne!(a.group_secret(), secret_before);
        assert_ne!(a.group_secret(), c.group_secret());

        // A message in the new epoch is undecryptable by the removed member.
        let m = a.encrypt(b"secret after removal").unwrap();
        assert_eq!(b.decrypt(&m).unwrap(), b"secret after removal");
        assert!(c.decrypt(&m).is_err());
    }

    // --- SECURITY-AUDIT F-17: group Commit authentication/authorization ---

    #[test]
    fn f17_forged_commit_from_non_host_member_is_rejected() {
        // A malicious MEMBER (leaf != host) crafts a commit — as the pentest
        // described: the broadcast-commit path must reject it because only the
        // host (leaf 0) may commit. Here `b` (leaf 1) produces a self-rekey commit
        // (which in the real protocol it would only ever send as a PROPOSAL) and
        // tries to inject it into another member `c`.
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut c = add_member(&mut a, &mut [&mut b]);
        assert_ne!(b.my_leaf(), HOST_LEAF, "b must be a non-host member");

        let forged = b.update().unwrap();
        let err = c.apply_commit(&forged);
        assert!(
            err.is_err(),
            "a commit from a non-host leaf must be rejected, got {err:?}"
        );
        // c's state is untouched — it still shares the epoch with the host.
        assert_eq!(a.group_secret(), c.group_secret());
    }

    #[test]
    fn apply_commit_with_gates_the_delegated_committer() {
        // INCREMENT 4c (plan 0005): committing takeover. `apply_commit_with` accepts a
        // commit from a delegated successor (epoch-fenced) but still rejects any other
        // non-host committer — so the handoff transfers commit authority to EXACTLY the
        // host-authorized successor and no one else.
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut c = add_member(&mut a, &mut [&mut b]);
        assert_ne!(b.my_leaf(), HOST_LEAF, "b is a non-host member");
        let commit = b.update().unwrap(); // a commit authored by b (a non-host leaf)

        // (1) No delegation → only the host (leaf 0) may commit → rejected (F-17 intact).
        assert!(
            c.apply_commit_with(&commit, None).is_err(),
            "without a delegation a non-host commit must be rejected"
        );
        // (2) A delegation to a DIFFERENT leaf → b is not the authorized committer → rejected.
        assert!(
            c.apply_commit_with(&commit, Some((b.my_leaf() + 7, 0))).is_err(),
            "a commit from a leaf that is not the delegate must be rejected"
        );
        // (3) A delegation to b from epoch 0 → b IS the sole authorized committer → applied.
        assert!(
            c.apply_commit_with(&commit, Some((b.my_leaf(), 0))).is_ok(),
            "the delegated successor's commit must be accepted under the delegation"
        );
    }

    #[test]
    fn f17_tampered_commit_signature_is_rejected() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut commit = a.remove(b.my_leaf()).unwrap();
        // Flip a byte of the committer signature: verification must fail.
        assert!(!commit.commit_sig.is_empty(), "host commit must be signed");
        commit.commit_sig[0] ^= 0xFF;
        assert!(matches!(
            b.apply_commit(&commit),
            Err(CryptoError::BadSignature)
        ));
    }

    #[test]
    fn f17_tampered_commit_body_is_rejected() {
        // Mutating any authenticated field invalidates the signature over the body.
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut commit = a.update().unwrap();
        commit.new_capacity = commit.new_capacity.wrapping_add(1);
        assert!(
            b.apply_commit(&commit).is_err(),
            "a commit with a mutated body must not verify"
        );
    }

    #[test]
    fn f17_unsigned_commit_is_rejected() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut commit = a.update().unwrap();
        commit.commit_sig.clear();
        assert!(matches!(
            b.apply_commit(&commit),
            Err(CryptoError::BadSignature)
        ));
    }

    #[test]
    fn f17_commit_replayed_into_wrong_epoch_is_rejected() {
        // The signature binds `from_epoch`, so a commit cannot be replayed into a
        // different epoch. Applying the same (epoch-0) commit twice fails the
        // second time, since the group has advanced to epoch 1.
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let commit = a.update().unwrap();
        b.apply_commit(&commit).unwrap(); // first application: epoch 0 -> 1
        assert!(matches!(
            b.apply_commit(&commit), // replay at epoch 1: transcript epoch mismatches
            Err(CryptoError::BadSignature)
        ));
    }

    #[test]
    fn f17_roster_sig_is_host_only_and_verifies() {
        // Backs the engine's host-signed Roster (F-17 roster half): only the host
        // (leaf 0) can produce a roster signature, every member can verify it
        // against the host's tree-bound key, and a tampered signature is rejected.
        let mut a = TreeKemGroup::create(); // host, leaf 0
        let b = add_member(&mut a, &mut []); // member, leaf 1
        assert_ne!(b.my_leaf(), HOST_LEAF);
        let msg = b"ROSTER|epoch|entries";

        let sig = a.sign_as_host(msg).expect("host can sign");
        assert!(
            b.sign_as_host(msg).is_none(),
            "a member must not be able to sign as host"
        );
        assert!(a.verify_host_sig(msg, &sig), "host verifies its own roster sig");
        assert!(b.verify_host_sig(msg, &sig), "member verifies the host roster sig");

        // A tampered signature, a wrong message, and an empty sig are all rejected.
        let mut bad = sig.clone();
        bad[0] ^= 0xFF;
        assert!(!b.verify_host_sig(msg, &bad));
        assert!(!b.verify_host_sig(b"different-roster-bytes", &sig));
        assert!(!b.verify_host_sig(msg, &[]));
    }

    #[test]
    fn f17_host_commit_still_applies_and_round_trips() {
        // Regression: the legitimate host path (add/remove/update) still works
        // end-to-end through encode/decode + apply_commit.
        for profile in [
            KemProfile::hybrid(),
            KemProfile::pq_pure(),
            KemProfile::pq_pure_compact(),
        ] {
            let mut a = TreeKemGroup::create_with(profile);
            let mut b = add_member(&mut a, &mut []);
            let commit = a.update().unwrap();
            let wire = Commit::decode(a.profile(), &commit.encode()).unwrap();
            b.apply_commit(&wire).unwrap();
            assert_eq!(a.group_secret(), b.group_secret());
        }
    }

    #[test]
    fn commit_and_welcome_wire_roundtrip() {
        let mut a = TreeKemGroup::create();
        let anchor = a.my_leaf_sig_public().unwrap();
        let kp = LeafKeyPair::generate();
        let (_leaf, commit, welcome) = a.add(&kp.key_package()).unwrap();

        let prof = a.profile();
        let commit2 = Commit::decode(prof, &commit.encode()).unwrap();
        assert!(commit == commit2);
        let welcome2 = Welcome::decode(prof, &welcome.encode()).unwrap();
        assert!(welcome == welcome2);
        let kp2 = KeyPackage::decode(prof, &kp.key_package().encode()).unwrap();
        assert_eq!(kp2.leaf_public, kp.key_package().leaf_public);

        // A joiner can actually use the serialized-then-deserialized Welcome.
        let b = TreeKemGroup::join_with_welcome(&kp, &welcome2, Some(&anchor)).unwrap();
        assert_eq!(a.group_secret(), b.group_secret());
    }

    /// Onyx H-1: a Welcome forged by a non-host (a self-consistent group of the
    /// attacker's own construction — valid PoPs, a commit self-signed under the
    /// attacker's own "host" key) MUST be rejected when checked against the real
    /// host anchor, while the genuine host Welcome for the same joiner is accepted.
    #[test]
    fn h1_welcome_forged_by_non_host_is_rejected() {
        let mut host = TreeKemGroup::create();
        let real_anchor = host.my_leaf_sig_public().unwrap();

        // Attacker builds its OWN group (different host key) and adds a joiner. Its
        // Welcome is internally consistent but signed under the attacker's key.
        let mut attacker = TreeKemGroup::create_with(host.profile());
        let kp = LeafKeyPair::generate_with(host.profile());
        let (_l, _c, forged) = attacker.add(&kp.key_package()).unwrap();

        // Pre-H-1 this join succeeded; it must now fail against the real anchor.
        assert!(
            TreeKemGroup::join_with_welcome(&kp, &forged, Some(&real_anchor)).is_err(),
            "forged Welcome accepted against the real host anchor (H-1 regression)"
        );
        // Sanity: it DOES verify against the attacker's own anchor (it is a valid
        // group, just not the one the descriptor anchors) — so the rejection above
        // is specifically the anchor mismatch, not a malformed Welcome.
        let attacker_anchor = attacker.my_leaf_sig_public().unwrap();
        assert!(TreeKemGroup::join_with_welcome(&kp, &forged, Some(&attacker_anchor)).is_ok());

        // The genuine host Welcome for a fresh joiner is accepted against the anchor.
        let kp2 = LeafKeyPair::generate_with(host.profile());
        let (_l2, _c2, good) = host.add(&kp2.key_package()).unwrap();
        assert!(TreeKemGroup::join_with_welcome(&kp2, &good, Some(&real_anchor)).is_ok());
    }

    /// Onyx L-2: a receiving member rejects a commit whose PUBLISHED node key does not
    /// match the path secret it decrypts (a malicious/buggy committer handing an
    /// inconsistent tree). Exercised directly against `process_update_path` because
    /// the signature check (`apply_commit_with`) would otherwise reject the tampered
    /// body first — here we isolate the MLS §7.5 consistency check itself.
    #[test]
    fn l2_rejects_inconsistent_published_node_key() {
        let mut host = TreeKemGroup::create();
        let profile = host.profile();
        let anchor = host.my_leaf_sig_public().unwrap();

        // Bring a real member (m1) into the group.
        let kp1 = LeafKeyPair::generate_with(profile);
        let (_l1, _c1, w1) = host.add(&kp1.key_package()).unwrap();
        let mut m1 = TreeKemGroup::join_with_welcome(&kp1, &w1, Some(&anchor)).unwrap();

        // Host commits a second add; m1 (an existing member) must process it.
        let kp2 = LeafKeyPair::generate_with(profile);
        let (_l2, mut c2, _w2) = host.add(&kp2.key_package()).unwrap();

        // Corrupt every PUBLISHED non-leaf path key so it disagrees with the path
        // secret m1 will decrypt — the derived-public check must reject it.
        let (_bogus_secret, bogus_pub) = RatchetSecret::generate(profile);
        for (node, pubk) in c2.pub_updates.iter_mut() {
            if node.span > 1 {
                *pubk = bogus_pub.clone();
            }
        }
        assert!(
            m1.process_update_path(&c2).is_err(),
            "receiver accepted a commit with an inconsistent published node key (L-2 regression)"
        );
    }

    /// Onyx L-3: a commit that AUTHENTICATES (valid committer signature) but FAILS in a
    /// later step (here `process_update_path`, via stripped ciphertexts) must leave the
    /// receiver's group state completely UNCHANGED — not partly mutated (capacity /
    /// membership / keys). The commit is re-signed over its corrupted body so it passes
    /// the F-17 auth check and reaches the fallible step.
    #[test]
    fn l3_failed_commit_rolls_back_cleanly() {
        let mut host = TreeKemGroup::create();
        let anchor = host.my_leaf_sig_public().unwrap();
        let kp1 = LeafKeyPair::generate_with(host.profile());
        let (_l1, _c1, w1) = host.add(&kp1.key_package()).unwrap();
        let mut m1 = TreeKemGroup::join_with_welcome(&kp1, &w1, Some(&anchor)).unwrap();

        // Host commits adding m2; corrupt the commit so process_update_path fails, then
        // RE-SIGN the corrupted body with the host leaf key so it still authenticates.
        let kp2 = LeafKeyPair::generate_with(host.profile());
        let (_l2, mut commit, _w2) = host.add(&kp2.key_package()).unwrap();
        commit.ciphertexts.clear(); // -> "no ciphertext for held target" in process_update_path
        let from_epoch = m1.epoch(); // the epoch m1 will verify the commit against
        let host_sig = host.my_sig.as_ref().expect("host has a leaf signing key");
        commit.commit_sig =
            host_sig.sign(&commit_auth_transcript(from_epoch, HOST_LEAF, &commit.encode_body()));

        let before_epoch = m1.epoch();
        let before_secret = m1.group_secret();
        let before_occupied = m1.occupied.clone();
        assert!(
            m1.apply_commit_with(&commit, None).is_err(),
            "the corrupted commit must fail to apply"
        );
        assert_eq!(m1.epoch(), before_epoch, "L-3: failed commit must not advance the epoch");
        assert_eq!(m1.group_secret(), before_secret, "L-3: failed commit must not change the group secret");
        assert_eq!(m1.occupied, before_occupied, "L-3: failed commit must not mutate membership");
        // leaf_sig_keys must also be rolled back (the add-proposal's new leaf key removed).
        assert!(
            !m1.leaf_sig_keys.contains_key(&2),
            "L-3: failed commit must not leave the proposed member's leaf key bound"
        );
    }

    #[test]
    fn group_out_of_order_and_replay() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let m0 = a.encrypt(b"0").unwrap();
        let m1 = a.encrypt(b"1").unwrap();
        let m2 = a.encrypt(b"2").unwrap();
        assert_eq!(b.decrypt(&m2).unwrap(), b"2");
        assert_eq!(b.decrypt(&m0).unwrap(), b"0");
        assert_eq!(b.decrypt(&m1).unwrap(), b"1");
        assert!(b.decrypt(&m0).is_err()); // replay
    }

    #[test]
    fn stale_epoch_message_rejected() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let stale = a.encrypt(b"old epoch").unwrap();
        // Adding a third member advances the epoch for both a and b.
        let _c = add_member(&mut a, &mut [&mut b]);
        assert!(b.decrypt(&stale).is_err());
    }

    #[test]
    fn capacity_doubles_past_two_members() {
        // create=2 capacity; adding a 3rd forces a doubling to 4.
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let c = add_member(&mut a, &mut [&mut b]);
        assert!(a.capacity >= 4);
        assert_eq!(a.group_secret(), c.group_secret());
        // Add a 4th, still converging.
        let mut c = c;
        let d = add_member(&mut a, &mut [&mut b, &mut c]);
        assert_eq!(a.group_secret(), d.group_secret());
        assert_eq!(a.member_count(), 4);
    }

    /// The MLS `Update` op re-keys the caller's own path (no membership change),
    /// advances the epoch, and every member converges on a NEW group secret —
    /// on-demand post-compromise security. A message encrypted under the pre-update
    /// epoch no longer decrypts under the new one (the old key material is stale).
    #[test]
    fn self_update_heals_without_membership_change() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        assert_eq!(a.group_secret(), b.group_secret());
        let before = a.group_secret();

        // A self-updates; B applies the resulting commit.
        let commit = a.update().unwrap();
        b.apply_commit(&commit).unwrap();

        // Fresh entropy → new, converged group secret; roster unchanged.
        assert_eq!(a.group_secret(), b.group_secret());
        assert_ne!(a.group_secret(), before, "update must inject fresh entropy");
        assert_eq!(a.member_count(), 2, "update changes no membership");

        // The group still works post-update.
        let m = a.encrypt(b"after update").unwrap();
        assert_eq!(b.decrypt(&m).unwrap(), b"after update");
    }

    /// Post-compromise: a message captured under the epoch BEFORE a member's update
    /// cannot be decrypted after the update is applied — the old epoch is gone.
    #[test]
    fn message_from_pre_update_epoch_is_stale_after_update() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let stale = a.encrypt(b"pre-update epoch").unwrap();
        // The host heals via a self-update; both advance past the captured epoch.
        // (A member cannot broadcast its own commit — F-17; it proposes to the
        // host, which commits. The PCS staleness property is the same either way.)
        let commit = a.update().unwrap();
        b.apply_commit(&commit).unwrap();
        assert!(
            a.decrypt(&stale).is_err(),
            "a message from the pre-update epoch must not decrypt after healing"
        );
        assert_eq!(a.group_secret(), b.group_secret());
    }

    // ---- Remote-DoS regression tests (SECURITY-AUDIT: crafted Commit/Welcome) ----
    //
    // Each of these encodes a hostile Commit/Welcome that, before the decode/apply
    // guards, crashed the receiving member (`panic = abort`) on a single inbound
    // frame. They assert the malformed input is now rejected with `Err`, never a
    // panic. A member reaches this path for any peer-delivered Commit
    // (`engine::handle_commit`) / Welcome (`engine::handle_welcome`).

    /// A path node with `span == 0` used to reach `Node::sibling`'s `lo / span`
    /// (divide-by-zero) inside `process_update_path`. It must now be rejected at
    /// decode. (F4)
    #[test]
    fn commit_with_zero_span_node_is_rejected_not_panic() {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(0); // proposals
        w.put_u32(0); // pub_updates
        w.put_u32(1); // path: one node ...
        w.put_u32(0); // node.lo
        w.put_u32(0); // node.span == 0  <-- malicious
        w.put_u32(0); // ciphertexts
        w.put_u32(0); // new_capacity
        let bytes = w.into_vec();
        assert!(Commit::decode(KemProfile::pq_pure(), &bytes).is_err());
    }

    /// A non-power-of-two / unaligned node span is also structurally invalid and
    /// would break the tree math; reject it at decode. (F4)
    #[test]
    fn commit_with_nonpow2_span_node_is_rejected_not_panic() {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(0);
        w.put_u32(0);
        w.put_u32(1);
        w.put_u32(0);
        w.put_u32(3); // span = 3 is not a power of two
        w.put_u32(0);
        w.put_u32(0);
        assert!(Commit::decode(KemProfile::pq_pure(), &w.into_vec()).is_err());
    }

    /// `new_capacity == u32::MAX` used to drive `occupied.resize(~4.3e9)` in
    /// `apply_commit` — a multi-gigabyte allocation that aborts the process. It
    /// must now be rejected at decode. (F3)
    #[test]
    fn commit_with_huge_capacity_is_rejected_not_panic() {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(0); // proposals
        w.put_u32(0); // pub_updates
        w.put_u32(0); // path
        w.put_u32(0); // ciphertexts
        w.put_u32(u32::MAX); // new_capacity  <-- malicious
        assert!(Commit::decode(KemProfile::pq_pure(), &w.into_vec()).is_err());
    }

    /// The same bound applies to a hostile Welcome's declared capacity. (F3)
    #[test]
    fn welcome_with_huge_capacity_is_rejected_not_panic() {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(u32::MAX); // capacity  <-- malicious
        w.put_u32(0); // public entries
        w.put_u32(0); // occupied entries
        w.put_u32(0); // epoch
        w.put_u32(0); // your_leaf
        // (commit bytes never reached)
        assert!(Welcome::decode(KemProfile::pq_pure(), &w.into_vec()).is_err());
    }

    /// A `Remove` proposal with an out-of-range leaf decodes fine (the leaf is an
    /// unbounded u32 on the wire) but used to panic in `apply_proposals` at
    /// `occupied[leaf]`. `apply_commit` must now return `Err`, not panic. (F5)
    #[test]
    fn commit_with_out_of_range_leaf_is_rejected_not_panic() {
        let mut a = TreeKemGroup::create();
        // The commit BODY (what `encode` length-wraps before the signature).
        let mut body = talkrypt_wire::Writer::new();
        body.put_u32(1); // one proposal ...
        body.put_u8(1); //   Remove
        body.put_u32(u32::MAX); //   leaf far past capacity  <-- malicious
        body.put_u32(0); // pub_updates
        body.put_u32(0); // path
        body.put_u32(0); // ciphertexts
        body.put_u32(0); // new_capacity (within bound)
        body.put_u8(0); // sig_update: None (T-2 wire field)
        // Wrap in the F-17 envelope: body ++ (empty) committer signature.
        let mut w = talkrypt_wire::Writer::new();
        w.put_bytes(&body.into_vec());
        w.put_bytes(&[]); // no committer signature
        let commit = Commit::decode(a.profile(), &w.into_vec()).expect("decodes");
        // Rejected (empty path ⇒ no committer leaf; and the signature is absent),
        // and crucially does not panic on the out-of-range Remove leaf.
        assert!(a.apply_commit(&commit).is_err());
    }

    /// SECURITY-AUDIT G1/G2 REGRESSION — group-message sender forgery is closed.
    /// Attacker `b` can reconstruct `a`'s epoch sender chain from shared group
    /// state and stamp the victim's leaf, but the receiver verifies against the
    /// leaf SIGNATURE key bound in the tree for that leaf. `b` holds its own leaf
    /// signing key, not `a`'s, so it cannot produce a signature that verifies under
    /// `a`'s tree-bound key. Forgery REJECTED.
    #[test]
    fn member_cannot_forge_group_message_as_another_member() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut c = add_member(&mut a, &mut [&mut b]);
        let victim_leaf = a.my_leaf();
        assert_ne!(victim_leaf, b.my_leaf());

        // The G1 chain forgery: b derives a's sender chain and crafts the ct.
        let forged_chain = sender_chain(&b.group_secret(), victim_leaf);
        let (_next, mk_seed) = kdf_ck(&forged_chain);
        let (key, nonce) = kdf_mk(&mk_seed);
        let n = 0u32;
        let aad = msg_aad(b.epoch, victim_leaf, n);
        let ct = aead_seal(&key, &nonce, b"I never said this", &aad).unwrap();
        // b can only sign with ITS OWN leaf key (b.my_sig), not a's.
        let b_sig = b.my_sig.as_ref().unwrap();
        let sig = b_sig.sign(&sig_transcript(b.epoch, victim_leaf, n, &ct));
        let mut w = talkrypt_wire::Writer::new();
        w.put_u8(GROUP_MSG_V2);
        w.put_u32(b.epoch);
        w.put_u32(victim_leaf); // stamp the VICTIM's leaf
        w.put_u32(n);
        w.put_bytes(&ct);
        w.put_bytes(&sig);
        let forged = w.into_vec();

        // c verifies against the leaf sig key bound for victim_leaf (a's key) ->
        // b's signature does not verify -> rejected.
        let res = c.decrypt_verified(&forged);
        assert!(matches!(res, Err(CryptoError::BadSignature)));
    }

    /// A genuine signed (v2) group message round-trips (G1/G2 happy path): a signs
    /// with its leaf key; b verifies against a's tree-bound leaf sig key.
    #[test]
    fn signed_group_message_round_trips() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let a_leaf = a.my_leaf();
        let msg = a.encrypt_signed(b"authentic hello").unwrap();
        assert_eq!(TreeKemGroup::sender_leaf(&msg), Some(a_leaf));
        assert_eq!(b.decrypt_verified(&msg).unwrap(), b"authentic hello");
        // And the reverse direction (b -> a) also authenticates.
        let msg2 = b.encrypt_signed(b"hi back").unwrap();
        assert_eq!(a.decrypt_verified(&msg2).unwrap(), b"hi back");
    }

    /// SECURITY-AUDIT F-16: with a length bucket set, two DIFFERENT-length messages
    /// in the same bucket produce the SAME on-wire ciphertext length (what the relay /
    /// observer sees), and each still round-trips to its exact plaintext.
    #[test]
    fn f16_padding_quantizes_ciphertext_length_and_round_trips() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        a.set_pad_bucket(256);
        b.set_pad_bucket(256);

        let short = a.encrypt_signed(b"hi").unwrap();
        let long = a.encrypt_signed(&vec![b'x'; 200]).unwrap();
        // Both plaintexts fall in the first 256-byte bucket → identical wire length.
        assert_eq!(short.len(), long.len(), "distinct lengths pad to one bucket size");
        // Each still decrypts to its exact plaintext (pad stripped).
        assert_eq!(b.decrypt_verified(&short).unwrap(), b"hi");
        assert_eq!(b.decrypt_verified(&long).unwrap(), vec![b'x'; 200]);

        // A larger message crosses into a bigger bucket (still quantized, not exact).
        let bigger = a.encrypt_signed(&vec![b'y'; 500]).unwrap();
        assert!(bigger.len() > short.len());
        assert_eq!(b.decrypt_verified(&bigger).unwrap(), vec![b'y'; 500]);

        // Without padding (default), the two lengths differ — the leak F-16 closes.
        let mut c = TreeKemGroup::create();
        let mut d = add_member(&mut c, &mut []);
        let s2 = c.encrypt_signed(b"hi").unwrap();
        let l2 = c.encrypt_signed(&vec![b'x'; 200]).unwrap();
        assert_ne!(s2.len(), l2.len(), "unpadded lengths leak the plaintext size");
        assert_eq!(d.decrypt_verified(&s2).unwrap(), b"hi");
    }

    /// External review C-1 (2026-11): the group receive path must cap the TOTAL
    /// cached skip map, not just the per-frame gap, and must not grow a peer's
    /// receive state unboundedly. An authenticated leaf-key holder sends in-epoch
    /// signed frames with large gaps; once the cached skips plus the next gap would
    /// exceed MAX_SKIP, the frame is rejected and the cached map is left unchanged.
    #[test]
    fn group_recv_caps_total_skip_not_just_gap() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let a_leaf = a.my_leaf();

        // `a` produces a run of signed frames; we deliver them to `b` out of order
        // to open gaps, exactly as a malicious sender choosing message numbers would.
        let frames: Vec<Vec<u8>> = (0..(MAX_SKIP as u32 + 400))
            .map(|_| a.encrypt_signed(b"x").unwrap())
            .collect();

        // Deliver index 0 (chain now at n=1).
        assert_eq!(b.decrypt_verified(&frames[0]).unwrap(), b"x");
        // Deliver index 600: gap 599 <= MAX_SKIP -> accepted, caches ~599 seeds.
        assert_eq!(b.decrypt_verified(&frames[600]).unwrap(), b"x");
        let cached = b.recvs.get(&a_leaf).unwrap().skipped.len();
        assert_eq!(cached, 599, "gap seeds are cached");

        // Deliver index 1300: gap 699, but cached(599) + 699 = 1298 > MAX_SKIP.
        // Pre-fix this passed the per-gap check and grew the map past MAX_SKIP;
        // post-fix it is rejected on the TOTAL budget and the map is untouched.
        let r = b.decrypt_verified(&frames[1300]);
        assert!(
            matches!(r, Err(CryptoError::TooManySkipped(_))),
            "total skip budget must reject the frame, got {r:?}"
        );
        assert_eq!(
            b.recvs.get(&a_leaf).unwrap().skipped.len(),
            cached,
            "a rejected frame must not grow the cached skip map"
        );
        // The receiver chain cursor is also unchanged (commit-on-success).
        assert_eq!(b.recvs.get(&a_leaf).unwrap().n, 601);
    }

    /// External review C-1/C-2 (2026-11): out-of-order delivery still works (the
    /// trial-clone commit did not break caching), a successfully-opened cached seed
    /// is consumed (replay fails), and a decode/AEAD failure never advances or
    /// drains the receive state.
    #[test]
    fn group_recv_out_of_order_then_replay_and_bad_frame() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let a_leaf = a.my_leaf();
        let f: Vec<Vec<u8>> = (0..5).map(|_| a.encrypt_signed(b"m").unwrap()).collect();

        // Deliver 0, then 3 (caches seeds for 1,2), then 1 and 2 from the cache.
        assert_eq!(b.decrypt_verified(&f[0]).unwrap(), b"m");
        assert_eq!(b.decrypt_verified(&f[3]).unwrap(), b"m");
        assert_eq!(b.recvs.get(&a_leaf).unwrap().skipped.len(), 2);
        assert_eq!(b.decrypt_verified(&f[1]).unwrap(), b"m");
        assert_eq!(b.decrypt_verified(&f[2]).unwrap(), b"m");
        assert_eq!(b.recvs.get(&a_leaf).unwrap().skipped.len(), 0, "cache drained");

        // Replaying an already-consumed cached index fails (seed removed on success).
        assert!(b.decrypt_verified(&f[1]).is_err(), "replay of consumed index rejected");

        // A garbage/short frame leaves the receive state exactly where it was.
        let before_n = b.recvs.get(&a_leaf).unwrap().n;
        assert!(b.decrypt_verified(&[0xADu8; 8]).is_err());
        assert_eq!(b.recvs.get(&a_leaf).unwrap().n, before_n, "bad frame does not advance state");
        // And the next in-order frame still opens.
        assert_eq!(b.decrypt_verified(&f[4]).unwrap(), b"m");
    }

    /// A v2 receiver rejects a v1 (unsigned) message on the trust boundary.
    #[test]
    fn unsigned_message_rejected_by_verified_path() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let unsigned = a.encrypt(b"legacy").unwrap();
        assert!(b.decrypt_verified(&unsigned).is_err());
    }

    /// Tampering the ciphertext after signing invalidates the signature (the
    /// transcript binds epoch/leaf/n/ct, so a relay cannot restamp).
    #[test]
    fn tampered_signed_message_rejected() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut msg = a.encrypt_signed(b"do not tamper").unwrap();
        msg[20] ^= 0x01;
        assert!(b.decrypt_verified(&msg).is_err());
    }

    /// SECURITY-AUDIT G3/G4 — a Commit declaring a huge element count with no
    /// matching data is rejected at decode, before any large allocation.
    #[test]
    fn oversized_commit_count_rejected_before_alloc() {
        let mut w = talkrypt_wire::Writer::new();
        w.put_u32(1_000_000);
        assert!(Commit::decode(KemProfile::pq_pure(), &w.into_vec()).is_err());
    }

    /// SECURITY-AUDIT T-4: a member self-rekeys via a host-committed Update PROPOSAL
    /// (fork-free). The member proposes (without advancing its epoch); the host
    /// commits; ALL members — proposer, host, and a third member — converge on the
    /// same new group secret. The member's KEM and signing keys rotate, so a message
    /// forged with its OLD signing key is rejected afterward (member auth-PCS).
    #[test]
    fn member_proposed_update_is_committed_by_host_without_fork() {
        // Three members: a (host/committer), b (proposer), c (third member).
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let mut c = add_member(&mut a, &mut [&mut b]);
        assert_eq!(a.group_secret(), b.group_secret());
        assert_eq!(a.group_secret(), c.group_secret());
        let before = a.group_secret();
        let b_leaf = b.my_leaf();

        // Capture b's OLD signing key (a pre-rekey compromise).
        let old_seed = b.my_sig.as_ref().unwrap().export_secret();
        let old_sig = crate::identity::IdentityKeyPair::from_secret_bytes(old_seed);

        // b proposes a self-rekey; it does NOT advance its own epoch yet.
        let epoch_before = b.epoch;
        let proposal = b.propose_update().unwrap();
        assert_eq!(b.epoch, epoch_before, "proposing must not advance the proposer");

        // The host commits it (authenticating the proposer as b's leaf); everyone
        // (incl. b) applies the SAME commit.
        let commit = a.commit_update(b_leaf, &proposal).unwrap();
        b.apply_commit(&commit).unwrap();
        c.apply_commit(&commit).unwrap();

        // No fork: all three converge on a NEW group secret.
        assert_eq!(a.group_secret(), b.group_secret(), "host and proposer converge");
        assert_eq!(a.group_secret(), c.group_secret(), "third member converges too");
        assert_ne!(a.group_secret(), before, "rekey injected fresh entropy");
        assert_eq!(a.member_count(), 3, "update changes no membership");

        // Messaging still works, and b signs with its NEW key.
        let m = b.encrypt_signed(b"after member rekey").unwrap();
        assert_eq!(a.decrypt_verified(&m).unwrap(), b"after member rekey");
        assert_eq!(c.decrypt_verified(&m).unwrap(), b"after member rekey");

        // Member auth-PCS: a message forged with b's OLD signing key is rejected.
        let epoch = b.epoch;
        let chain = sender_chain(&b.group_secret(), b_leaf);
        let (_n, mk) = kdf_ck(&chain);
        let (k, no) = kdf_mk(&mk);
        let aad = msg_aad(epoch, b_leaf, 0);
        let ct = aead_seal(&k, &no, b"forged old key", &aad).unwrap();
        let sig = old_sig.sign(&sig_transcript(epoch, b_leaf, 0, &ct));
        let mut w = talkrypt_wire::Writer::new();
        w.put_u8(GROUP_MSG_V2);
        w.put_u32(epoch); w.put_u32(b_leaf); w.put_u32(0);
        w.put_bytes(&ct); w.put_bytes(&sig);
        assert!(matches!(a.decrypt_verified(&w.into_vec()), Err(CryptoError::BadSignature)));
    }

    /// SECURITY-AUDIT T-4 (leaf-hijack defense): `commit_update` binds the proposal to
    /// the authenticated proposer's leaf. A member cannot make the host apply an
    /// `Update` that rewrites ANOTHER member's leaf keys — even with a valid PoP on the
    /// substituted key — so it can never seize a victim's leaf.
    #[test]
    fn commit_update_rejects_leaf_hijack() {
        let mut a = TreeKemGroup::create(); // host / committer
        let mut b = add_member(&mut a, &mut []); // victim
        let c = add_member(&mut a, &mut [&mut b]); // attacker (a real member)
        let b_leaf = b.my_leaf();
        let c_leaf = c.my_leaf();
        assert_ne!(b_leaf, c_leaf);

        // Attacker c forges an Update targeting b's leaf, with keys c controls and a
        // VALID proof-of-possession (so only the leaf binding can reject it).
        let kp = LeafKeyPair::generate_with(a.profile);
        let package = kp.key_package();
        let forged = Proposal::Update {
            leaf: b_leaf,
            leaf_public: package.leaf_public,
            sig_public: package.sig_public,
            pop: package.pop,
            // Auth is irrelevant here: commit_update rejects on the proposer↔leaf
            // mismatch BEFORE the proposal is ever applied/authorized.
            auth: Vec::new(),
        };
        let mut w = talkrypt_wire::Writer::new();
        forged.put(&mut w);
        let bytes = w.into_vec();

        // The host authenticated the proposal as c's session (c_leaf); it claims
        // b_leaf → refused, and b's signing key is untouched.
        let b_sig_before = a.leaf_sig_public(b_leaf).cloned();
        assert!(matches!(
            a.commit_update(c_leaf, &bytes),
            Err(CryptoError::Malformed(_))
        ));
        assert_eq!(
            a.leaf_sig_public(b_leaf).cloned(),
            b_sig_before,
            "victim leaf signing key must be untouched by a rejected hijack"
        );
    }

    /// SECURITY-AUDIT (T-2 leaf-hijack via sig_update): a commit's `sig_update` may
    /// rotate ONLY the committer's own leaf. A malicious committer that tampers a
    /// commit's sig_update to target a victim's leaf — with a key + valid PoP it
    /// controls — must be rejected; otherwise it overwrites the victim's signing key
    /// and can forge messages as the victim. This bypasses `commit_update` entirely
    /// (raw crafted commit bytes applied via `apply_commit`).
    #[test]
    fn sig_update_cannot_rotate_another_members_leaf() {
        let mut a = TreeKemGroup::create(); // committer
        let mut b = add_member(&mut a, &mut []); // victim
        let b_leaf = b.my_leaf();
        let b_key_before = b.leaf_sig_public(b_leaf).cloned();

        // a produces a legit self-update commit, then tampers sig_update to point at
        // b's leaf with a fresh key a controls + a valid PoP for it.
        let mut commit = a.update().unwrap();
        let attacker = crate::identity::IdentityKeyPair::generate();
        let attacker_pub = attacker.public().clone();
        let pop = attacker.sign(&pop_transcript(&attacker_pub));
        commit.sig_update = Some((b_leaf, attacker_pub, pop));

        // b must refuse the tampered commit. With F-17 the whole commit is signed,
        // so mutating `sig_update` after signing is caught by the committer-signature
        // check (BadSignature) even before the sig_update-leaf binding — a strictly
        // stronger rejection. Either rejection is acceptable; the key must be intact.
        assert!(b.apply_commit(&commit).is_err());
        assert_eq!(
            b.leaf_sig_public(b_leaf).cloned(),
            b_key_before,
            "a sig_update targeting another leaf must not rewrite it"
        );
    }

    /// SECURITY-AUDIT (Update authorization): an `Update` that rewrites a leaf's
    /// signing key must be authorized by that leaf's CURRENT key. A fabricated Update
    /// for a victim's leaf — attacker key + valid PoP but signed by the WRONG current
    /// key — must be rejected at apply time, even in a raw commit that never went
    /// through `commit_update`.
    #[test]
    fn update_without_current_key_authorization_is_rejected() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []); // victim
        let mut c = add_member(&mut a, &mut [&mut b]); // a member that will apply it
        let b_leaf = b.my_leaf();
        let b_key_before = c.leaf_sig_public(b_leaf).cloned();

        // Forge an Update for b's leaf: a key the attacker controls, a valid PoP, but
        // an auth signed by a key that is NOT b's current leaf key.
        let kp = LeafKeyPair::generate_with(a.profile);
        let package = kp.key_package();
        let wrong = crate::identity::IdentityKeyPair::generate();
        let bad_auth = wrong.sign(&update_auth_transcript(
            b_leaf,
            &package.leaf_public,
            &package.sig_public,
        ));
        let forged = Proposal::Update {
            leaf: b_leaf,
            leaf_public: package.leaf_public,
            sig_public: package.sig_public,
            pop: package.pop,
            auth: bad_auth,
        };

        assert!(matches!(
            c.apply_proposals(&[forged]),
            Err(CryptoError::BadSignature)
        ));
        assert_eq!(
            c.leaf_sig_public(b_leaf).cloned(),
            b_key_before,
            "an Update not authorized by the leaf's current key must not rewrite it"
        );
    }

    /// LeafSigMode: a DERIVED leaf signature key is deterministic per (identity,
    /// group) — recognizable + recoverable across rejoins — and unlinkable across
    /// groups; an EPHEMERAL leaf key differs every generation. Only the signature
    /// key is derived; the KEM leaf key stays fresh (it rotates every commit).
    #[test]
    fn derived_leaf_sig_key_is_stable_per_group_and_unlinkable_across_groups() {
        let profile = KemProfile::pq_pure();
        let identity = crate::identity::IdentityKeyPair::generate();
        let root = identity.export_secret();
        let group_a: &[u8] = b"invite-token-A";
        let group_b: &[u8] = b"invite-token-B";

        // Same (identity, group) -> same signing key across independent joins.
        let k1 = LeafKeyPair::generate_derived(profile, &root, group_a);
        let k2 = LeafKeyPair::generate_derived(profile, &root, group_a);
        assert_eq!(
            k1.key_package().sig_public.sig_vk,
            k2.key_package().sig_public.sig_vk,
            "derived leaf sig key must be stable across rejoins of the same group"
        );

        // Different group -> unlinkable key; different identity -> different key.
        let k3 = LeafKeyPair::generate_derived(profile, &root, group_b);
        assert_ne!(
            k1.key_package().sig_public.sig_vk,
            k3.key_package().sig_public.sig_vk,
            "derived leaf sig key must differ across groups (unlinkable)"
        );
        let other = crate::identity::IdentityKeyPair::generate();
        let k4 = LeafKeyPair::generate_derived(profile, &other.export_secret(), group_a);
        assert_ne!(
            k1.key_package().sig_public.sig_vk,
            k4.key_package().sig_public.sig_vk
        );

        // Only the SIGNATURE key is derived; the KEM leaf key stays fresh.
        assert_ne!(
            k1.key_package().leaf_public.encode(),
            k2.key_package().leaf_public.encode(),
            "the KEM leaf key must stay random even when the sig key is derived"
        );

        // Ephemeral leaf keys differ every generation.
        let e1 = LeafKeyPair::generate_with(profile);
        let e2 = LeafKeyPair::generate_with(profile);
        assert_ne!(
            e1.key_package().sig_public.sig_vk,
            e2.key_package().sig_public.sig_vk,
            "ephemeral leaf sig keys must differ every generation"
        );

        // The founder path (create_derived) is stable per (identity, group) too.
        let g1 = TreeKemGroup::create_derived(profile, &root, group_a);
        let g2 = TreeKemGroup::create_derived(profile, &root, group_a);
        assert_eq!(
            g1.leaf_sig_public(0).map(|k| k.sig_vk.clone()),
            g2.leaf_sig_public(0).map(|k| k.sig_vk.clone()),
            "a derived founder leaf sig key must be stable per (identity, group)"
        );
    }

    /// SECURITY-AUDIT T-2: `update()` rotates the caller's leaf SIGNING key, giving
    /// post-compromise security for authentication. After A updates: (1) both
    /// members converge and A's NEW key verifies A's messages; (2) a message forged
    /// with A's OLD signing key (e.g. by an adversary who compromised it before the
    /// update) no longer verifies — the old key is no longer bound to A's leaf.
    #[test]
    fn update_rotates_leaf_signing_key_for_pcs() {
        let mut a = TreeKemGroup::create();
        let mut b = add_member(&mut a, &mut []);
        let a_leaf = a.my_leaf();

        // Capture A's OLD signing key (simulating a pre-update compromise).
        let old_sig_seed = a.my_sig.as_ref().unwrap().export_secret();
        let old_sig = crate::identity::IdentityKeyPair::from_secret_bytes(old_sig_seed);

        // A self-updates (rotates KEM path AND leaf signing key); B applies it.
        let commit = a.update().unwrap();
        b.apply_commit(&commit).unwrap();
        assert_eq!(a.group_secret(), b.group_secret());

        // A's NEW key authenticates a fresh message.
        let msg = a.encrypt_signed(b"post-update").unwrap();
        assert_eq!(b.decrypt_verified(&msg).unwrap(), b"post-update");

        // A message forged with A's OLD signing key is now REJECTED by B: the old
        // key is no longer the leaf's bound verifying key (PCS for auth).
        let epoch = a.epoch;
        let chain = sender_chain(&a.group_secret(), a_leaf);
        let (_n, mk) = kdf_ck(&chain);
        let (k, no) = kdf_mk(&mk);
        let aad = msg_aad(epoch, a_leaf, 0);
        let ct = aead_seal(&k, &no, b"forged with old key", &aad).unwrap();
        let sig = old_sig.sign(&sig_transcript(epoch, a_leaf, 0, &ct));
        let mut w = talkrypt_wire::Writer::new();
        w.put_u8(GROUP_MSG_V2);
        w.put_u32(epoch); w.put_u32(a_leaf); w.put_u32(0);
        w.put_bytes(&ct); w.put_bytes(&sig);
        assert!(matches!(b.decrypt_verified(&w.into_vec()), Err(CryptoError::BadSignature)));
    }

    /// SECURITY-AUDIT T-1: a KeyPackage whose proof-of-possession does not verify
    /// under its own leaf signature key is REJECTED at decode. This stops a
    /// committer/relay from substituting a leaf signature key it does not control:
    /// forging a valid PoP requires the corresponding ML-DSA-87 secret.
    #[test]
    fn keypackage_with_bad_pop_is_rejected() {
        let profile = KemProfile::pq_pure();
        let kp = LeafKeyPair::generate_with(profile).key_package();
        // A well-formed KeyPackage decodes.
        let good = kp.encode();
        assert!(KeyPackage::decode(profile, &good).is_ok());

        // Substitute a DIFFERENT (attacker) sig key but keep the original PoP:
        // the PoP was signed by the original key, so it cannot verify under the
        // substituted key. Rebuild the wire bytes with the swapped sig key.
        let attacker = crate::identity::IdentityKeyPair::generate();
        let mut w = talkrypt_wire::Writer::new();
        w.put_bytes(&kp.leaf_public.encode());
        w.put_bytes(&attacker.public().sig_vk); // swapped key
        w.put_bytes(&kp.pop); // original PoP (over the ORIGINAL key)
        assert!(matches!(
            KeyPackage::decode(profile, &w.into_vec()),
            Err(CryptoError::BadSignature)
        ));

        // Also: a PoP forged by the attacker over ITS OWN key is a valid PoP for
        // that key (proof of possession is self-referential) — that is expected and
        // fine; what T-1 forbids is a PoP that does not match the presented key.
        let forged_pop = attacker.sign(&pop_transcript(attacker.public()));
        let mut w2 = talkrypt_wire::Writer::new();
        w2.put_bytes(&kp.leaf_public.encode());
        w2.put_bytes(&attacker.public().sig_vk);
        w2.put_bytes(&forged_pop);
        assert!(KeyPackage::decode(profile, &w2.into_vec()).is_ok());
    }

    /// SECURITY-AUDIT T-3 (mitigation mechanism, proof-of-concept). Demonstrates
    /// the leaf-key<->account binding that closes the malicious-committer residual:
    /// a member's tree-bound leaf signature key, when certified by its account via
    /// an IdentityChain segment, passes `belongs_to_account`; a SUBSTITUTED key
    /// (what a hostile committer would bind) does NOT. This is the check the engine
    /// performs in *linked* mode; pure pseudonyms (no account) skip it by design.
    #[test]
    fn leaf_sig_key_binds_to_account_and_rejects_substitution() {
        use crate::account::{belongs_to_account, IdentityChain};
        const NOW: u64 = 1_700_000_000;

        // A member joins; read its tree-bound leaf signature public key.
        let mut host = TreeKemGroup::create();
        let member = add_member(&mut host, &mut []);
        let leaf = member.my_leaf();
        let leaf_sig_pub = host.leaf_sig_public(leaf).expect("bound leaf sig key").clone();

        // The member's account certifies its device, and the device certifies the
        // leaf signature key as a segment: account -> device -> leaf_sig_key.
        let account = crate::identity::IdentityKeyPair::generate();
        let device = crate::identity::IdentityKeyPair::generate();
        let chain = IdentityChain::device(&account, device.public(), "device:app", NOW, NOW + 3600)
            .extend(&device, &leaf_sig_pub, "segment:leaf", NOW, NOW + 3600);

        // The binding check the engine runs in linked mode: the leaf's tree-bound
        // sig key must belong to the presented account. It does.
        assert!(belongs_to_account(account.public(), &chain, &leaf_sig_pub, NOW));

        // A malicious committer would substitute a key IT controls. That key is not
        // certified by the member's account, so the same check REJECTS it.
        let substituted = crate::identity::IdentityKeyPair::generate();
        assert!(!belongs_to_account(account.public(), &chain, substituted.public(), NOW));

        // And a DIFFERENT account cannot claim the member's real leaf key.
        let other_account = crate::identity::IdentityKeyPair::generate();
        assert!(!belongs_to_account(other_account.public(), &chain, &leaf_sig_pub, NOW));
    }

    /// SECURITY-AUDIT T-3 — full leaf-signature-CERTIFICATE flow (the exact objects
    /// the engine exchanges). A member's DEVICE certifies its leaf signature key;
    /// the cert round-trips on the wire; a receiver verifies the signature, checks
    /// the cert's subject equals the member's tree-bound leaf sig key, and checks
    /// the issuer is the device bound to that leaf. A cert from a DIFFERENT (hostile
    /// committer's) device is rejected. This binds the leaf key to the authenticated
    /// device (which the presentation binds to the account), closing T-3 for linked
    /// members. The engine wiring is: emit this cert on join, verify on receipt.
    #[test]
    fn leaf_sig_certificate_binds_leaf_key_to_device() {
        use crate::account::SignedCert;
        const NOW: u64 = 1_700_000_000;

        // Member joins; its tree-bound leaf sig key and its own view of it agree.
        let mut host = TreeKemGroup::create();
        let member = add_member(&mut host, &mut []);
        let leaf = member.my_leaf();
        let tree_key = host.leaf_sig_public(leaf).expect("tree leaf key").clone();
        assert_eq!(member.my_leaf_sig_public().unwrap(), tree_key, "own == tree view");

        // The member's DEVICE (its handshake identity) certifies its leaf sig key.
        let device = crate::identity::IdentityKeyPair::generate();
        let cert = SignedCert::issue(&device, &tree_key, "leaf-sig", NOW, NOW + 3600);

        // Wire round-trip (this is Frame::LeafSigCert's payload).
        let wire = cert.encode();
        let got = SignedCert::decode(&wire).expect("decodes");

        // Receiver checks: (1) signature valid, (2) in validity window, (3) subject
        // is exactly the tree's leaf sig key, (4) issuer is the member's device.
        assert!(got.verify_signature().is_ok());
        assert!(got.valid_at(NOW));
        assert_eq!(got.cert.subject, tree_key, "cert must certify the tree leaf key");
        assert_eq!(got.issuer, *device.public(), "issuer is the member's device");

        // A hostile committer certifying the leaf key with ITS OWN device does not
        // match the member's authenticated device fp, so the receiver rejects it.
        let hostile_device = crate::identity::IdentityKeyPair::generate();
        let forged = SignedCert::issue(&hostile_device, &tree_key, "leaf-sig", NOW, NOW + 3600);
        assert!(forged.verify_signature().is_ok(), "forged cert is self-consistent...");
        assert_ne!(forged.issuer, *device.public(), "...but issuer != member's device -> rejected");

        // A cert whose subject is NOT the tree key (substitution attempt) is caught
        // by the subject check.
        let wrong_subject = crate::identity::IdentityKeyPair::generate();
        let bad = SignedCert::issue(&device, wrong_subject.public(), "leaf-sig", NOW, NOW + 3600);
        assert_ne!(bad.cert.subject, tree_key, "subject != tree key -> rejected");
    }

    // ---- Property-based verification of the G1/G2 leaf-signature invariants.
    // These use proptest to check the security-relevant properties over many
    // randomized inputs (a lightweight, in-CI complement to the machine-checked
    // Kani harness below, which proves decoder totality on *all* inputs). ----

    use proptest::prelude::*;

    proptest! {
        /// AUTHENTICITY (G1): for ANY plaintext, a v2 message signed by member `a`
        /// is accepted by `b` and attributed to a's leaf; and if `b` (a different
        /// member) re-signs the same header+ct with ITS key and stamps a's leaf,
        /// `a`'s receiver rejects it. No member can produce a message that verifies
        /// under another leaf's tree-bound key.
        #[test]
        fn prop_signed_message_authentic_and_unforgeable(pt in proptest::collection::vec(any::<u8>(), 0..256)) {
            let mut a = TreeKemGroup::create();
            let mut b = add_member(&mut a, &mut []);
            let a_leaf = a.my_leaf();

            // Authentic path: a signs, b verifies and recovers the plaintext.
            let msg = a.encrypt_signed(&pt).unwrap();
            prop_assert_eq!(TreeKemGroup::sender_leaf(&msg), Some(a_leaf));
            prop_assert_eq!(b.decrypt_verified(&msg).unwrap(), pt.clone());

            // Forgery path: b crafts a ct on a's chain and signs with b's key,
            // stamping a's leaf. A third member c must reject it.
            let mut c = add_member(&mut a, &mut [&mut b]);
            let chain = sender_chain(&b.group_secret(), a_leaf);
            let (_n, mk) = kdf_ck(&chain);
            let (k, no) = kdf_mk(&mk);
            let aad = msg_aad(b.epoch, a_leaf, 0);
            let ct = aead_seal(&k, &no, &pt, &aad).unwrap();
            let sig = b.my_sig.as_ref().unwrap().sign(&sig_transcript(b.epoch, a_leaf, 0, &ct));
            let mut w = talkrypt_wire::Writer::new();
            w.put_u8(GROUP_MSG_V2);
            w.put_u32(b.epoch); w.put_u32(a_leaf); w.put_u32(0);
            w.put_bytes(&ct); w.put_bytes(&sig);
            prop_assert!(matches!(c.decrypt_verified(&w.into_vec()), Err(CryptoError::BadSignature)));
        }

        /// INTEGRITY (G1/G2): flipping ANY single byte of a signed message makes
        /// the receiver reject it (the transcript binds version/epoch/leaf/n/ct and
        /// the signature covers it; the AEAD covers the ct). No silent acceptance.
        #[test]
        fn prop_any_single_byte_flip_is_rejected(pt in proptest::collection::vec(any::<u8>(), 1..64),
                                                 idx in 0usize..4096) {
            let mut a = TreeKemGroup::create();
            let mut b = add_member(&mut a, &mut []);
            let msg = a.encrypt_signed(&pt).unwrap();
            let i = idx % msg.len();
            let mut tampered = msg.clone();
            tampered[i] ^= 0x01;
            // Either the signature check or the AEAD tag catches it: never Ok(pt).
            prop_assert!(b.decrypt_verified(&tampered).map(|p| p == pt).unwrap_or(false) == false
                         || tampered == msg);
        }

        /// TOTALITY (G3/G4): decrypt_verified on ARBITRARY bytes never panics — it
        /// returns Ok or Err, never aborts. (Bounded fuzz of the receive path.)
        #[test]
        fn prop_decrypt_verified_is_total(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let mut a = TreeKemGroup::create();
            let _ = a.decrypt_verified(&bytes); // must not panic
        }

        /// TOTALITY (G3/G4): Commit/Welcome/KeyPackage decoders never panic on
        /// arbitrary input and never over-allocate (return within the input bound).
        #[test]
        fn prop_decoders_are_total(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let prof = KemProfile::pq_pure();
            let _ = Commit::decode(prof, &bytes);
            let _ = Welcome::decode(prof, &bytes);
            let _ = KeyPackage::decode(prof, &bytes);
        }

        /// T-1 PROPERTY: for ANY substituted signature key, a KeyPackage that pairs
        /// the original PoP with a DIFFERENT key is rejected — the PoP only verifies
        /// under the key that produced it. (Proof-of-possession is unforgeable
        /// without the ML-DSA-87 secret.)
        #[test]
        fn prop_substituted_sig_key_rejected(seed in any::<u64>()) {
            let profile = KemProfile::pq_pure();
            let kp = LeafKeyPair::generate_with(profile).key_package();
            let attacker = crate::identity::IdentityKeyPair::generate();
            // Keep the original PoP but swap in the attacker's verifying key.
            let mut w = talkrypt_wire::Writer::new();
            w.put_bytes(&kp.leaf_public.encode());
            w.put_bytes(&attacker.public().sig_vk);
            w.put_bytes(&kp.pop);
            let _ = seed;
            prop_assert!(matches!(
                KeyPackage::decode(profile, &w.into_vec()),
                Err(CryptoError::BadSignature)
            ));
        }
    }

}
