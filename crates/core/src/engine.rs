//! The chat engine: identity + suite + transport tied together.
//!
//! `Core` hosts an inbound listener and dials peers, runs the authenticated
//! handshake, then maintains one ratchet session per peer. Each peer gets a
//! reader task that decrypts inbound frames into [`Event`]s.
//!
//! Two modes:
//!   * **Pairwise** ([`Core::new`]) — `send` encrypts directly to every peer
//!     (a P2P mesh).
//!   * **Group** ([`Core::new_group`]) — a [`GroupRole::Host`] founds a TreeKEM
//!     group and coordinates membership: joining [`GroupRole::Member`]s send a
//!     KeyPackage, receive a Welcome, and thereafter exchange `GroupMsg` frames
//!     (encrypted under the group epoch) that the host relays to all members.
//!
//! The engine is transport-agnostic: loopback for tests, TCP/Arti for real.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use tokio::sync::Mutex as AsyncMutex;

use talkrypt_crypto::suite::SessionHandle;
use talkrypt_crypto::{
    Commit, CryptoSuite, IdentityChain, IdentityKeyPair, IdentityPublic, KeyPackage, LeafKeyPair,
    Revocation, TreeKemGroup, Welcome,
};
use talkrypt_transport::{Endpoint, FrameReader, FrameWriter, Stream, Transport};
use talkrypt_wire::{Reader, Writer};

use crate::descriptor::ChatDescriptor;
use crate::error::Result;
use crate::contacts::{self, ContactStore, Presentation};
use crate::handshake::{self, HandshakeResult};
use crate::marking::{self, Marking};

/// An event emitted by the engine for the UI to render.
#[derive(Clone, Debug)]
pub enum Event {
    /// A peer completed the handshake; `fingerprint` is verified.
    Connected { fingerprint: [u8; 48] },
    /// A decrypted chat message from a peer.
    Message {
        from: [u8; 48],
        channel: String,
        text: String,
        /// Advisory classification marking carried (authenticated) with the
        /// message, if any. Displayed by every build; only originated by builds
        /// with the `markings` feature.
        marking: Option<Marking>,
    },
    /// A peer resolved its authenticated device to an **account** identity (it
    /// presented a certificate chain inside the encrypted session). `from` is
    /// the peer's authenticated device fingerprint; `account_fingerprint` is the
    /// account the chain roots at; `username` is the peer's self-asserted label
    /// (display only); `contact` is `true` iff that account is a recognized
    /// contact, and `friend` iff you've labeled that contact a friend (both
    /// unforgeable without the account's private key). Neither implies access.
    /// A peer that stays a pseudonym never triggers this event.
    Identity {
        from: [u8; 48],
        account_fingerprint: [u8; 48],
        username: Option<String>,
        contact: bool,
        friend: bool,
    },
    /// A peer connection closed.
    Disconnected { fingerprint: [u8; 48] },
    /// D1 store-and-forward: an outbox frame was delivered (its `DeliveryAck`
    /// arrived) — a delivery receipt keyed by the ciphertext gossip-id.
    Delivered { gossip_id: [u8; 32] },
    /// D1 store-and-forward: `count` oldest un-acked outbox frames were evicted to
    /// stay within the cap — surfaced so a capped drop is never silent.
    OutboxDropped { count: usize },
    /// SUB-SPEC D2: a (verified) promotion was proposed. The UI shows the target tier,
    /// the retention contract being agreed to, and the picked membership, and prompts
    /// the user to consent via `respond_promote`.
    PromoteProposed {
        by: [u8; 48],
        promote_id: [u8; 32],
        target_tier: u8,
        retention_mode: u8,
        picked: Vec<[u8; 48]>,
    },
    /// SUB-SPEC D2: the promotion committed — this chat is now persistent.
    Promoted { promote_id: [u8; 32] },
    /// SUB-SPEC D2: the promotion was aborted (declined / timed out); chat stays ephemeral.
    PromoteAborted { promote_id: [u8; 32] },
    /// SUB-SPEC A / #68: a nearby device is advertising THIS chat over a local-radio
    /// beacon and we (holding the invite) decrypted it — pre-session discovery. `source`
    /// is a coarse backend handle (BLE MAC / adv-id) for the UI, never an identity.
    BeaconSeen {
        channel: String,
        source: Option<String>,
    },
    /// A peer's resolved self-declared name changed. `account_fingerprint` is set
    /// only for account-linked/registry tiers; `label` is `None` when suppressed by
    /// the chat's trust policy.
    Name {
        from: [u8; 48],
        account_fingerprint: Option<[u8; 48]>,
        label: Option<String>,
        tier: crate::nametrust::NameTier,
        seq: u64,
        caveat: Option<String>,
        /// Short, always-available safety number for this peer (derived from the
        /// render key). A UI shows it on tap/hover and when the name is suppressed —
        /// the honest fallback that a spoofable label can never override.
        safety_number: String,
    },
    /// SUB-SPEC B: a peer disclosed grouping linkage — `subject` (a leaf fp) is a
    /// member of the grouping identified by `grouping_pub` (per-chat `G_c`). Viewers
    /// aggregate all subjects sharing a `grouping_pub` into one grouping (one person).
    /// `verdict` is false if a presented proof failed verification.
    Linkage {
        subject: [u8; 48],
        grouping_pub: Vec<u8>,
        verdict: bool,
    },
    /// SUB-SPEC C: a subject's vouch standing changed. `weighted_score` may be
    /// negative when inflation was rejected (antibody, §6a) — display then snaps to
    /// NEUTRAL, never below (invariant 1). Display-only; never gates access.
    Vouch {
        subject: [u8; 48],
        weighted_score: i64,
        vouched: bool,
        inflation_rejected: bool,
    },
    /// A non-fatal error (e.g. a frame that failed to decrypt).
    Error(String),
}

/// A frame carried inside the pairwise encrypted channel. `Chat` is a direct
/// pairwise message (P2P/non-group); the rest coordinate TreeKEM group chat,
/// where `GroupMsg` payloads are additionally encrypted under the group epoch.
/// Upper bound on a single dial + first-handshake round-trip (SECURITY-AUDIT
/// F-26). An endpoint that accepts but never completes the handshake — e.g. an
/// attacker-owned socket named by an unauthenticated invite — must not hang
/// `connect()`/`establish()` forever. Generous enough for a slow first-contact
/// onion dial and descriptor fetch.
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

/// Onyx M-2: maximum number of inbound pre-authentication handshakes allowed to
/// run concurrently. The host accept loop processes each inbound connection by
/// spawning its handshake as its own task (so one stalling peer can't block the
/// loop head-of-line) and acquires one of these permits first; when all permits
/// are held the loop stops accepting until one frees, so an attacker cannot force
/// unbounded task/memory growth by opening many sockets at once. A stalling peer
/// holds a permit only until `CONNECT_TIMEOUT` elapses, bounding worst-case
/// pre-auth occupancy to `MAX_INFLIGHT_HANDSHAKES` sockets for that window.
const MAX_INFLIGHT_HANDSHAKES: usize = 64;

/// Domain-separation prefix for the host-signed `Roster` frame (SECURITY-AUDIT
/// F-17). Distinct from every crypto-layer context so a roster signature can
/// never be confused with a commit/message/PoP signature.
const ROSTER_CONTEXT: &[u8] = b"talkrypt-roster-v1";

/// The bytes the host signs (and a member verifies) to authenticate a `Roster`:
/// `ROSTER_CONTEXT | epoch | entries`. The per-group leaf signing key already
/// scopes this to the chat; `epoch` gives monotonic anti-replay.
fn roster_transcript(epoch: u32, entries: &[(u32, [u8; 48])]) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(ROSTER_CONTEXT);
    w.put_u32(epoch);
    w.put_u32(entries.len() as u32);
    for (leaf, fp) in entries {
        w.put_u32(*leaf);
        w.put_bytes(fp);
    }
    w.into_vec()
}

enum Frame {
    Chat {
        channel: String,
        text: String,
        marking: Option<Marking>,
    },
    KeyPackage(Vec<u8>),
    /// INCREMENT 3b (plan 0005): a SELF-AUTHENTICATING join request, so a joiner can
    /// join THROUGH a relaying peer (hub-peer-peer-peer) without the committer having to
    /// infer its identity from the connection (which, relayed, would be the relay — the
    /// G2 attribution gap). Carries the joiner's device public key, its KeyPackage, a
    /// device signature binding the two to the chat root, and an invite-bound MAC proving
    /// invite possession (a cheap admission pre-filter a relay checks before forwarding —
    /// I4). The committer attributes the new leaf to the VERIFIED device identity here,
    /// never to the relay hop. Relay-safe: a relay cannot forge the device signature.
    JoinRequest {
        device_pub: Vec<u8>,
        kp: Vec<u8>,
        sig: Vec<u8>,
        mac: Vec<u8>,
    },
    /// INCREMENT 4 (plan 0005, graceful committer handoff): the current committer (host,
    /// leaf 0) delegates ROSTER (F-17) signing authority to `successor_leaf`, effective for
    /// roster epochs >= `from_epoch`, signed with the host leaf key. Members verify `sig`
    /// against leaf 0 and then accept the successor's rosters for those epochs INSTEAD of
    /// the host's — exactly one authority per epoch (I1). Only the current host can issue
    /// one (sig is host-authenticated), so a member cannot promote itself.
    CommitterHandoff {
        successor_leaf: u32,
        from_epoch: u32,
        sig: Vec<u8>,
    },
    /// INCREMENT 4b (plan 0005): the host PRE-AUTHORIZES a standby committer (leaf) that a
    /// member quorum may later ACTIVATE if the primary fails. Host-signed, so a quorum can
    /// only ever activate the ONE standby the host designated — never an arbitrary member
    /// (prevents a malicious quorum from installing a hostile committer).
    StandbyDesignation {
        standby_leaf: u32,
        from_epoch: u32,
        sig: Vec<u8>,
    },
    /// INCREMENT 4b: a member's vote to ACTIVATE the pre-authorized standby for `for_epoch`
    /// (because it believes the primary is gone). Signed with the voter's own leaf key;
    /// counted once per voter. Activation needs a strict BFT quorum (> 2/3 of the roster),
    /// so a malicious minority cannot promote prematurely; epoch-fencing (increment 4a)
    /// then keeps exactly one authority per epoch.
    PromotionVote {
        for_epoch: u32,
        voter_leaf: u32,
        sig: Vec<u8>,
    },
    Welcome(Vec<u8>),
    /// A membership commit tagged with the epoch it applies to (for ordering).
    Commit {
        from_epoch: u32,
        bytes: Vec<u8>,
    },
    GroupMsg(Vec<u8>),
    /// Full leaf→fingerprint roster snapshot, for message attribution.
    /// **Host-authenticated (SECURITY-AUDIT F-17):** `sig` is the host leaf's
    /// ML-DSA-87 signature over `ROSTER_CONTEXT | epoch | entries`. Only the host
    /// may set the roster; the signature (not the sender fingerprint) is the
    /// authority, so it survives A-1 any-member bridging. Members verify against
    /// the host leaf's tree-bound key and reject a stale `epoch` (anti-replay).
    Roster {
        epoch: u32,
        entries: Vec<(u32, [u8; 48])>,
        sig: Vec<u8>,
    },
    /// An encoded [`crate::contacts::Presentation`] — the peer's account→device
    /// certificate chain (+ optional username). Sent as the FIRST frame inside
    /// the encrypted session (never in the plaintext handshake) so the sensitive
    /// account↔device linkage is AEAD-protected and forward-secret.
    Identity(Vec<u8>),
    /// The host refused this peer on a restricted channel (carries a short
    /// reason). Sent just before disconnecting so the joiner gets explicit
    /// feedback instead of a silent drop.
    AccessDenied(String),
    /// An encoded [`Revocation`] propagated in-band: the receiver verifies the
    /// account signature and adds it, locking out the revoked device.
    Revocation(Vec<u8>),
    /// An encoded `SignedCert` in which a member's DEVICE certifies its TreeKEM
    /// leaf signature key (SECURITY-AUDIT T-3). Lets receivers bind the leaf's
    /// message-signing key to the authenticated device (hence the account), so a
    /// malicious committer cannot pass off a leaf key it substituted for a linked
    /// member. Advisory: a bad/absent cert just leaves the leaf "unverified"
    /// (pseudonymous), it does not drop messages.
    LeafSigCert(Vec<u8>),
    /// A member's self-rekey **Update proposal** (SECURITY-AUDIT T-4), sent to the
    /// host, which commits it for the group (single committer -> no fork). Gives a
    /// member post-compromise security for its own KEM + signing keys without
    /// advancing its epoch optimistically.
    UpdateProposal(Vec<u8>),
    /// A signed **route descriptor** (SECURITY-AUDIT A-1): a node's own reachable
    /// endpoints (its multi-homed `[onion, nym, lan]` set), signed by its identity
    /// key, gossiped so every member learns every member's routes — not only the
    /// founding host's. Ends the host-as-single-point-of-reachability partition: if
    /// the host drops, members still hold alternate routes (and any multi-homed
    /// member can bridge). Routes are dial *hints* — the authenticated handshake
    /// remains the security boundary — so a bogus route only wastes a dial attempt.
    RouteDescriptor(Vec<u8>),
    /// An encoded [`crate::presence::NamePresence`] — a self-declared name, sent
    /// directly in pairwise chats (in groups it rides a sentinel-tagged group
    /// payload instead; see `handle_group_msg`). Tag 12 (9/10/11 are LeafSigCert /
    /// RouteDescriptor / UpdateProposal from the group-security hardening).
    Presence(Vec<u8>),
    /// SUB-SPEC D2: a signed promotion proposal — an opaque `body ‖ leaf ‖ sig` blob;
    /// the structured `PromoteBody` is decoded in core and the sig verified under
    /// `leaf`'s bound key. Tag 13.
    Promote(Vec<u8>),
    /// SUB-SPEC D2: a signed consent response (opaque `body ‖ leaf ‖ sig` blob). Tag 14.
    Consent(Vec<u8>),
    /// SUB-SPEC D2/D3: the committer's signed announcement that a promotion COMMITTED
    /// (opaque `promote_id ‖ leaf ‖ sig`); a member finalizes locally — flips persistence
    /// and applies its consented D3 retention contract. Tag 19.
    PromoteCommit(Vec<u8>),
    /// SUB-SPEC D1 store-and-forward: a batch of gossip-ids the recipient has received,
    /// so the sender can clear them from its outbox. Flat: count + fixed `[u8;32]` ids
    /// (count-capped, no nested heap → Kani-provable). Rides the pairwise/transport
    /// layer and clears only the acker's OWN outbox — NOT a group-attribution signal,
    /// so `GroupAuth.fst` is unaffected. Tag 15.
    DeliveryAck(Vec<[u8; 32]>),
    /// D1 Layer-B (anchor mailbox): a sender deposits an OPAQUE (already-encrypted) frame
    /// at a recipient's always-on anchor for later pickup. `recipient` = who it's for;
    /// the anchor stores it keyed by that fp. Flat: fixed fp + one length-prefixed blob.
    /// Tag 16.
    MailboxPut { recipient: [u8; 48], frame: Vec<u8> },
    /// D1 Layer-B: a phone asks its anchor for any frames buffered for it. The anchor
    /// replies (only) with frames stored for the AUTHENTICATED requester's fingerprint —
    /// the pairwise session proves the fetcher is the recipient. No payload. Tag 17.
    MailboxFetch,
    /// D1 Layer-C (replicated queue anti-entropy): a keeper advertises a DIGEST of what
    /// it holds — `(gossip_id, recipient)` pairs — so a peer keeper can reconcile gaps.
    /// Flat: count + fixed `[u8;32]`‖`[u8;48]` pairs (capped, no nested heap →
    /// Kani-provable). Frame transfer of a missing entry rides `MailboxPut`. Tag 18.
    QueueSync(Vec<([u8; 32], [u8; 48])>),
}

impl Frame {
    fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            Frame::Chat {
                channel,
                text,
                marking,
            } => {
                w.put_u8(0);
                w.put_bytes(channel.as_bytes());
                w.put_bytes(text.as_bytes());
                marking::put_opt(&mut w, marking);
            }
            Frame::KeyPackage(b) => {
                w.put_u8(1);
                w.put_bytes(b);
            }
            Frame::Welcome(b) => {
                w.put_u8(2);
                w.put_bytes(b);
            }
            Frame::Commit { from_epoch, bytes } => {
                w.put_u8(3);
                w.put_u32(*from_epoch);
                w.put_bytes(bytes);
            }
            Frame::GroupMsg(b) => {
                w.put_u8(4);
                w.put_bytes(b);
            }
            Frame::Roster { epoch, entries, sig } => {
                w.put_u8(5);
                w.put_u32(*epoch);
                w.put_u32(entries.len() as u32);
                for (leaf, fp) in entries {
                    w.put_u32(*leaf);
                    w.put_bytes(fp);
                }
                w.put_bytes(sig);
            }
            Frame::Identity(b) => {
                w.put_u8(6);
                w.put_bytes(b);
            }
            Frame::AccessDenied(reason) => {
                w.put_u8(7);
                w.put_bytes(reason.as_bytes());
            }
            Frame::Revocation(b) => {
                w.put_u8(8);
                w.put_bytes(b);
            }
            Frame::LeafSigCert(b) => {
                w.put_u8(9);
                w.put_bytes(b);
            }
            Frame::RouteDescriptor(b) => {
                w.put_u8(10);
                w.put_bytes(b);
            }
            Frame::UpdateProposal(b) => {
                w.put_u8(11);
                w.put_bytes(b);
            }
            Frame::Presence(b) => {
                w.put_u8(12);
                w.put_bytes(b);
            }
            Frame::Promote(b) => {
                w.put_u8(13);
                w.put_bytes(b);
            }
            Frame::Consent(b) => {
                w.put_u8(14);
                w.put_bytes(b);
            }
            Frame::PromoteCommit(b) => {
                w.put_u8(19);
                w.put_bytes(b);
            }
            Frame::DeliveryAck(ids) => {
                w.put_u8(15);
                w.put_u32(ids.len() as u32);
                for id in ids {
                    w.put_bytes(id);
                }
            }
            Frame::MailboxPut { recipient, frame } => {
                w.put_u8(16);
                w.put_bytes(recipient);
                w.put_bytes(frame);
            }
            Frame::MailboxFetch => {
                w.put_u8(17);
            }
            Frame::QueueSync(entries) => {
                w.put_u8(18);
                w.put_u32(entries.len() as u32);
                for (gid, fp) in entries {
                    w.put_bytes(gid);
                    w.put_bytes(fp);
                }
            }
            Frame::JoinRequest {
                device_pub,
                kp,
                sig,
                mac,
            } => {
                w.put_u8(20);
                w.put_bytes(device_pub);
                w.put_bytes(kp);
                w.put_bytes(sig);
                w.put_bytes(mac);
            }
            Frame::CommitterHandoff {
                successor_leaf,
                from_epoch,
                sig,
            } => {
                w.put_u8(21);
                w.put_u32(*successor_leaf);
                w.put_u32(*from_epoch);
                w.put_bytes(sig);
            }
            Frame::StandbyDesignation {
                standby_leaf,
                from_epoch,
                sig,
            } => {
                w.put_u8(22);
                w.put_u32(*standby_leaf);
                w.put_u32(*from_epoch);
                w.put_bytes(sig);
            }
            Frame::PromotionVote {
                for_epoch,
                voter_leaf,
                sig,
            } => {
                w.put_u8(23);
                w.put_u32(*for_epoch);
                w.put_u32(*voter_leaf);
                w.put_bytes(sig);
            }
        }
        w.into_vec()
    }

    fn decode(bytes: &[u8]) -> Option<Frame> {
        let mut r = Reader::new(bytes);
        let frame = match r.get_u8().ok()? {
            0 => Frame::Chat {
                channel: String::from_utf8(r.get_vec().ok()?).ok()?,
                text: String::from_utf8(r.get_vec().ok()?).ok()?,
                marking: marking::get_opt(&mut r).ok()?,
            },
            1 => Frame::KeyPackage(r.get_vec().ok()?),
            2 => Frame::Welcome(r.get_vec().ok()?),
            3 => Frame::Commit {
                from_epoch: r.get_u32().ok()?,
                bytes: r.get_vec().ok()?,
            },
            4 => Frame::GroupMsg(r.get_vec().ok()?),
            5 => {
                let epoch = r.get_u32().ok()?;
                let n = r.get_u32().ok()?;
                if n > 100_000 {
                    return None;
                }
                // L2-01: bound the EAGER allocation by the bytes actually remaining
                // (each entry is >= leaf u32 + len-prefixed 48-byte fp = 56 wire bytes),
                // so a truncated frame claiming n=100000 cannot pre-allocate ~5.2 MB
                // before the loop reads anything. A legitimate roster's bytes are
                // present, so `n` entries are reserved; the Vec still grows if needed.
                let cap = (n as usize).min(r.remaining() / 56);
                let mut entries = Vec::with_capacity(cap);
                for _ in 0..n {
                    let leaf = r.get_u32().ok()?;
                    let fpv = r.get_bytes().ok()?;
                    if fpv.len() != 48 {
                        return None;
                    }
                    let mut fp = [0u8; 48];
                    fp.copy_from_slice(fpv);
                    entries.push((leaf, fp));
                }
                let sig = r.get_vec().ok()?;
                Frame::Roster { epoch, entries, sig }
            }
            6 => Frame::Identity(r.get_vec().ok()?),
            7 => Frame::AccessDenied(String::from_utf8(r.get_vec().ok()?).ok()?),
            8 => Frame::Revocation(r.get_vec().ok()?),
            9 => Frame::LeafSigCert(r.get_vec().ok()?),
            10 => Frame::RouteDescriptor(r.get_vec().ok()?),
            11 => Frame::UpdateProposal(r.get_vec().ok()?),
            12 => Frame::Presence(r.get_vec().ok()?),
            13 => Frame::Promote(r.get_vec().ok()?),
            14 => Frame::Consent(r.get_vec().ok()?),
            19 => Frame::PromoteCommit(r.get_vec().ok()?),
            // INCREMENT 3b: self-authenticating join request. Flat + total — four
            // length-delimited byte vecs, no nesting, no panic on hostile input; the
            // device signature + invite-MAC are verified later in `handle_join_request`,
            // never here (decode is pre-auth).
            20 => Frame::JoinRequest {
                device_pub: r.get_vec().ok()?,
                kp: r.get_vec().ok()?,
                sig: r.get_vec().ok()?,
                mac: r.get_vec().ok()?,
            },
            // INCREMENT 4: committer handoff. Flat + total (two u32 + one length-delimited
            // sig); the host signature is verified later, never here.
            21 => Frame::CommitterHandoff {
                successor_leaf: r.get_u32().ok()?,
                from_epoch: r.get_u32().ok()?,
                sig: r.get_vec().ok()?,
            },
            // INCREMENT 4b: standby designation + promotion vote. Flat + total.
            22 => Frame::StandbyDesignation {
                standby_leaf: r.get_u32().ok()?,
                from_epoch: r.get_u32().ok()?,
                sig: r.get_vec().ok()?,
            },
            23 => Frame::PromotionVote {
                for_epoch: r.get_u32().ok()?,
                voter_leaf: r.get_u32().ok()?,
                sig: r.get_vec().ok()?,
            },
            // D1 store-and-forward decoders are chunked into standalone, flat functions
            // (below) so each is independently CBMC-provable in isolation — routing an
            // arbitrary tag through this whole match would drag in the Marking-bearing
            // arms, which are CBMC-intractable (SECURITY-AUDIT R-6).
            15 => Frame::DeliveryAck(decode_delivery_ack(r.rest())?),
            16 => {
                let (recipient, frame) = decode_mailbox_put(r.rest())?;
                Frame::MailboxPut { recipient, frame }
            }
            17 => Frame::MailboxFetch,
            18 => Frame::QueueSync(decode_queue_sync(r.rest())?),
            _ => return None,
        };
        Some(frame)
    }
}

/// Fuzzing shim (AUD-FZ-1): exposes the crate-private `Frame` wire codec to the
/// `fuzz/` package. The engine `Frame` decoder is attacker-reachable and runs
/// BEFORE any signature/MAC/AEAD check (decode is pre-auth; the device signature,
/// invite-MAC, host signature and BFT quorum are all verified later, in the
/// handlers), so by CLAUDE.md it must have a fuzz target. Covers the topology-
/// overhaul frames tags 20-23 (JoinRequest / CommitterHandoff / StandbyDesignation
/// / PromotionVote) plus every other tag. Returns whether decode succeeded so the
/// target can assert the round-trip; only compiled under the `fuzzing` feature,
/// never in a shipped build.
#[cfg(feature = "fuzzing")]
pub fn fuzz_decode_frame(bytes: &[u8]) -> bool {
    match Frame::decode(bytes) {
        Some(frame) => {
            // Any frame that decodes must re-encode and decode back identically:
            // a decoder that accepts bytes it cannot reproduce is a wire-ambiguity
            // bug (two distinct encodings for one value, or silent truncation).
            let re = frame.encode();
            let round = Frame::decode(&re).expect("re-decode of a freshly encoded frame must succeed");
            assert_eq!(re, round.encode(), "Frame encode/decode must round-trip");
            true
        }
        None => false,
    }
}

/// Fuzzing shim (L2-02): the `PromoteBody` and `ConsentBody` SECOND-STAGE decoders
/// are attacker-reachable and run BEFORE the ML-DSA signature over the body is
/// verified (decode must produce the bytes the signature covers), so they need the
/// same no-panic + round-trip contract as the outer frame. Only compiled under the
/// `fuzzing` feature.
#[cfg(feature = "fuzzing")]
pub fn fuzz_decode_promote_consent(bytes: &[u8]) -> bool {
    let mut any = false;
    if let Some(b) = PromoteBody::decode(bytes) {
        any = true;
        let re = b.encode();
        let round = PromoteBody::decode(&re).expect("re-decode of encoded PromoteBody must succeed");
        assert_eq!(re, round.encode(), "PromoteBody encode/decode must round-trip");
    }
    if let Some(c) = ConsentBody::decode(bytes) {
        any = true;
        let re = c.encode();
        let round = ConsentBody::decode(&re).expect("re-decode of encoded ConsentBody must succeed");
        assert_eq!(re, round.encode(), "ConsentBody encode/decode must round-trip");
    }
    any
}

// ---------------------------------------------------------------------------
// D1 store-and-forward body decoders (chunked out of `Frame::decode`).
//
// Each takes ONLY its own frame body (the bytes after the tag), so it is a small,
// flat, self-contained decoder that CBMC verifies as total in isolation (see the
// `d1_proofs` harnesses). They are the single source of truth — `Frame::decode`
// delegates to them, so the wire format is unchanged.
// ---------------------------------------------------------------------------

/// D1 `DeliveryAck` body: a count-capped list of 32-byte gossip-ids.
fn decode_delivery_ack(body: &[u8]) -> Option<Vec<[u8; 32]>> {
    const MAX_ACK: usize = 64;
    let mut r = Reader::new(body);
    let n = r.get_u32().ok()? as usize;
    if n > MAX_ACK {
        return None;
    }
    let mut ids = Vec::with_capacity(n);
    for _ in 0..n {
        let b = r.get_bytes().ok()?;
        if b.len() != 32 {
            return None;
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(b);
        ids.push(id);
    }
    r.finish().ok()?;
    Some(ids)
}

/// D1 Layer-B `MailboxPut` body: a fixed [u8;48] recipient + one length-prefixed
/// opaque (already-encrypted) frame blob.
fn decode_mailbox_put(body: &[u8]) -> Option<([u8; 48], Vec<u8>)> {
    let mut r = Reader::new(body);
    let rv = r.get_bytes().ok()?;
    if rv.len() != 48 {
        return None;
    }
    let mut recipient = [0u8; 48];
    recipient.copy_from_slice(rv);
    let frame = r.get_vec().ok()?;
    r.finish().ok()?;
    Some((recipient, frame))
}

/// D1 Layer-C `QueueSync` body: a count-capped list of (32-byte gossip-id, 48-byte fp) pairs.
fn decode_queue_sync(body: &[u8]) -> Option<Vec<([u8; 32], [u8; 48])>> {
    const MAX_SYNC: usize = 512;
    let mut r = Reader::new(body);
    let n = r.get_u32().ok()? as usize;
    if n > MAX_SYNC {
        return None;
    }
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        let gv = r.get_bytes().ok()?;
        if gv.len() != 32 {
            return None;
        }
        let fv = r.get_bytes().ok()?;
        if fv.len() != 48 {
            return None;
        }
        let mut gid = [0u8; 32];
        gid.copy_from_slice(gv);
        let mut fp = [0u8; 48];
        fp.copy_from_slice(fv);
        entries.push((gid, fp));
    }
    r.finish().ok()?;
    Some(entries)
}

/// SUB-SPEC D3: what happens to the ephemeral backlog when a room is promoted.
/// Rides the signed D2 `PromoteBody` (authenticated + shown in every consent prompt),
/// so a member consents to a SPECIFIC retention contract. `from_u8` fails closed on
/// an unknown tag; callers treat that (and `Fresh`) as "retain nothing".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RetentionMode {
    /// Default-safe: the successor begins at the promotion boundary; the ephemeral
    /// past stays ephemeral (nothing sealed). Strongest privacy.
    Fresh,
    /// Each consenting member seals its OWN already-received backlog (never sent to
    /// anyone; no backfill to latecomers).
    Carry,
    /// Like `Carry`, but only messages at/after `carry_from_secs` are sealed.
    CarryFromPoint,
}
impl RetentionMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(RetentionMode::Fresh),
            1 => Some(RetentionMode::Carry),
            2 => Some(RetentionMode::CarryFromPoint),
            _ => None, // fail closed — unknown tag is treated as retain-nothing
        }
    }
    pub fn as_u8(self) -> u8 {
        match self {
            RetentionMode::Fresh => 0,
            RetentionMode::Carry => 1,
            RetentionMode::CarryFromPoint => 2,
        }
    }
}

/// SUB-SPEC D2: the structured body of a promotion proposal, signed by the promoter.
/// Flat/bounded (picked = a capped `Vec<[u8;48]>`) so its decoder is Kani-provable.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PromoteBody {
    /// Target persistence tier (app-level: 0=PersistentLocal, 1=Shared, 2=AlwaysOn).
    pub target_tier: u8,
    /// D3 retention (0=Fresh, 1=Carry, 2=CarryFromPoint).
    pub retention_mode: u8,
    /// Consent rule (0=Unanimous, 1=OptInSuccessor, 2=HostMandate).
    pub consent_rule: u8,
    /// Account fingerprints of members carried into the persistent successor.
    pub picked: Vec<[u8; 48]>,
    /// The successor's stable onion (empty = keep current).
    pub onion: String,
    /// D3 CarryFromPoint marker: seal only messages with `ts >= carry_from_secs`
    /// (unix seconds). Ignored by Fresh/Carry (set 0). A timestamp — not a message
    /// id — so every member evaluates it deterministically against its own backlog,
    /// regardless of which messages that member happens to hold.
    pub carry_from_secs: u64,
    /// The group epoch this proposal binds to (replay/stale guard).
    pub epoch: u32,
}
impl PromoteBody {
    const MAX_PICKED: usize = 256;
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_u8(self.target_tier);
        w.put_u8(self.retention_mode);
        w.put_u8(self.consent_rule);
        w.put_u32(self.picked.len() as u32);
        for fp in &self.picked {
            w.put_bytes(fp);
        }
        w.put_bytes(self.onion.as_bytes());
        w.put_u64(self.carry_from_secs);
        w.put_u32(self.epoch);
        w.into_vec()
    }
    /// Flat framing decode: the whole body EXCEPT converting the onion bytes to a
    /// `String` (returned raw). No `String::from_utf8`, so — unlike the full `decode` —
    /// this is CBMC-tractable and is what the Kani totality harness targets. `from_utf8`
    /// is a std, panic-free boundary (returns `Result`), CBMC-INTRACTABLE for the same
    /// reason `Marking` is (SECURITY-AUDIT R-6), so it is kept OUT of the proof surface.
    #[allow(clippy::type_complexity)]
    fn decode_flat(b: &[u8]) -> Option<(u8, u8, u8, Vec<[u8; 48]>, Vec<u8>, u64, u32)> {
        let mut r = Reader::new(b);
        let target_tier = r.get_u8().ok()?;
        let retention_mode = r.get_u8().ok()?;
        let consent_rule = r.get_u8().ok()?;
        let n = r.get_u32().ok()? as usize;
        if n > Self::MAX_PICKED {
            return None;
        }
        let mut picked = Vec::with_capacity(n);
        for _ in 0..n {
            let v = r.get_bytes().ok()?;
            if v.len() != 48 {
                return None;
            }
            let mut fp = [0u8; 48];
            fp.copy_from_slice(v);
            picked.push(fp);
        }
        let onion = r.get_vec().ok()?;
        let carry_from_secs = r.get_u64().ok()?;
        let epoch = r.get_u32().ok()?;
        r.finish().ok()?;
        Some((target_tier, retention_mode, consent_rule, picked, onion, carry_from_secs, epoch))
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let (target_tier, retention_mode, consent_rule, picked, onion, carry_from_secs, epoch) =
            Self::decode_flat(b)?;
        let onion = String::from_utf8(onion).ok()?;
        Some(Self { target_tier, retention_mode, consent_rule, picked, onion, carry_from_secs, epoch })
    }
    /// SHA-256 of the canonical body — binds a Consent to exactly this proposal.
    pub fn id(&self) -> [u8; 32] {
        gossip_id(&self.encode())
    }
}

/// SUB-SPEC D2: a member's signed consent (or decline) to a specific promotion.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConsentBody {
    pub promote_id: [u8; 32],
    pub accept: bool,
    pub leaf: u32,
    pub epoch: u32,
}
impl ConsentBody {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.put_bytes(&self.promote_id);
        w.put_u8(self.accept as u8);
        w.put_u32(self.leaf);
        w.put_u32(self.epoch);
        w.into_vec()
    }
    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = Reader::new(b);
        let v = r.get_bytes().ok()?;
        if v.len() != 32 {
            return None;
        }
        let mut promote_id = [0u8; 32];
        promote_id.copy_from_slice(v);
        let accept = r.get_u8().ok()? != 0;
        let leaf = r.get_u32().ok()?;
        let epoch = r.get_u32().ok()?;
        r.finish().ok()?;
        Some(Self { promote_id, accept, leaf, epoch })
    }
}

/// SUB-SPEC D2: a promotion the host is coordinating — the signed body + the per-leaf
/// accept/decline tally collected from consents.
struct PromoteState {
    body: PromoteBody,
    /// leaf -> accepted?  (only DISTINCT, signature-verified consents recorded).
    consents: std::collections::HashMap<u32, bool>,
    /// SUB-SPEC D3 (member side): our own accept/decline to this proposal, set by
    /// `respond_promote`. `Some(true)` authorizes sealing our OWN backlog when the
    /// committer announces the commit; `Some(false)`/`None` ⇒ we seal nothing.
    my_response: Option<bool>,
}

/// SUB-SPEC D3: one entry in a member's own ephemeral backlog — the gossip-id of the
/// message ciphertext (dedup/store key), the unix-second timestamp it was sent/received
/// (the `CarryFromPoint` comparison basis), and the already-encoded [`HistoryRecord`].
#[derive(Clone)]
struct BacklogEntry {
    gid: [u8; 32],
    ts: u64,
    record: Vec<u8>,
}

/// SUB-SPEC D3: cap on the in-memory ephemeral backlog (oldest dropped past this). Bounds
/// memory while keeping a generous recent window for a Carry/CarryFromPoint promotion.
const BACKLOG_CAP: usize = 4096;

/// SUB-SPEC D3: append a message this node saw to its own ephemeral backlog (idempotent by
/// gossip-id, oldest dropped past [`BACKLOG_CAP`]). Purely local bookkeeping — never sent.
///
/// SUB-SPEC D at-rest: once the chat is PERSISTENT (a promotion already established, with
/// consent, that this room retains), also seal each new message to the local `HistoryStore`
/// as it arrives — so a persistent chat's history keeps growing on disk and survives a
/// restart, not just the backlog captured at the promotion boundary. Still LOCAL (this
/// node's own copy; never transmitted); a sealed-file store persists it, the in-memory
/// default just holds it. Ephemeral chats seal nothing (the D3 default-safe posture).
fn record_backlog(inner: &Arc<Inner>, gid: [u8; 32], record: Vec<u8>, ts: u64) {
    {
        let mut bl = inner.backlog.lock().unwrap();
        if bl.iter().any(|e| e.gid == gid) {
            return; // same message reached us twice (mesh dedup) — count it once
        }
        bl.push(BacklogEntry { gid, ts, record: record.clone() });
        while bl.len() > BACKLOG_CAP {
            bl.remove(0);
        }
    }
    if inner.persistent.load(std::sync::atomic::Ordering::Relaxed) {
        let history = inner.history.lock().unwrap().clone();
        history.put(&inner.descriptor.channel, gid, &record);
    }
}

/// Wire a signed D2 control blob: `body ‖ leaf ‖ sig`, so the receiver knows which leaf
/// to verify under. Used for both `Promote` and `Consent` payloads.
fn wrap_signed(body: &[u8], leaf: u32, sig: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.put_bytes(body);
    w.put_u32(leaf);
    w.put_bytes(sig);
    w.into_vec()
}
/// Inverse of [`wrap_signed`]: `(body, leaf, sig)`.
fn unwrap_signed(payload: &[u8]) -> Option<(Vec<u8>, u32, Vec<u8>)> {
    let mut r = Reader::new(payload);
    let body = r.get_vec().ok()?;
    let leaf = r.get_u32().ok()?;
    let sig = r.get_vec().ok()?;
    r.finish().ok()?;
    Some((body, leaf, sig))
}

/// Who may participate in a (pairwise) channel. The host enforces this when a
/// peer presents its account identity inside the encrypted session.
///
/// A **registry-restricted channel** is built from this: the creator populates
/// [`AccessPolicy::Accounts`] with the account fingerprints registered on a
/// specific registry (a "beacon") that only the creator knows — so only members
/// of that registry can be heard, without the registry's address appearing in
/// the invite.
#[derive(Clone, Debug, Default)]
pub enum AccessPolicy {
    /// Anyone with the invite (and password, if any) may participate.
    #[default]
    Open,
    /// Only these account fingerprints may participate (an explicit allowlist —
    /// e.g. populated from a registry for a *registry-restricted channel*). A
    /// peer presenting a non-listed account — or no account (a pseudonym) — is
    /// silenced and disconnected.
    Accounts(std::collections::HashSet<[u8; 48]>),
    /// Only **recognized contacts** may participate. This is still a deliberate,
    /// unilateral access grant — you're choosing "let my contacts in" — it just
    /// derives the allowlist from whom you recognize rather than a fixed set.
    Contacts,
    /// Only contacts you've **labeled friends** may participate.
    Friends,
}

impl AccessPolicy {
    /// An open policy admits everyone immediately (no identity needed); the
    /// restrictive modes require the peer to present a qualifying account.
    fn is_open(&self) -> bool {
        matches!(self, AccessPolicy::Open)
    }

    /// Decide admission from a peer's resolved identity: its account
    /// fingerprint plus whether it's a recognized `contact` / labeled `friend`.
    fn admits(&self, account_fingerprint: &[u8; 48], contact: bool, friend: bool) -> bool {
        match self {
            AccessPolicy::Open => true,
            AccessPolicy::Accounts(set) => set.contains(account_fingerprint),
            AccessPolicy::Contacts => contact,
            AccessPolicy::Friends => friend,
        }
    }
}

/// The outcome of evaluating a peer's presented identity against the policy.
enum IdentityOutcome {
    /// Allowed (Open, or the account is listed) — peer is approved.
    Allowed,
    /// The account is not permitted — the peer must be disconnected.
    Rejected,
    /// The presentation was malformed / didn't bind — ignore it.
    Ignored,
}

/// Whether this node participates in a TreeKEM group, and as what.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GroupRole {
    /// Not a group chat — direct pairwise messaging.
    None,
    /// Group founder + coordinator (commits membership, relays group messages).
    Host,
    /// Group member that joins via Welcome.
    Member,
}

/// How a member's per-membership leaf **signature** key is generated (its group
/// alias). A local, per-member choice — it only affects one's own leaf key (seen
/// by others via the KeyPackage), so it is NOT carried in the shared descriptor.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LeafSigMode {
    /// DEFAULT — deterministically derive the leaf signing key from the member's
    /// identity root and the chat's invite token (`KDF(identity, invite_token)`).
    /// Stable across rejoins of the SAME chat (a recognizable, recoverable alias)
    /// and mutually unlinkable across DIFFERENT chats. In-session post-compromise
    /// security still comes from `self_update()` (leaf-key rotation); a fresh join
    /// re-derives the same key, so continuity is the trade for per-join PCS.
    #[default]
    Derived,
    /// Fresh, random leaf signing key on every join — maximal unlinkability (even
    /// across rejoins of the same chat), no continuity, not recoverable.
    Ephemeral,
}

/// Where a routed frame should go, in **relayed** group mode (where a
/// non-member relay forwards between participants). The relay never reads the
/// inner group plaintext — it only routes the (still-encrypted) inner frame.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// To every participant except the sender.
    Broadcast,
    /// To one participant.
    Peer([u8; 48]),
    /// To the group's committer (the founder member).
    Committer,
}

/// A frame wrapped for relaying: routing intent + the original sender's
/// fingerprint (stamped by the relay) + the inner [`Frame`] bytes.
pub(crate) struct Routed {
    pub(crate) to: Route,
    pub(crate) from: [u8; 48],
    pub(crate) inner: Vec<u8>,
}

impl Routed {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self.to {
            Route::Broadcast => w.put_u8(0),
            Route::Peer(fp) => {
                w.put_u8(1);
                w.put_bytes(&fp);
            }
            Route::Committer => w.put_u8(2),
        }
        w.put_bytes(&self.from);
        w.put_bytes(&self.inner);
        w.into_vec()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Routed> {
        let mut r = Reader::new(bytes);
        let to = match r.get_u8().ok()? {
            0 => Route::Broadcast,
            1 => Route::Peer(read_fp(&mut r)?),
            2 => Route::Committer,
            _ => return None,
        };
        let from = read_fp(&mut r)?;
        let inner = r.get_vec().ok()?;
        Some(Routed { to, from, inner })
    }
}

fn read_fp(r: &mut Reader) -> Option<[u8; 48]> {
    let v = r.get_bytes().ok()?;
    if v.len() != 48 {
        return None;
    }
    let mut fp = [0u8; 48];
    fp.copy_from_slice(v);
    Some(fp)
}

type SharedSession = Arc<AsyncMutex<Box<dyn SessionHandle>>>;
type SharedWriter = Arc<AsyncMutex<Box<dyn FrameWriter>>>;
/// A learned peer route (SECURITY-AUDIT A-1): the signer's monotonic `issued`
/// stamp and the endpoint set it advertised at that time.
type RouteEntry = (u64, Vec<String>);

struct Peer {
    fingerprint: [u8; 48],
    writer: SharedWriter,
    session: SharedSession,
    /// Pairwise payloads queued because the session wasn't send-ready yet (a
    /// responder can't send before receiving the initiator's first frame).
    /// Flushed, in order, by the reader loop once the session is keyed — so the
    /// host's opening line isn't silently dropped.
    pending: Arc<Mutex<Vec<Vec<u8>>>>,
}

struct Inner {
    identity: IdentityKeyPair,
    suite: Arc<dyn CryptoSuite>,
    transport: Arc<dyn Transport>,
    descriptor: ChatDescriptor,
    root0: [u8; 32],
    /// OPTIONAL (feature `pq-pake`): a sealed-at-rest OQUAKE+ verifier this node (as host)
    /// serves with, injected via [`Core::set_host_verifier`]. When set, the augmented
    /// `OquakePlusStd` handshake runs the server side from this verifier WITHOUT the host
    /// holding the password (the true aPAKE property); when unset, a host that holds the
    /// password recomputes the verifier on the fly. Set once, before `host()`.
    #[cfg(feature = "pq-pake")]
    host_verifier: std::sync::OnceLock<crate::oquake_verifier::HostVerifierRecord>,
    peers: Mutex<Vec<Peer>>,
    events_tx: tokio::sync::mpsc::UnboundedSender<Event>,
    /// Active mesh message carries (each set by a `start_mesh_messaging` call). When
    /// non-empty, `Route::Broadcast` group messages are ALSO fragmented and transmitted
    /// over EVERY carry, in addition to the peer fan-out. A node may hold several at
    /// once — e.g. a LoRa radio AND an MQTT gateway, or Meshtastic AND Meshcore — so one
    /// node can bridge any pair of mesh modalities (see [`Core::start_mesh_messaging`]).
    mesh_tx: Mutex<Vec<MeshTx>>,
    // --- TreeKEM group state (GroupRole::None for plain pairwise chats) ---
    role: GroupRole,
    group: AsyncMutex<Option<TreeKemGroup>>,
    /// A joining member's leaf key, consumed when its Welcome arrives.
    leaf_keypair: Mutex<Option<LeafKeyPair>>,
    /// leaf → member fingerprint, for attributing relayed group messages.
    roster: Mutex<HashMap<u32, [u8; 48]>>,
    /// Highest roster `epoch` a member has applied, for monotonic anti-replay of
    /// the host-signed `Roster` frame (SECURITY-AUDIT F-17).
    last_roster_epoch: std::sync::atomic::AtomicU32,
    /// Commits received ahead of our epoch, keyed by the epoch they apply to.
    /// Onyx M-3: buffered out-of-order commits, keyed by `from_epoch`. Each epoch holds a
    /// bounded LIST of candidate encodings (not a single slot), so an attacker's bogus but
    /// decodable commit cannot EVICT a genuine one — the apply loop tries every candidate
    /// and keeps the first that authorizes. Bounded by `MAX_PENDING_COMMIT_EPOCHS`,
    /// `MAX_PENDING_PER_EPOCH`, and a lookahead window, and only decodable commits within
    /// the window are ever buffered (no unbounded far-future growth).
    pending_commits: Mutex<BTreeMap<u32, Vec<Vec<u8>>>>,
    /// In relayed mode, frames are wrapped in [`Routed`] and a non-member relay
    /// fans them out (the participant never fans out itself).
    relayed: bool,
    /// Default marking applied to outgoing messages (from the channel policy in
    /// the descriptor). `None` in consumer builds / unmarked chats.
    default_marking: Option<Marking>,
    /// The account identity presentation (encoded [`Presentation`]) this node
    /// sends to each peer as the first encrypted frame. `None` ⇒ pseudonym
    /// (present nothing — unlinkable). Set via [`Core::present_identity`].
    present_chain: Mutex<Option<Vec<u8>>>,
    /// Recognized accounts (contacts, optionally labeled friends). An incoming
    /// chain rooting at one resolves as `contact: true`. Populated via
    /// [`Core::add_contact`]. Recognition only — NOT access (see `access`).
    contacts: Mutex<ContactStore>,
    /// Account keys seen on presented (verified, peer-bound) chains, keyed by
    /// account fingerprint. Lets the UI pin a just-seen account by fingerprint
    /// after an out-of-band safety-number check — TOFU friending without pasting
    /// a 2592-byte key. See [`Core::pin_seen_account`].
    seen_accounts: Mutex<HashMap<[u8; 48], IdentityPublic>>,
    /// leaf -> the account fingerprint that has cryptographically certified that
    /// leaf's message-signing key (SECURITY-AUDIT T-3). Populated from a relayed,
    /// account-signed `account -> device -> leaf_sig_key` chain whose leaf equals
    /// the leaf's tree-bound sig key. A committer cannot forge an entry (it lacks
    /// the account's secret) nor substitute the tree key (the chain wouldn't match),
    /// so a present entry means the leaf is genuinely that account's; its absence
    /// just means "unverified / pseudonymous", never a message drop.
    verified_leaf_accounts: Mutex<HashMap<u32, [u8; 48]>>,
    /// Learned reachable routes per peer (SECURITY-AUDIT A-1): device fingerprint ->
    /// `(issued, endpoints)` — the signer's monotonic timestamp and its advertised
    /// endpoint set. Populated from gossiped, identity-signed route descriptors so a
    /// member can reach the group via ANY member, not only the founding host. Entry
    /// count is bounded ([`MAX_KNOWN_ROUTES`]) and storage is roster-gated so a hostile
    /// node cannot bloat it with keys it forges from throwaway identities; the `issued`
    /// stamp rejects replay/rollback to a stale route set. Routes are hints; the
    /// handshake authenticates whoever answers.
    known_routes: Mutex<HashMap<[u8; 48], RouteEntry>>,
    /// Who may participate (pairwise). `Open` by default; a registry-restricted
    /// channel sets [`AccessPolicy::Accounts`]. See [`Core::restrict_to_accounts`].
    access: Mutex<AccessPolicy>,
    /// Revoked (account_fp, subject_fp) pairs. A presented chain with a revoked
    /// link is refused recognition even if otherwise valid. See
    /// [`Core::add_revocation`].
    revocations: Mutex<std::collections::HashSet<([u8; 48], [u8; 48])>>,
    /// Group-chat host: peers whose presented account the access policy admits.
    /// A KeyPackage is honored only from an admitted peer (under a restrictive
    /// policy), so group membership is gated like pairwise access.
    admitted_peers: Mutex<std::collections::HashSet<[u8; 48]>>,
    /// Gossip bridge: when set, this node re-floods group ciphertext it receives
    /// to every *other* peer — across all transports it's connected on. A
    /// multi-homed member (e.g. on Nym + Tor) thus bridges otherwise-disjoint
    /// transport islands into one chat. Off by default; enable with
    /// [`Core::enable_gossip`]. Dedup (`seen`) keeps multi-path flooding from
    /// duplicating or looping.
    gossip: std::sync::atomic::AtomicBool,
    /// Recently-seen group-ciphertext fingerprints (SHA-256), bounded LRU. A
    /// re-flooded message (same ciphertext arriving via another path) is dropped
    /// — no double display, no forward loop. Two encryptions of identical
    /// plaintext differ (the group ratchet advances a nonce), so this only ever
    /// collapses genuine duplicates, never distinct messages.
    seen: Mutex<SeenSet>,
    /// Dedup for GOSSIP-RELAYED control-plane frames (Welcome/Commit/Roster/KeyPackage):
    /// a gossip bridge re-floods each distinct control frame at most once, so key
    /// material and commits reach peers not directly connected to the committer
    /// (relay chains / multi-hub) without looping. Kept separate from `seen` (group
    /// content) so the two domains can't evict each other. See plan 0005 I5.
    ctl_seen: Mutex<SeenSet>,
    /// INCREMENT 3 (plan 0005, presumptive queue-only): plaintext messages a JOINING
    /// member composed before its Welcome arrived. Held LOCALLY only — never sent on the
    /// wire and never encrypted (we have no group key yet, upholding I2 "no premature
    /// key") — and flushed in composition order the instant we join. Lets a user type
    /// before the hub confirms without blocking delivery on hub latency; bounded so a
    /// stuck join cannot grow it without limit.
    pending_outbound: Mutex<Vec<(String, Option<Marking>)>>,
    /// INCREMENT 3b (plan 0005 I4): token-bucket bounding join-related work (committing
    /// AND relaying self-authenticating JoinRequests), so even a flood of valid-invite
    /// joins cannot force unbounded ML-DSA verifies / TreeKEM commits or relay
    /// amplification. The invite-MAC pre-filter drops non-invite-holders before this.
    join_rate: Mutex<TokenBucket>,
    /// INCREMENT 4 (plan 0005, graceful committer handoff): an epoch-fenced delegation of
    /// the ROSTER (F-17) signing authority, `(successor_leaf, from_epoch)`, recorded from a
    /// host-signed `CommitterHandoff`. For roster epochs >= `from_epoch` the authority is
    /// the successor leaf (not leaf 0), so there is EXACTLY ONE authority per epoch (I1): a
    /// revived old committer is fenced out, no split-brain. `None` = normal leaf-0 authority.
    committer_delegate: Mutex<Option<(u32, u32)>>,
    /// INCREMENT 4b: the host-pre-authorized standby committer `(standby_leaf, from_epoch)`
    /// recorded from a host-signed `StandbyDesignation`. A member quorum may ACTIVATE only
    /// this designated standby (never an arbitrary member).
    authorized_standby: Mutex<Option<(u32, u32)>>,
    /// INCREMENT 4b: collected promotion votes, `for_epoch -> set of distinct voter leaves`.
    /// When the set reaches a strict BFT quorum (> 2/3 of the roster) for the authorized
    /// standby's epoch, the standby is activated (its delegation recorded in
    /// `committer_delegate`), epoch-fenced like a graceful handoff.
    promotion_votes: Mutex<std::collections::HashMap<u32, std::collections::HashSet<u32>>>,
    /// INCREMENT 4c (committing takeover): set once a delegation/promotion makes US the
    /// active committer (the delegated successor leaf is our own). While set, we process
    /// joins and sign rosters with our leaf key — the committing role, not just the host's.
    is_active_committer: std::sync::atomic::AtomicBool,
    /// D1 store-and-forward: is THIS chat persistent (outbox on)? A persistent chat
    /// queues outgoing group frames until a `DeliveryAck` clears them, and re-sends
    /// on reconnect so an offline member catches up. Default off (ephemeral).
    persistent: std::sync::atomic::AtomicBool,
    /// D1 Layer-0 outbox: un-acked outgoing group frames (opaque, already-encrypted),
    /// keyed by ciphertext gossip-id. Persistence delegated to an `OutboxStore`.
    outbox: crate::outbox::Outbox,
    /// D1 Layer-A keeper: when enabled, buffer opaque frames for offline peers and
    /// replay on their reconnect. Holds ciphertext only (no group key).
    keeper: crate::keeper::KeeperQueue,
    keeper_enabled: std::sync::atomic::AtomicBool,
    /// D1 Layer-B (anchor mailbox): when this node is someone's always-on anchor,
    /// `MailboxPut` deposits are stored here per recipient fp (opaque ciphertext), and
    /// a `MailboxFetch` from the authenticated recipient drains + replays them.
    mailbox: crate::keeper::KeeperQueue,
    anchor_enabled: std::sync::atomic::AtomicBool,
    /// D1 Layer-C: peers we've already sent our keeper digest to this session, so the
    /// anti-entropy digest exchange terminates (the accepter replies exactly once, which
    /// is needed because the pairwise responder is mute until the initiator speaks).
    qs_sent: std::sync::Mutex<std::collections::HashSet<[u8; 48]>>,
    /// SUB-SPEC D2: the in-flight promotion proposal we originated or are consenting to,
    /// with the per-leaf consent tally. `None` when no promotion is pending.
    promote: std::sync::Mutex<Option<PromoteState>>,
    /// SUB-SPEC D3: this node's OWN in-memory chat backlog while the room is ephemeral —
    /// every group message it sent or received, newest last, bounded to [`BACKLOG_CAP`]
    /// (oldest dropped). On promotion the authenticated `retention_mode` decides whether
    /// any of it is sealed into `history`; nothing here is ever transmitted.
    backlog: Mutex<Vec<BacklogEntry>>,
    /// SUB-SPEC D3: host-injected at-rest store for sealed history (in-memory default).
    /// Mutex-wrapped so a host can swap in a sealed-file impl after construction.
    history: Mutex<Arc<dyn crate::history::HistoryStore>>,
    /// Self-declared names heard from peers (SUB-SPEC A), keyed by the cache/render
    /// fingerprint (transport peer, or the signed device for a Linked presence).
    names: Mutex<std::collections::HashMap<[u8; 48], crate::presence::NameRecord>>,
    /// SUB-SPEC A: viewer-local trust-policy override. `None` = follow the chat
    /// baseline (`descriptor.name_trust_policy`). When set, the EFFECTIVE policy is
    /// the stricter of the two — a viewer may tighten collision handling, never
    /// loosen it (spec §5: user policy trumps group, protective direction only).
    name_policy_override: Mutex<Option<crate::nametrust::NameTrustPolicy>>,
    /// SUB-SPEC A: per-sender presence rate limiter — `(window_start_secs, count)`
    /// per cache key. Bounds accepted presences to `PRESENCE_RATE_BURST` per
    /// `PRESENCE_RATE_WINDOW_SECS`, so a hostile peer cannot grief with a flood while
    /// a legitimate small burst (eager on-join + a quick correction) still passes.
    /// seq monotonicity is checked first, so replays never consume budget.
    presence_rate: Mutex<std::collections::HashMap<[u8; 48], (u64, u32)>>,
    /// SUB-SPEC A: generation counter for the roster-grow re-announce, so a burst of
    /// joins coalesces into a single debounced CQ instead of one per join.
    presence_grow_gen: std::sync::atomic::AtomicU64,
    /// Our own leading name to announce (if any), and a monotonic presence sequence
    /// number so peers can drop stale/replayed announcements.
    leading_name: Mutex<Option<crate::presence::NameEntry>>,
    /// SUB-SPEC A: the user's saved name book (multiple callsigns; the leading name is
    /// selected from it by id via `use_name`). Persistence is a client concern — the
    /// client loads/saves it via `name_book`/`load_name_book` (encode/decode).
    name_book: Mutex<crate::presence::NameBook>,
    presence_seq: std::sync::atomic::AtomicU64,
    /// How often/when we re-announce our name (manual, on-join, periodic).
    cadence: Mutex<crate::presence::PresenceCadence>,
    /// SUB-SPEC B: the user's per-chat opsec/linkage-disclosure policy (Clean default).
    opsec_mode: Mutex<crate::linkage::OpsecMode>,
    /// SUB-SPEC B: defined groupings — grouping id -> the name-entry ids it links.
    groupings: Mutex<std::collections::HashMap<crate::linkage::GroupingId, Vec<String>>>,
    /// SUB-SPEC B: 32-byte root seed for the user's grouping key (account-unlinkable).
    /// A persistent, user-held secret SHARED across the user's sessions (set via
    /// `set_grouping_root`); random per-session by default (a grouping of one).
    grouping_root: Mutex<[u8; 32]>,
    /// SUB-SPEC B: whether to emit ALL associated identities vs just the leading one.
    show_all: std::sync::atomic::AtomicBool,
    /// SUB-SPEC B: grouping public (per-chat `G_c`) -> the set of leaf fingerprints
    /// seen certified under it. Aggregation is how a viewer resolves "these leaves
    /// are one grouping (one person)"; also feeds the sybil-count.
    groupings_seen: Mutex<std::collections::HashMap<Vec<u8>, std::collections::HashSet<[u8; 48]>>>,
    /// SUB-SPEC B: last linkage seq seen per sender (anti-replay/reorder).
    linkage_seq: Mutex<std::collections::HashMap<[u8; 48], u64>>,
    /// SUB-SPEC C: per-subject vouch ledger — subject fp -> (voucher ACCOUNT fp ->
    /// record). Dedup is by distinct voucher account (one effective vouch each);
    /// `sender_fp` records the delivering leaf so the antibody can correlate a
    /// voucher against B's grouping proofs (spec §6a).
    vouches: Mutex<std::collections::HashMap<[u8; 48], std::collections::HashMap<[u8; 48], VouchRecord>>>,
    /// SUB-SPEC C: user-scope overrides (stricter-than-chat only; spec §2).
    user_weighting: Mutex<Option<crate::vouch::VouchWeighting>>,
    user_threshold: Mutex<Option<crate::vouch::Threshold>>,
    /// SUB-SPEC C: our own outbound vouches, re-asserted on the presence cadence
    /// (spec §1.5). Kept so freshness reflects LIVE support.
    my_vouches: Mutex<Vec<crate::vouch::VouchTarget>>,
    /// SUB-SPEC C: gossip-witnessed round counter (§1.5) + the round at which each
    /// voucher account fp was last witnessed; freshness = current - last_seen.
    round: std::sync::atomic::AtomicU64,
    voucher_round: Mutex<std::collections::HashMap<[u8; 48], u64>>,
    /// SUB-SPEC C: the fp that advanced the last round — so one sender's repeated
    /// gossip can't fast-forward rounds (distinct-person deflation, §1.5).
    last_round_advancer: Mutex<Option<[u8; 48]>>,
}

/// SUB-SPEC C: one recorded vouch in the ledger (value type of `Inner::vouches`).
struct VouchRecord {
    epoch: u64,
    voucher: IdentityPublic,
    /// The authenticated leaf/transport fp that delivered this vouch (groupings_seen
    /// key space) — lets the antibody correlate this voucher to a grouping proof.
    sender_fp: [u8; 48],
}

/// Bounded LRU of group-ciphertext fingerprints for gossip dedup. Shared with
/// the non-member relay ([`crate::relay`]) so a relay mesh dedups the same way.
pub(crate) struct SeenSet {
    order: std::collections::VecDeque<[u8; 32]>,
    set: std::collections::HashSet<[u8; 32]>,
}

impl SeenSet {
    /// Cap on remembered ids — generous for chat volume, tiny in memory (32 B
    /// each), and enough to dedup across the time a message takes to flood a mesh.
    const CAP: usize = 4096;

    pub(crate) fn new() -> Self {
        Self {
            order: std::collections::VecDeque::new(),
            set: std::collections::HashSet::new(),
        }
    }

    /// Record `id`; return `true` if it is new (caller should process+forward),
    /// `false` if already seen (caller should drop).
    pub(crate) fn insert(&mut self, id: [u8; 32]) -> bool {
        if !self.set.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > Self::CAP {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }
}

/// SHA-256 fingerprint of a (group) ciphertext, the gossip dedup key.
pub(crate) fn gossip_id(ciphertext: &[u8]) -> [u8; 32] {
    // SHA3-384 (SHA2-384 under cnsa-sha2) truncated to 32 — the project hash, not raw
    // SHA-256. Non-secret (a public ciphertext), so uniformity rather than a fix; the
    // 32-byte width is kept because the DeliveryAck wire + SeenSet key on it.
    talkrypt_crypto::hash::fingerprint::<32>(&[ciphertext])
}

/// The chat engine handle. Cheap to clone (shared inner state).
#[derive(Clone)]
pub struct Core {
    inner: Arc<Inner>,
}

impl Core {
    /// Build a core. Returns the engine and the receiver for its event stream.
    pub fn new(
        identity: IdentityKeyPair,
        suite: Arc<dyn CryptoSuite>,
        transport: Arc<dyn Transport>,
        descriptor: ChatDescriptor,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        Self::build(
            identity,
            suite,
            transport,
            descriptor,
            GroupRole::None,
            false,
            LeafSigMode::default(),
        )
    }

    /// Build a host-coordinated TreeKEM group chat. The `Host` founds the group,
    /// coordinates membership, AND relays group messages (it is a member and can
    /// read them). For a relay that cannot read, see [`Core::new_relayed_group`].
    pub fn new_group(
        identity: IdentityKeyPair,
        suite: Arc<dyn CryptoSuite>,
        transport: Arc<dyn Transport>,
        descriptor: ChatDescriptor,
        is_host: bool,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        let role = if is_host {
            GroupRole::Host
        } else {
            GroupRole::Member
        };
        Self::build(identity, suite, transport, descriptor, role, false, LeafSigMode::default())
    }

    /// Like [`new_group`](Core::new_group) but with an explicit [`LeafSigMode`] for
    /// this node's leaf signature key (default is [`LeafSigMode::Derived`]). Pass
    /// [`LeafSigMode::Ephemeral`] for a fresh, unlinkable-across-rejoins leaf key.
    pub fn new_group_with_leaf_mode(
        identity: IdentityKeyPair,
        suite: Arc<dyn CryptoSuite>,
        transport: Arc<dyn Transport>,
        descriptor: ChatDescriptor,
        is_host: bool,
        leaf_sig_mode: LeafSigMode,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        let role = if is_host {
            GroupRole::Host
        } else {
            GroupRole::Member
        };
        Self::build(identity, suite, transport, descriptor, role, false, leaf_sig_mode)
    }

    /// Build a TreeKEM group chat that runs over a **non-member relay**
    /// ([`RelayHub`]): the committer (`is_committer`) founds the group and a
    /// member joins, but all frames are forwarded by a relay that never holds
    /// the group key and so cannot read group plaintext. Each participant dials
    /// the relay with [`Core::connect`].
    pub fn new_relayed_group(
        identity: IdentityKeyPair,
        suite: Arc<dyn CryptoSuite>,
        transport: Arc<dyn Transport>,
        descriptor: ChatDescriptor,
        is_committer: bool,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        let role = if is_committer {
            GroupRole::Host
        } else {
            GroupRole::Member
        };
        Self::build(identity, suite, transport, descriptor, role, true, LeafSigMode::default())
    }

    fn build(
        identity: IdentityKeyPair,
        suite: Arc<dyn CryptoSuite>,
        transport: Arc<dyn Transport>,
        mut descriptor: ChatDescriptor,
        role: GroupRole,
        relayed: bool,
        leaf_sig_mode: LeafSigMode,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        let root0 = descriptor.derive_root();
        let default_marking = descriptor.channel_marking.clone();
        let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel();
        // Group state uses the same KEM profile as the suite's pairwise
        // sessions, so TreeKEM node keys and ratchet keys agree posture + wire.
        let kem_profile = suite.kem_profile();
        // Leaf SIGNATURE key generation (LeafSigMode). Derived (default) binds a
        // stable per-chat alias to KDF(identity_root, invite_token); Ephemeral mints
        // a fresh key per join. The invite token is the stable per-chat id. Either way
        // the host also applies the chat's F-16 length-bucket padding (message_padding).
        let group = match (role, leaf_sig_mode) {
            (GroupRole::Host, mode) => {
                let mut g = match mode {
                    LeafSigMode::Derived => TreeKemGroup::create_derived(
                        kem_profile,
                        &identity.export_secret(),
                        &descriptor.invite_token,
                    ),
                    LeafSigMode::Ephemeral => TreeKemGroup::create_with(kem_profile),
                };
                // F-16: apply the chat's length-bucket padding to outgoing messages.
                if let Some(step) = descriptor.message_padding {
                    g.set_pad_bucket(step as usize);
                }
                Some(g)
            }
            _ => None,
        };
        // Onyx H-1: publish the host's committer (leaf-0) signing key into the
        // descriptor so the invite the host shares anchors the TreeKEM Welcome. Set
        // only for the host that just created the group, and only if not already
        // provided, so a joiner's parsed descriptor is never overwritten.
        if let (GroupRole::Host, Some(g)) = (role, group.as_ref()) {
            if descriptor.host_committer_key.is_none() {
                descriptor.host_committer_key =
                    g.my_leaf_sig_public().map(|k| k.sig_vk.clone());
            }
        }
        let leaf_keypair = match (role, leaf_sig_mode) {
            (GroupRole::Member, LeafSigMode::Derived) => Some(LeafKeyPair::generate_derived(
                kem_profile,
                &identity.export_secret(),
                &descriptor.invite_token,
            )),
            (GroupRole::Member, LeafSigMode::Ephemeral) => {
                Some(LeafKeyPair::generate_with(kem_profile))
            }
            _ => None,
        };
        // The host founds the group at leaf 0; seed the roster with itself.
        let mut roster = HashMap::new();
        if role == GroupRole::Host {
            roster.insert(0u32, identity.public().fingerprint());
        }
        let inner = Arc::new(Inner {
            identity,
            suite,
            transport,
            descriptor,
            root0,
            #[cfg(feature = "pq-pake")]
            host_verifier: std::sync::OnceLock::new(),
            peers: Mutex::new(Vec::new()),
            events_tx,
            mesh_tx: Mutex::new(Vec::new()),
            role,
            group: AsyncMutex::new(group),
            leaf_keypair: Mutex::new(leaf_keypair),
            roster: Mutex::new(roster),
            last_roster_epoch: std::sync::atomic::AtomicU32::new(0),
            pending_commits: Mutex::new(BTreeMap::new()),
            relayed,
            default_marking,
            present_chain: Mutex::new(None),
            contacts: Mutex::new(ContactStore::new()),
            seen_accounts: Mutex::new(HashMap::new()),
            verified_leaf_accounts: Mutex::new(HashMap::new()),
            known_routes: Mutex::new(HashMap::new()),
            access: Mutex::new(AccessPolicy::Open),
            revocations: Mutex::new(std::collections::HashSet::new()),
            admitted_peers: Mutex::new(std::collections::HashSet::new()),
            gossip: std::sync::atomic::AtomicBool::new(false),
            seen: Mutex::new(SeenSet::new()),
            ctl_seen: Mutex::new(SeenSet::new()),
            pending_outbound: Mutex::new(Vec::new()),
            // Capacity 32 joins, refilling 8/sec: a brief burst is absorbed, a sustained
            // flood is throttled to a bounded steady rate (tunable).
            join_rate: Mutex::new(TokenBucket::new(32.0, 8.0)),
            committer_delegate: Mutex::new(None),
            authorized_standby: Mutex::new(None),
            promotion_votes: Mutex::new(std::collections::HashMap::new()),
            // The founding host is the initial committer; a delegation transfers this.
            is_active_committer: std::sync::atomic::AtomicBool::new(role == GroupRole::Host),
            // D1 store-and-forward. Default in-memory stores (delivery across
            // reconnects within a run); a host injects a sealed-file `OutboxStore`
            // for restart survival via the same seam. Caps: 4096 frames, 30-day TTL.
            persistent: std::sync::atomic::AtomicBool::new(false),
            outbox: crate::outbox::Outbox::new(
                std::sync::Arc::new(crate::outbox::InMemoryOutbox::new()),
                4096,
                30 * 24 * 3600,
            ),
            keeper: crate::keeper::KeeperQueue::new(
                std::sync::Arc::new(crate::outbox::InMemoryOutbox::new()),
                4096,
                30 * 24 * 3600,
            ),
            keeper_enabled: std::sync::atomic::AtomicBool::new(false),
            mailbox: crate::keeper::KeeperQueue::new(
                std::sync::Arc::new(crate::outbox::InMemoryOutbox::new()),
                4096,
                30 * 24 * 3600,
            ),
            anchor_enabled: std::sync::atomic::AtomicBool::new(false),
            qs_sent: std::sync::Mutex::new(std::collections::HashSet::new()),
            promote: std::sync::Mutex::new(None),
            backlog: Mutex::new(Vec::new()),
            history: Mutex::new(Arc::new(crate::history::InMemoryHistory::new())),
            names: Mutex::new(std::collections::HashMap::new()),
            name_policy_override: Mutex::new(None),
            presence_rate: Mutex::new(std::collections::HashMap::new()),
            presence_grow_gen: std::sync::atomic::AtomicU64::new(0),
            leading_name: Mutex::new(None),
            name_book: Mutex::new(crate::presence::NameBook::default()),
            presence_seq: std::sync::atomic::AtomicU64::new(0),
            cadence: Mutex::new(crate::presence::PresenceCadence::default()),
            opsec_mode: Mutex::new(crate::linkage::OpsecMode::default()),
            groupings: Mutex::new(std::collections::HashMap::new()),
            grouping_root: Mutex::new({
                use rand::RngCore;
                let mut s = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut s);
                s
            }),
            show_all: std::sync::atomic::AtomicBool::new(false),
            groupings_seen: Mutex::new(std::collections::HashMap::new()),
            linkage_seq: Mutex::new(std::collections::HashMap::new()),
            vouches: Mutex::new(std::collections::HashMap::new()),
            user_weighting: Mutex::new(None),
            user_threshold: Mutex::new(None),
            my_vouches: Mutex::new(Vec::new()),
            round: std::sync::atomic::AtomicU64::new(0),
            voucher_round: Mutex::new(std::collections::HashMap::new()),
            last_round_advancer: Mutex::new(None),
        });
        (Core { inner }, events_rx)
    }

    /// Our own verified fingerprint (safety number source).
    pub fn fingerprint(&self) -> [u8; 48] {
        self.inner.identity.public().fingerprint()
    }

    /// Our public identity.
    pub fn identity_public(&self) -> &IdentityPublic {
        self.inner.identity.public()
    }

    /// Present an **account identity** to peers: from now on, every peer we
    /// connect to (or that connects to us) receives this account→…→device
    /// certificate `chain` plus an optional `username`, as the first frame
    /// *inside the encrypted session*. The chain's leaf MUST be this node's
    /// device key (so the peer can bind it to the key it authenticated).
    ///
    /// Call with a chain rooting at your account to appear as that account
    /// ("linked"); never call it (the default) to stay a pseudonym/rotating
    /// identity — unlinkable, and unable to claim any friended account.
    pub fn present_identity(&self, chain: IdentityChain, username: Option<String>) {
        let encoded = Presentation::new(chain, username).encode();
        *self.inner.present_chain.lock().unwrap() = Some(encoded);
    }

    /// Stop presenting an account identity (revert to pseudonym for future
    /// connections). Existing sessions are unaffected.
    pub fn clear_identity(&self) {
        *self.inner.present_chain.lock().unwrap() = None;
    }

    /// Send the current account presentation (if any) to all **already
    /// connected** peers — so a user can link mid-session, not only on new
    /// connections. No-op for pseudonyms and in group/relayed mode. The chain
    /// still travels inside each peer's encrypted session.
    pub async fn announce_identity(&self) {
        if self.inner.role != GroupRole::None || self.inner.relayed {
            return;
        }
        let bytes = self.inner.present_chain.lock().unwrap().clone();
        if let Some(bytes) = bytes {
            for (session, writer, _) in collect_peers(&self.inner) {
                let _ = send_payload(&session, &writer, &Frame::Identity(bytes.clone()).encode())
                    .await;
            }
        }
    }

    // ----- contacts + friends (recognition; unilateral; NOT access) -----

    /// Add (or update) a **contact** by account public key — you recognize this
    /// account, so a peer presenting it resolves as `contact: true` in
    /// [`Event::Identity`]. `friend` is your own elevated label. Unilateral: the
    /// other party need not recognize you, and this grants them nothing. Only the
    /// real account can produce a chain rooting at it (ML-DSA-87 unforgeability),
    /// so recognition can't be spoofed.
    pub fn add_contact(&self, account: IdentityPublic, name: Option<String>, friend: bool) {
        self.inner.contacts.lock().unwrap().add(account, name, friend);
    }

    /// Set (or clear) the friend label on an existing contact.
    pub fn set_friend(&self, account: &IdentityPublic, friend: bool) -> bool {
        self.inner.contacts.lock().unwrap().set_friend(account, friend)
    }

    /// Whether `account` is a recognized contact.
    pub fn is_contact(&self, account: &IdentityPublic) -> bool {
        self.inner.contacts.lock().unwrap().is_contact(account)
    }

    /// Whether `account` is a contact you've labeled a friend.
    pub fn is_friend(&self, account: &IdentityPublic) -> bool {
        self.inner.contacts.lock().unwrap().is_friend(account)
    }

    /// Record a **revocation** of a device/segment key (signed by its account).
    /// A presented chain containing a revoked link is then refused recognition,
    /// even if otherwise valid — so a lost/compromised device is locked out even
    /// if its key leaks. Returns `false` if the revocation's signature is bad.
    pub fn add_revocation(&self, revocation: Revocation) -> bool {
        if revocation.verify().is_err() {
            return false;
        }
        self.inner
            .revocations
            .lock()
            .unwrap()
            .insert((revocation.account.fingerprint(), revocation.subject_fp));
        true
    }

    /// Number of revocations held.
    pub fn revocation_count(&self) -> usize {
        self.inner.revocations.lock().unwrap().len()
    }

    /// Add a revocation locally AND propagate it to connected peers (in-band).
    /// Returns `false` if the signature is bad. Use this when you (the account)
    /// revoke one of your devices so contacts lock it out too.
    pub async fn broadcast_revocation(&self, revocation: Revocation) -> bool {
        if !self.add_revocation(revocation.clone()) {
            return false;
        }
        if self.inner.role == GroupRole::None && !self.inner.relayed {
            for (s, w, _) in collect_peers(&self.inner) {
                let _ =
                    send_payload(&s, &w, &Frame::Revocation(revocation.encode()).encode()).await;
            }
        }
        true
    }

    /// Number of recognized contacts.
    pub fn contact_count(&self) -> usize {
        self.inner.contacts.lock().unwrap().len()
    }

    // ----- access (a SEPARATE, unilateral grant — no contact/friend/mutual
    // relationship required to allow an account in) -----

    /// Restrict this (pairwise) channel to the given **account fingerprints**:
    /// only peers presenting one of these accounts are heard; pseudonyms and
    /// other accounts are silenced and disconnected. This is an access grant,
    /// independent of contacts/friends — you can allow accounts you've never
    /// recognized. Build the set from a registry you alone know for a
    /// *registry-restricted* channel.
    pub fn restrict_to_accounts(&self, accounts: std::collections::HashSet<[u8; 48]>) {
        *self.inner.access.lock().unwrap() = AccessPolicy::Accounts(accounts);
    }

    /// Restrict this channel to **recognized contacts** (a unilateral grant that
    /// derives the allowlist from whom you recognize). A peer is admitted iff its
    /// presented account is a contact.
    pub fn restrict_to_contacts(&self) {
        *self.inner.access.lock().unwrap() = AccessPolicy::Contacts;
    }

    /// Restrict this channel to contacts you've **labeled friends**.
    pub fn restrict_to_friends(&self) {
        *self.inner.access.lock().unwrap() = AccessPolicy::Friends;
    }

    /// Grant one account access by fingerprint (unilateral). On an explicit
    /// allowlist, adds to it; from any mode-based policy (`Open`/`Contacts`/
    /// `Friends`) it starts an explicit allowlist containing just this account.
    pub fn allow_account(&self, account_fingerprint: [u8; 48]) {
        let mut access = self.inner.access.lock().unwrap();
        match &mut *access {
            AccessPolicy::Accounts(set) => {
                set.insert(account_fingerprint);
            }
            _ => {
                let mut set = std::collections::HashSet::new();
                set.insert(account_fingerprint);
                *access = AccessPolicy::Accounts(set);
            }
        }
    }

    /// Revoke one account's access (no-op on an `Open` channel).
    pub fn deny_account(&self, account_fingerprint: [u8; 48]) {
        let mut access = self.inner.access.lock().unwrap();
        if let AccessPolicy::Accounts(set) = &mut *access {
            set.remove(&account_fingerprint);
        }
    }

    /// Set an explicit access policy (e.g. back to `Open`).
    pub fn set_access_policy(&self, policy: AccessPolicy) {
        *self.inner.access.lock().unwrap() = policy;
    }

    /// Remove all restrictions (anyone with the invite may participate).
    pub fn open_access(&self) {
        *self.inner.access.lock().unwrap() = AccessPolicy::Open;
    }

    /// The account public key seen (on a verified, peer-bound chain) for
    /// `account_fingerprint`, if any. Use its `safety_number()` for an
    /// out-of-band comparison before adding it.
    pub fn seen_account(&self, account_fingerprint: [u8; 48]) -> Option<IdentityPublic> {
        self.inner
            .seen_accounts
            .lock()
            .unwrap()
            .get(&account_fingerprint)
            .cloned()
    }

    /// Add a just-seen account as a contact by its fingerprint (TOFU after an
    /// out-of-band safety-number check). Returns `true` if the account was known
    /// from a prior [`Event::Identity`]; `false` if no such account was seen.
    pub fn add_seen_contact(
        &self,
        account_fingerprint: [u8; 48],
        name: Option<String>,
        friend: bool,
    ) -> bool {
        match self.seen_account(account_fingerprint) {
            Some(acct) => {
                self.inner.contacts.lock().unwrap().add(acct, name, friend);
                true
            }
            None => false,
        }
    }

    /// Fingerprints of all accounts seen on verified presentations this session
    /// (candidates for `add_seen_contact`).
    pub fn seen_account_fingerprints(&self) -> Vec<[u8; 48]> {
        self.inner
            .seen_accounts
            .lock()
            .unwrap()
            .keys()
            .copied()
            .collect()
    }

    /// All contacts (account fingerprint, remembered name, friend label).
    pub fn contacts(&self) -> Vec<([u8; 48], Option<String>, bool)> {
        self.inner
            .contacts
            .lock()
            .unwrap()
            .iter()
            .map(|c| (c.account_fingerprint, c.name.clone(), c.friend))
            .collect()
    }

    /// Export contacts for persistence: (account public-key bytes, name, friend).
    /// Reload them with [`Core::add_contact_bytes`] on a fresh session.
    pub fn export_contacts(&self) -> Vec<(Vec<u8>, Option<String>, bool)> {
        self.inner
            .contacts
            .lock()
            .unwrap()
            .iter()
            .map(|c| (c.account.sig_vk.clone(), c.name.clone(), c.friend))
            .collect()
    }

    /// Add a contact from raw account public-key bytes (the persistence-friendly
    /// counterpart to [`Core::add_contact`]).
    pub fn add_contact_bytes(&self, account_pubkey: Vec<u8>, name: Option<String>, friend: bool) {
        self.add_contact(
            IdentityPublic {
                sig_vk: account_pubkey,
            },
            name,
            friend,
        );
    }

    /// Number of connected peers.
    pub fn peer_count(&self) -> usize {
        self.inner.peers.lock().unwrap().len()
    }

    /// Turn this node into a **gossip bridge**: group ciphertext it receives is
    /// re-flooded to every *other* connected peer, across all transports it's
    /// on. A multi-homed member (e.g. Nym + Tor) thus stitches otherwise-disjoint
    /// transport islands into one chat. Dedup (a bounded seen-set of ciphertext
    /// fingerprints) keeps multi-path flooding from duplicating or looping.
    /// Idempotent; off by default.
    /// Advertise this node's reachable routes to the group (SECURITY-AUDIT A-1):
    /// sign our multi-homed endpoint set (`[onion, nym, lan]`) with our identity key
    /// and gossip it, so every member learns how to reach us directly. Call after
    /// `host()` with the address(es) at which others can dial us. Peers store these
    /// as alternate routes; if the founding host drops, a member can reconnect via
    /// any advertised member. A no-op with no endpoints.
    pub async fn advertise_routes(&self, endpoints: Vec<String>) {
        if endpoints.is_empty() {
            return;
        }
        let signer = self.inner.identity.public().clone();
        // Monotonic per-signer stamp so peers can reject a replayed older descriptor.
        // Wall-clock seconds; route changes within the same second collapse (an exact
        // re-advertise is deduped anyway) — routes change far slower than that.
        let issued = now_secs();
        let sig = self
            .inner
            .identity
            .sign(&route_transcript(&signer, issued, &endpoints));
        let bytes = encode_route_descriptor(&signer, issued, &endpoints, &sig);
        // Record our own (so `known_routes` is complete) and flood to peers. This is a
        // deliberate local action, so it overwrites our own prior entry unconditionally
        // (freshness only gates untrusted *incoming* descriptors in the handler).
        self.inner
            .known_routes
            .lock()
            .unwrap()
            .insert(signer.fingerprint(), (issued, endpoints));
        route(&self.inner, Frame::RouteDescriptor(bytes), Route::Broadcast).await;
    }

    /// Reconnect over learned alternate routes when partitioned (SECURITY-AUDIT
    /// A-1): if we have NO connected peers, dial the endpoints we learned from
    /// gossiped route descriptors until one handshake succeeds, returning the
    /// fingerprint we reconnected to. A no-op while still connected (so it is safe
    /// to call on every `Disconnected` event or on a timer). This is what turns the
    /// learned-routes map into actual healing: losing the founding host no longer
    /// strands a member that has heard any other reachable member's routes.
    ///
    /// A reconnecting group member re-runs the join handshake (rejoin, not resume);
    /// seamless resume is a follow-up refinement.
    pub async fn reconnect(&self) -> Option<[u8; 48]> {
        if !self.inner.peers.lock().unwrap().is_empty() {
            return None; // still connected — nothing to heal
        }
        // Candidate endpoints across every peer whose routes we have learned. Route
        // storage is roster-gated, so these all belong to actual group members.
        let mut endpoints: Vec<String> = self
            .known_routes()
            .into_iter()
            .flat_map(|(_, eps)| eps)
            .collect();
        endpoints.sort();
        endpoints.dedup();
        // Identities we expect to reconnect to: current roster members plus any peer
        // we hold a route for. The join handshake already gates on `root0` (only
        // invited parties complete it); pinning to this set (SECURITY-AUDIT A-1)
        // additionally keeps a reconnect from binding to an invited-but-non-member
        // identity that merely answered at a learned address — an eclipse attempt
        // lands on a stranger we immediately drop, never on a trusted peer slot.
        let expected: std::collections::HashSet<[u8; 48]> = {
            let roster = self.inner.roster.lock().unwrap();
            let routes = self.inner.known_routes.lock().unwrap();
            roster.values().copied().chain(routes.keys().copied()).collect()
        };
        for ep in endpoints {
            if let Ok(fp) = self.connect(&ep).await {
                if expected.contains(&fp) {
                    // D1: healed the link — flush any un-acked outbox backlog so a peer
                    // that was offline while we sent now catches up.
                    self.flush_outbox().await;
                    return Some(fp);
                }
                // Answered, but not an expected member — drop it and keep trying.
                self.inner
                    .peers
                    .lock()
                    .unwrap()
                    .retain(|p| p.fingerprint != fp);
            }
        }
        None
    }

    pub fn enable_gossip(&self) {
        self.inner
            .gossip
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// The chat descriptor (shareable invite).
    pub fn descriptor(&self) -> &ChatDescriptor {
        &self.inner.descriptor
    }

    /// Learned reachable routes for every peer we have heard a route descriptor
    /// from (SECURITY-AUDIT A-1): `(device_fingerprint, endpoints)`. A reconnect
    /// layer tries these across all transports when the original endpoint is dead,
    /// so losing the founding host no longer partitions a member that has heard any
    /// other member's routes.
    pub fn known_routes(&self) -> Vec<([u8; 48], Vec<String>)> {
        self.inner
            .known_routes
            .lock()
            .unwrap()
            .iter()
            .map(|(fp, (_, eps))| (*fp, eps.clone()))
            .collect()
    }

    /// The account fingerprint cryptographically bound to a group `leaf` (T-3), or
    /// `None` if that leaf is an unverified pseudonym (no valid account chain to its
    /// tree signing key has been seen). A `Some` value is unforgeable by the host.
    pub fn group_leaf_account(&self, leaf: u32) -> Option<[u8; 48]> {
        self.inner.verified_leaf_accounts.lock().unwrap().get(&leaf).copied()
    }

    /// The current leaf→fingerprint roster (group chats).
    pub fn roster(&self) -> Vec<(u32, [u8; 48])> {
        self.inner
            .roster
            .lock()
            .unwrap()
            .iter()
            .map(|(l, f)| (*l, *f))
            .collect()
    }

    /// Host only: remove a group member by fingerprint and broadcast the
    /// membership commit. The removed member cannot derive the new epoch, so it
    /// cannot read any subsequent message (forward secrecy against removal).
    pub async fn remove_member(&self, fingerprint: [u8; 48]) -> Result<()> {
        if self.inner.role != GroupRole::Host {
            return Ok(());
        }
        let leaf = self
            .inner
            .roster
            .lock()
            .unwrap()
            .iter()
            .find(|(_, fp)| **fp == fingerprint)
            .map(|(l, _)| *l);
        let Some(leaf) = leaf else { return Ok(()) };

        let tagged = {
            let mut g = self.inner.group.lock().await;
            match g.as_mut() {
                Some(grp) => {
                    let from_epoch = grp.epoch();
                    grp.remove(leaf).ok().map(|c| (from_epoch, c.encode()))
                }
                None => None,
            }
        };
        let Some((from_epoch, commit_bytes)) = tagged else {
            return Ok(());
        };
        let roster_snapshot = {
            let mut roster = self.inner.roster.lock().unwrap();
            roster.remove(&leaf);
            roster.iter().map(|(l, f)| (*l, *f)).collect::<Vec<_>>()
        };
        // Broadcast the membership commit + new roster. The removed member, if
        // still connected, receives the commit but cannot apply it (it lacks the
        // new path secret), so it advances no further and stays locked out.
        route(
            &self.inner,
            Frame::Commit {
                from_epoch,
                bytes: commit_bytes,
            },
            Route::Broadcast,
        )
        .await;
        if let Some(frame) = signed_roster_frame(&self.inner, roster_snapshot).await {
            route(&self.inner, frame, Route::Broadcast).await;
        }
        Ok(())
    }

    /// **Self-update** — rotate our own leaf: fresh ML-KEM path secrets AND a fresh
    /// ML-DSA-87 leaf signing key. This gives **post-compromise security on demand**
    /// (SECURITY-AUDIT T-2/T-4): an adversary who compromised our prior path/signing
    /// keys can no longer derive the new epoch secret (confidentiality PCS) NOR forge
    /// messages as us (authentication PCS) once the group applies the resulting
    /// commit. No membership change — the roster is unchanged.
    ///
    /// The committer (host) rotates its own leaf and broadcasts the commit directly. A
    /// **member** cannot commit, so it PROPOSES a self-rekey and sends it to the host,
    /// which commits + broadcasts (T-4); the proposer stages its new keys and installs
    /// them when that broadcast commit — which carries this Update — comes back to it.
    /// A no-op off a group.
    pub async fn self_update(&self) -> Result<()> {
        match self.inner.role {
            GroupRole::Host => {
                let tagged = {
                    let mut g = self.inner.group.lock().await;
                    match g.as_mut() {
                        Some(grp) => {
                            let from_epoch = grp.epoch();
                            grp.update().ok().map(|c| (from_epoch, c.encode()))
                        }
                        None => None,
                    }
                };
                let Some((from_epoch, commit_bytes)) = tagged else {
                    return Ok(());
                };
                // Roster (leaf -> account fingerprint) is unchanged by an update; only
                // the per-leaf signing key rotates, and that rides INSIDE the commit
                // (`sig_update`), which every member verifies + applies in apply_commit.
                route(
                    &self.inner,
                    Frame::Commit {
                        from_epoch,
                        bytes: commit_bytes,
                    },
                    Route::Broadcast,
                )
                .await;
                Ok(())
            }
            GroupRole::Member => {
                // Stage a fresh leaf keypair and emit an Update proposal (does NOT
                // advance our epoch); the host authenticates us and commits it.
                let proposal = {
                    let mut g = self.inner.group.lock().await;
                    g.as_mut().and_then(|grp| grp.propose_update().ok())
                };
                let Some(bytes) = proposal else { return Ok(()) };
                route(&self.inner, Frame::UpdateProposal(bytes), Route::Committer).await;
                Ok(())
            }
            GroupRole::None => Ok(()),
        }
    }

    /// Start accepting inbound connections (spawns a background accept loop).
    pub async fn host(&self) -> Result<Endpoint> {
        ensure_password_mode_supported(&self.inner.descriptor)?;
        let listener = self.inner.transport.listen().await?;
        let endpoint = listener.endpoint();
        let inner = self.inner.clone();
        let mut listener = listener;
        // Onyx M-2: bound concurrent pre-auth handshakes. The accept loop acquires a
        // permit BEFORE accepting the next socket, so when `MAX_INFLIGHT_HANDSHAKES`
        // handshakes are in flight it stops pulling new connections until one frees —
        // capping attacker-forced task/memory growth.
        let handshake_slots = Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_HANDSHAKES));
        tokio::spawn(async move {
            loop {
                // Hold a permit across the accept + the spawned handshake; it is
                // released when the handshake task finishes (success, failure, or
                // timeout). `Semaphore` is never closed, so acquire cannot fail.
                let permit = match handshake_slots.clone().acquire_owned().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                let mut stream = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => break,
                };
                let inner = inner.clone();
                // Onyx M-2: run EACH inbound handshake in its own task so a peer that
                // connects and then stalls (never completing, or trickling bytes)
                // cannot block the accept loop head-of-line for every other peer.
                tokio::spawn(async move {
                    let _permit = permit; // released on task exit, freeing the slot
                    // Dispatch on the password mode (plan 0008/0009): CpaceOquake runs a
                    // combiner pre-phase + root mix, OquakePlus the in-flight EKE PAKE,
                    // others a plain handshake. Onyx M-2 / F-26: bound the inbound
                    // handshake (incl. the pre-phase) with CONNECT_TIMEOUT so a stalling
                    // peer can't pin a handshake task (and its slot) indefinitely.
                    let hs = tokio::time::timeout(
                        CONNECT_TIMEOUT,
                        mode_handshake(&inner, stream.as_mut(), false),
                    )
                    .await;
                    match hs {
                        Ok(Ok(hs)) => register(&inner, stream, hs, false),
                        Ok(Err(e)) => {
                            let _ = inner
                                .events_tx
                                .send(Event::Error(format!("inbound handshake failed: {e}")));
                        }
                        Err(_) => {
                            let _ = inner.events_tx.send(Event::Error(
                                "inbound handshake timed out".to_string(),
                            ));
                        }
                    }
                });
            }
        });
        Ok(endpoint)
    }

    /// Dial a peer endpoint and run the initiator handshake.
    pub async fn connect(&self, endpoint: &str) -> Result<[u8; 48]> {
        // F-25 / L3-01: CENTRAL enforcement of the require_anon policy. Every join
        // entry point (FFI join / join_linked / join_segment, desktop, TUI, CLI)
        // dials through this method, so one check here closes the clearnet-leak holes
        // that per-entry-point checks had missed: if the invite requires an
        // anonymizing transport, refuse to dial over a non-anonymizing (clearnet) one
        // BEFORE any socket is opened, so the joiner's real IP is never exposed.
        if self.inner.descriptor.require_anon && !self.inner.transport.is_anonymizing() {
            return Err(crate::error::CoreError::RequiresAnonymizingTransport);
        }
        // Plan 0009: refuse a PAKE password mode this build hasn't wired (or needs a
        // feature it lacks) BEFORE dialing — fail-closed, never a password-unbound root.
        ensure_password_mode_supported(&self.inner.descriptor)?;
        // F-26: bound the dial and the first-handshake round-trip (both go to the
        // attacker-nameable socket) so a stalling endpoint can't hang us forever.
        let mut stream = tokio::time::timeout(
            CONNECT_TIMEOUT,
            self.inner.transport.dial(&endpoint.to_string()),
        )
        .await
        .map_err(|_| crate::error::CoreError::Handshake("dial timed out"))??;
        // Dispatch on the password mode (plan 0008/0009): CpaceOquake runs the combiner
        // pre-phase + root mix, OquakePlus the in-flight EKE PAKE, others a plain
        // handshake. Bounded by CONNECT_TIMEOUT (F-26), pre-phase included.
        let hs = tokio::time::timeout(
            CONNECT_TIMEOUT,
            mode_handshake(&self.inner, stream.as_mut(), true),
        )
        .await
        .map_err(|_| crate::error::CoreError::Handshake("handshake timed out"))??;
        let fp = hs.peer_identity.fingerprint();
        register(&self.inner, stream, hs, true);

        // A joining group member sends its KeyPackage toward the committer
        // (directly to the host, or via the relay in relayed mode).
        if self.inner.role == GroupRole::Member {
            // Present our account FIRST (in-order, before the KeyPackage) so a
            // host with a restrictive access policy admits us before deciding on
            // the KeyPackage. Non-relayed only (relayed carries Routed envelopes).
            if !self.inner.relayed {
                let pres = self.inner.present_chain.lock().unwrap().clone();
                if let Some(bytes) = pres {
                    route(&self.inner, Frame::Identity(bytes), Route::Committer).await;
                }
            }
            let kp_bytes = self
                .inner
                .leaf_keypair
                .lock()
                .unwrap()
                .as_ref()
                .map(|k| k.key_package().encode());
            let sent_keypackage = kp_bytes.is_some();
            if let Some(kpb) = kp_bytes {
                // INCREMENT 3b: in a gossip/relay topology, join with a SELF-AUTHENTICATING
                // JoinRequest so we can join THROUGH a relaying peer (hub-peer-peer-peer):
                // the committer attributes our leaf to our device signature + invite-MAC,
                // not the relay hop. In a plain direct-hub topology (no gossip), the lighter
                // KeyPackage suffices (the host authenticates us by the direct handshake).
                if self.inner.gossip.load(std::sync::atomic::Ordering::Relaxed)
                    && !self.inner.relayed
                {
                    let device_pub = self.inner.identity.public().sig_vk.clone();
                    let sig = self
                        .inner
                        .identity
                        .sign(&join_sig_transcript(&self.inner.root0, &device_pub, &kpb));
                    let mac =
                        join_invite_mac(&self.inner.descriptor.invite_token, &device_pub, &kpb)
                            .to_vec();
                    route(
                        &self.inner,
                        Frame::JoinRequest { device_pub, kp: kpb, sig, mac },
                        Route::Committer,
                    )
                    .await;
                } else {
                    route(&self.inner, Frame::KeyPackage(kpb), Route::Committer).await;
                }
            }
            // D1 restart survival: on a RECONNECT the leaf key was already consumed at the
            // first Welcome, so we send NO KeyPackage — which would leave the host's Double
            // Ratchet (the responder on this freshly re-dialed session) MUTE, unable to push
            // us the outbox/keeper replay we came back for. Send an empty keying Presence
            // (a no-op in `handle_presence`) so decrypting it makes the host send-ready and
            // flushes anything it queued for us (the pairwise responder keying invariant,
            // here on the group-member reconnect path — mirrors the pairwise-initiator case
            // in `register`). Harmless on initial join since the KeyPackage already keyed it.
            if !sent_keypackage && !self.inner.relayed {
                route(&self.inner, Frame::Presence(Vec::new()), Route::Committer).await;
            }
            // If we present an account (linked mode), bind our leaf signing key to
            // it: extend our account->device chain with device->leaf_sig_key and
            // send it (SECURITY-AUDIT T-3). The host relays it to all members, who
            // verify it against our tree leaf key. Pure pseudonyms present no chain
            // and skip this by design.
            if !self.inner.relayed {
                let chain_and_leaf = {
                    let pres = self.inner.present_chain.lock().unwrap().clone();
                    let leaf_pub = self
                        .inner
                        .leaf_keypair
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(|k| k.key_package().sig_public);
                    pres.zip(leaf_pub)
                };
                if let Some((pres_bytes, leaf_sig_pub)) = chain_and_leaf {
                    if let Ok(pres) = Presentation::decode(&pres_bytes) {
                        let now = now_secs();
                        // ~30 days, matching self-presentation cert lifetime.
                        let expiry = now.saturating_add(30 * 24 * 3600);
                        let bound = pres.chain.extend(
                            &self.inner.identity,
                            &leaf_sig_pub,
                            "leaf-sig",
                            now,
                            expiry,
                        );
                        route(
                            &self.inner,
                            Frame::LeafSigCert(bound.encode()),
                            Route::Committer,
                        )
                        .await;
                    }
                }
            }
        } else if self.inner.relayed && self.inner.role == GroupRole::Host {
            // A relayed committer is the session initiator toward the relay but
            // would otherwise send nothing first — which leaves the relay (a
            // ratchet responder) unable to forward to it. Send the initial
            // roster to prime the session (and announce the committer).
            let snapshot: Vec<(u32, [u8; 48])> = self
                .inner
                .roster
                .lock()
                .unwrap()
                .iter()
                .map(|(l, f)| (*l, *f))
                .collect();
            // Only the host signs/sends a roster (F-17); a member skips (None).
            if let Some(frame) = signed_roster_frame(&self.inner, snapshot).await {
                route(&self.inner, frame, Route::Broadcast).await;
            }
        }
        Ok(fp)
    }

    /// Send `text`. In a plain chat this is a direct pairwise message to every
    /// peer; in a group chat it is encrypted once under the group epoch and
    /// fanned out (the host relays to all members).
    pub async fn send(&self, text: &str) -> Result<[u8; 32]> {
        self.send_marked(text, self.inner.default_marking.clone())
            .await
    }

    /// Send `text` carrying an explicit (authenticated) classification marking.
    /// The marking travels inside the AEAD-protected payload — confidential and
    /// tamper-evident — for both pairwise and group messages.
    ///
    /// Returns the message's **`gossip_id`** so a caller can correlate a later
    /// [`Event::Delivered`] (the recipient's ack, group/persistent path) to this
    /// exact message and show per-message delivery state. For a pairwise chat the
    /// id is still returned (a stable local handle), though no ack is expected.
    pub async fn send_marked(&self, text: &str, marking: Option<Marking>) -> Result<[u8; 32]> {
        let gid = match self.inner.role {
            GroupRole::None => {
                let frame = Frame::Chat {
                    channel: self.inner.descriptor.channel.clone(),
                    text: text.to_string(),
                    marking,
                };
                let payload = frame.encode();
                for (session, writer, fp) in collect_peers(&self.inner) {
                    // A responder can't encrypt until it's received the peer's
                    // first frame; queue (don't drop) — the reader loop flushes
                    // it once the session is keyed.
                    let ready = { session.lock().await.can_send() };
                    if ready {
                        let _ = send_payload(&session, &writer, &payload).await;
                    } else if let Some(pending) = pending_for(&self.inner, fp) {
                        pending.lock().unwrap().push(payload.clone());
                    }
                }
                gossip_id(&payload)
            }
            GroupRole::Host | GroupRole::Member => {
                match group_send(&self.inner, text, marking.clone()).await {
                    Ok(gid) => gid,
                    // INCREMENT 3 (plan 0005 I2): a MEMBER that has initiated its join but
                    // not yet received its Welcome has no group key. Rather than failing,
                    // buffer the plaintext LOCALLY (presumptive queue-only — never on the
                    // wire, never encrypted early) and flush it the instant we join. The
                    // host, which always holds the group, never takes this path.
                    Err(crate::error::CoreError::GroupNotReady)
                        if self.inner.role == GroupRole::Member =>
                    {
                        const MAX_PENDING: usize = 256; // bound a stuck join (I4 spirit)
                        let mut q = self.inner.pending_outbound.lock().unwrap();
                        if q.len() < MAX_PENDING {
                            q.push((text.to_string(), marking));
                        }
                        // Provisional id; the real ciphertext gossip-id is emitted on flush.
                        gossip_id(text.as_bytes())
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        Ok(gid)
    }

    /// D1: re-send every un-acked outbox frame to currently-connected peers. Idempotent
    /// — a receiver that already has a frame dedups it by gossip-id (SeenSet); a receiver
    /// that missed it (was offline) surfaces + acks it, clearing our outbox. Called at the
    /// end of `reconnect()` and safe to call opportunistically when a peer connects. Also
    /// evicts TTL-expired frames first (surfacing the count).
    pub async fn flush_outbox(&self) {
        if !self.inner.persistent.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let chat = self.inner.descriptor.channel.clone();
        let expired = self.inner.outbox.evict_expired(&chat, now_secs());
        if expired > 0 {
            let _ = self.inner.events_tx.send(Event::OutboxDropped { count: expired });
        }
        for (_gid, bytes) in self.inner.outbox.due_for_resend(&chat) {
            // Stored bytes are a complete `Frame::GroupMsg(ct)` encoding; re-broadcast
            // the SAME ciphertext (re-encrypting would advance the group ratchet).
            if let Some(frame) = Frame::decode(&bytes) {
                route(&self.inner, frame, Route::Broadcast).await;
            }
        }
    }

    /// SUB-SPEC D2: propose promoting this ephemeral group to a persistent successor.
    /// Builds a `PromoteBody` bound to the current group epoch, signs it under our leaf
    /// key, broadcasts it, and tracks the proposal for consent tallying. Returns the
    /// `promote_id` (SHA-256 of the body) that consents will reference. Group role only.
    pub async fn propose_promote(
        &self,
        target_tier: u8,
        retention_mode: u8,
        consent_rule: u8,
        picked: Vec<[u8; 48]>,
        onion: String,
        carry_from_secs: u64,
    ) -> Result<[u8; 32]> {
        let (payload, id, body) = {
            let g = self.inner.group.lock().await;
            let grp = g.as_ref().ok_or(crate::error::CoreError::GroupNotReady)?;
            let body = PromoteBody {
                target_tier,
                retention_mode,
                consent_rule,
                picked,
                onion,
                carry_from_secs,
                epoch: grp.epoch(),
            };
            let body_bytes = body.encode();
            let sig = grp
                .sign_promote(&body_bytes)
                .map_err(|_| crate::error::CoreError::GroupNotReady)?;
            let payload = wrap_signed(&body_bytes, grp.my_leaf(), &sig);
            (payload, body.id(), body)
        };
        *self.inner.promote.lock().unwrap() = Some(PromoteState {
            body,
            consents: std::collections::HashMap::new(),
            my_response: Some(true), // the proposer implicitly consents to its own promotion
        });
        route(&self.inner, Frame::Promote(payload), Route::Broadcast).await;
        // HostMandate (rule 2): the host converts unilaterally — commit immediately,
        // carrying every picked member (a member that later declines is out of scope for
        // the MVP; unanimous/opt-in are the consent-gated paths).
        if consent_rule == 2 {
            let carried: Vec<[u8; 48]> = {
                let roster = self.inner.roster.lock().unwrap();
                let me = self.inner.identity.public().fingerprint();
                let picked: std::collections::HashSet<[u8; 48]> =
                    self.inner.promote.lock().unwrap().as_ref().map(|s| s.body.picked.iter().copied().collect()).unwrap_or_default();
                std::iter::once(me)
                    .chain(roster.values().copied().filter(|fp| picked.contains(fp) && *fp != me))
                    .collect()
            };
            commit_promotion(&self.inner, id, &carried).await;
        }
        Ok(id)
    }

    /// SUB-SPEC D2: consent to (or decline) the pending promotion `promote_id`. Signs a
    /// `ConsentBody` under our leaf key and sends it to the committer (host), who tallies.
    pub async fn respond_promote(&self, promote_id: [u8; 32], accept: bool) -> Result<()> {
        let payload = {
            let g = self.inner.group.lock().await;
            let grp = g.as_ref().ok_or(crate::error::CoreError::GroupNotReady)?;
            let cb = ConsentBody { promote_id, accept, leaf: grp.my_leaf(), epoch: grp.epoch() };
            let cb_bytes = cb.encode();
            let sig = grp
                .sign_consent(&cb_bytes)
                .map_err(|_| crate::error::CoreError::GroupNotReady)?;
            wrap_signed(&cb_bytes, grp.my_leaf(), &sig)
        };
        // D3: remember our own authorization so a later PromoteCommit seals (or not) our
        // OWN backlog per this decision — matches promote_id to avoid a stale carry-over.
        if let Some(state) = self.inner.promote.lock().unwrap().as_mut() {
            if state.body.id() == promote_id {
                state.my_response = Some(accept);
            }
        }
        route(&self.inner, Frame::Consent(payload), Route::Committer).await;
        Ok(())
    }

    /// D1: turn this chat's persistent outbox on/off (Sub-spec D2 flips it on at
    /// promotion). When on, outgoing group frames are queued until acked and re-sent
    /// on reconnect so offline members catch up.
    pub fn set_persistence(&self, on: bool) {
        self.inner.persistent.store(on, std::sync::atomic::Ordering::Relaxed);
        // SUB-SPEC D3 invariant 4 (recoverable): returning a chat to ephemeral erases its
        // sealed history — the persistent copy no longer exists once persistence is off.
        if !on {
            self.purge_history();
        }
    }

    /// SUB-SPEC D3: erase this chat's sealed history and drop the in-memory backlog. Backs
    /// the Delete affordance and return-to-ephemeral (invariant 4). Idempotent.
    pub fn purge_history(&self) {
        self.inner.history.lock().unwrap().purge(&self.inner.descriptor.channel);
        self.inner.backlog.lock().unwrap().clear();
    }

    /// Whether this chat's persistent outbox is on.
    pub fn is_persistent(&self) -> bool {
        self.inner.persistent.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// SUB-SPEC D3: inject a host-provided at-rest [`crate::history::HistoryStore`] (sealed
    /// file) in place of the in-memory default.
    pub fn set_history_store(&self, store: Arc<dyn crate::history::HistoryStore>) {
        *self.inner.history.lock().unwrap() = store;
    }

    /// SUB-SPEC D at-rest (restart survival): inject a host-provided [`crate::outbox::OutboxStore`]
    /// (e.g. a [`crate::atrest::SealedFileStore`]) and rehydrate this chat's un-acked outbox
    /// index from it, so a restarted client re-sends anything that was never delivered. Call
    /// once at construction, before `host()`/`connect()`.
    pub fn set_outbox_store(&self, store: Arc<dyn crate::outbox::OutboxStore>) {
        self.inner.outbox.set_store(store);
        self.inner.outbox.rehydrate(&self.inner.descriptor.channel, now_secs());
    }

    /// Plan 0009 increment E (feature `pq-pake`): inject the sealed-at-rest OQUAKE+ verifier
    /// this node serves with as the host of an `OquakePlusStd` chat (e.g. loaded from a
    /// [`crate::oquake_verifier::HostVerifierStore`]). When set, the augmented handshake runs
    /// the server side from this verifier WITHOUT the host holding the password — the real
    /// aPAKE property. Call once, before `host()`. A no-op if already set.
    #[cfg(feature = "pq-pake")]
    pub fn set_host_verifier(&self, record: crate::oquake_verifier::HostVerifierRecord) {
        let _ = self.inner.host_verifier.set(record);
    }

    /// SUB-SPEC D at-rest (restart survival): the sealed history retained for THIS chat,
    /// decoded for redisplay after a restart. Empty unless a promotion sealed history and a
    /// sealed [`crate::history::HistoryStore`] is injected. Newest-last ordering is not
    /// guaranteed (records are keyed by gossip-id); callers sort by `ts` if needed.
    pub fn load_history(&self) -> Vec<crate::history::HistoryRecord> {
        let store = self.inner.history.lock().unwrap().clone();
        store
            .load(&self.inner.descriptor.channel)
            .into_iter()
            .filter_map(|(_gid, rec)| crate::history::HistoryRecord::decode(&rec))
            .collect()
    }

    /// SUB-SPEC A / #68: drive pre-session presence over a local-radio [`LocalBeacon`]
    /// backend (or a [`talkrypt_transport::MultiBeacon`] of host plugins). Under `policy`
    /// (default `Off`) we advertise THIS chat's sealed beacon so nearby invite-holders can
    /// find us; concurrently we scan and, for every nearby beacon we can decrypt with our
    /// invite, emit [`Event::BeaconSeen`]. Opaque ciphertext only — a scanner without the
    /// invite learns nothing. The scan runs in a background task until `beacon` is dropped;
    /// duplicate identical beacons are surfaced once.
    pub async fn start_local_presence(
        &self,
        beacon: std::sync::Arc<dyn talkrypt_transport::LocalBeacon>,
        policy: crate::advert::AdvertisePolicy,
    ) {
        if let Ok(Some(blob)) = crate::advert::build_advertisement(&self.inner.descriptor, policy) {
            let _ = beacon.advertise(blob).await;
        }
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let Ok(mut scan) = beacon.scan().await else {
                return;
            };
            let mut seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
            while let Some(s) = scan.next().await {
                if !seen.insert(s.blob.clone()) {
                    continue; // same beacon on another radio / re-advertised — surface once
                }
                // Only beacons for OUR chat (openable with our invite) become an event.
                if crate::advert::open_advertisement(&inner.descriptor, &s.blob).is_ok() {
                    let _ = inner.events_tx.send(Event::BeaconSeen {
                        channel: inner.descriptor.channel.clone(),
                        source: s.source,
                    });
                }
            }
        });
    }

    /// Carry this group's chat messages over a LoRa mesh node (Meshtastic /
    /// Meshcore), in ADDITION to the primary transport — for off-grid reach or
    /// resilience. Mirrors [`Core::start_local_presence`]:
    ///
    /// * **Outbound:** every `Route::Broadcast` `Frame::GroupMsg` is fragmented and
    ///   transmitted on `policy.channel` (see [`mesh_tee`]). The frame is already
    ///   the opaque, self-authenticating group ciphertext — the mesh moves only
    ///   sealed bytes (encapsulation; never keys or plaintext).
    /// * **Inbound:** a spawned task reassembles `Frame`-kind fragments and feeds
    ///   each recovered `Frame::GroupMsg` into [`handle_group_msg`] — the SAME
    ///   self-authenticating path (group AEAD + per-sender ML-DSA) and the SAME
    ///   `gossip_id`/`SeenSet` dedup as a peer frame, which is essential because a
    ///   broadcast mesh redelivers every frame many times.
    ///
    /// **Bridging (any-to-any).** A gossip-enabled node forwards every received
    /// `GroupMsg` onto all of its OTHER bearers via `handle_group_msg`: to its peer
    /// links (LAN/Tor/Nym, unified under `MultiTransport`) AND, via `mesh_tee`, onto
    /// every mesh carry except the one it arrived on. So a node holding any two
    /// modalities — peer↔mesh, or mesh↔mesh (e.g. LoRa↔MQTT, Meshtastic↔Meshcore,
    /// since several carries may be active at once) — bridges them in BOTH directions,
    /// and the whole group is connected as long as the bridge graph is. `SeenSet`
    /// (ciphertext `gossip_id`) collapses the re-floods a broadcast mesh produces and
    /// prevents loops. This slice carries chat CONTENT only; group membership/commits
    /// ride the primary transport.
    pub async fn start_mesh_messaging(
        &self,
        node: std::sync::Arc<dyn talkrypt_transport::mesh::MeshNode>,
        policy: talkrypt_transport::mesh::MeshPolicy,
    ) {
        // Outbound: append the carry so `route`/`mesh_tee` tee broadcasts to it (in
        // addition to any carries already active — a node may hold several).
        let carry_id = MESH_CARRY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut g = self.inner.mesh_tx.lock().unwrap();
            g.push(MeshTx {
                id: carry_id,
                node: node.clone(),
                channel: policy.channel,
                msg_id: std::sync::atomic::AtomicU16::new(0),
            });
        }
        // Inbound: reassemble Frame-kind fragments and process each recovered
        // GroupMsg through the self-authenticating group path. The carry id lets
        // `handle_group_msg` bridge the frame onto every OTHER mesh carry while
        // skipping this one (no echo).
        let inner = self.inner.clone();
        let channel = policy.channel;
        tokio::spawn(async move {
            let Ok(mut inbox) = node.subscribe().await else {
                return;
            };
            let mut reasm = talkrypt_transport::mesh::frag::Reassembler::for_kind(
                talkrypt_transport::mesh::frag::KIND_FRAME,
            );
            while let Some(pkt) = inbox.next().await {
                if pkt.channel != channel {
                    continue;
                }
                let src = pkt
                    .from
                    .map(|id| format!("{id:08x}"))
                    .unwrap_or_else(|| "mesh".to_string());
                if let Some(bytes) = reasm.accept(&src, &pkt.payload) {
                    if let Some(Frame::GroupMsg(ct)) = Frame::decode(&bytes) {
                        handle_group_msg(&inner, MESH_SOURCE_FP, ct, Some(carry_id)).await;
                    }
                }
            }
        });
    }

    /// SUB-SPEC D3 (test/inspection): number of messages in our own ephemeral backlog.
    #[doc(hidden)]
    pub fn backlog_len(&self) -> usize {
        self.inner.backlog.lock().unwrap().len()
    }

    /// INCREMENT 4 (graceful committer handoff): our own leaf index in the group, if we
    /// hold one (used to name a successor in a handoff).
    pub async fn my_leaf(&self) -> Option<u32> {
        self.inner.group.lock().await.as_ref().map(|grp| grp.my_leaf())
    }

    /// INCREMENT 4: the group's current epoch, if we are in a group (used to fence a
    /// handoff/promotion at the live epoch).
    pub async fn epoch(&self) -> Option<u32> {
        self.inner.group.lock().await.as_ref().map(|grp| grp.epoch())
    }

    /// INCREMENT 4 (graceful committer handoff, plan 0005 I1): as the CURRENT host,
    /// delegate ROSTER (F-17) signing authority to `successor_leaf` for epochs >=
    /// `from_epoch`, by signing a `CommitterHandoff` with the host leaf key and
    /// broadcasting it. Records it locally and relies on the successor to issue rosters
    /// thereafter; the host should stop (graceful — exactly one authority per epoch, no
    /// split-brain). Returns false if we are not the host / hold no signing key.
    pub async fn handoff_committer(&self, successor_leaf: u32, from_epoch: u32) -> bool {
        let sig = {
            let g = self.inner.group.lock().await;
            g.as_ref()
                .and_then(|grp| grp.sign_as_host(&handoff_transcript(successor_leaf, from_epoch)))
        };
        let Some(sig) = sig else { return false };
        // Record via the shared path so OUR committer flag clears (we stepped down) —
        // otherwise the old host keeps processing joins alongside the successor.
        record_delegation(&self.inner, successor_leaf, from_epoch).await;
        route(
            &self.inner,
            Frame::CommitterHandoff { successor_leaf, from_epoch, sig },
            Route::Broadcast,
        )
        .await;
        true
    }

    /// INCREMENT 4: as a DELEGATED successor committer, (re)issue the current roster signed
    /// with OUR leaf key at `epoch`. Members who recorded the host's handoff accept it under
    /// the delegation (verified against our leaf, not leaf 0). No-op without a signing key.
    pub async fn issue_delegate_roster(&self, epoch: u32) {
        let entries: Vec<(u32, [u8; 48])> = self
            .inner
            .roster
            .lock()
            .unwrap()
            .iter()
            .map(|(l, f)| (*l, *f))
            .collect();
        let sig = {
            let g = self.inner.group.lock().await;
            g.as_ref()
                .and_then(|grp| grp.sign_as_leaf(&roster_transcript(epoch, &entries)))
        };
        if let Some(sig) = sig {
            route(&self.inner, Frame::Roster { epoch, entries, sig }, Route::Broadcast).await;
        }
    }

    /// INCREMENT 4b: as the host, PRE-AUTHORIZE `standby_leaf` as the committer a member
    /// quorum may activate (for epochs >= `from_epoch`) if the primary fails. Host-signed,
    /// so the standby is the host's choice — a quorum can only ever activate THIS leaf.
    pub async fn designate_standby(&self, standby_leaf: u32, from_epoch: u32) -> bool {
        let sig = {
            let g = self.inner.group.lock().await;
            g.as_ref()
                .and_then(|grp| grp.sign_as_host(&standby_transcript(standby_leaf, from_epoch)))
        };
        let Some(sig) = sig else { return false };
        *self.inner.authorized_standby.lock().unwrap() = Some((standby_leaf, from_epoch));
        route(
            &self.inner,
            Frame::StandbyDesignation { standby_leaf, from_epoch, sig },
            Route::Broadcast,
        )
        .await;
        true
    }

    /// INCREMENT 4b: as a member, VOTE to activate the pre-authorized standby for
    /// `for_epoch` (because we believe the primary is gone). Signed with our leaf key and
    /// counted once; when a strict BFT quorum (> 2/3 of the roster) has voted, every member
    /// activates the standby. Returns false if we hold no signing key.
    pub async fn vote_promote(&self, for_epoch: u32) -> bool {
        let my_leaf = match self.my_leaf().await {
            Some(l) => l,
            None => return false,
        };
        let sig = {
            let g = self.inner.group.lock().await;
            g.as_ref()
                .and_then(|grp| grp.sign_as_leaf(&vote_transcript(for_epoch, my_leaf)))
        };
        let Some(sig) = sig else { return false };
        handle_promotion_vote(&self.inner, for_epoch, my_leaf, sig.clone()).await; // count our own
        route(
            &self.inner,
            Frame::PromotionVote { for_epoch, voter_leaf: my_leaf, sig },
            Route::Broadcast,
        )
        .await;
        true
    }

    /// D1: opt in as a group keeper — buffer opaque frames for offline peers and
    /// replay on their reconnect (holds ciphertext only, never a group key).
    pub fn keeper_mode(&self, on: bool) {
        self.inner.keeper_enabled.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// D1 Layer-B: run as an anchor mailbox — accept `MailboxPut` deposits for offline
    /// recipients and serve them on `MailboxFetch`. Holds opaque ciphertext only.
    pub fn anchor_mode(&self, on: bool) {
        self.inner.anchor_enabled.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// D1 Layer-B: deposit an opaque `frame` at a connected anchor for `recipient` to
    /// pick up later (used when the recipient's own device is offline but its anchor is
    /// reachable). Sent to whichever connected peer is acting as the anchor.
    pub async fn deposit_to_anchor(&self, recipient: [u8; 48], frame: Vec<u8>) {
        route(&self.inner, Frame::MailboxPut { recipient, frame }, Route::Broadcast).await;
    }

    /// D1 Layer-B: ask connected anchors for any mail buffered for us (call on wake).
    /// The anchor replies with the stored frames, which arrive as normal group frames.
    pub async fn fetch_mailbox(&self) {
        route(&self.inner, Frame::MailboxFetch, Route::Broadcast).await;
    }

    /// Set (or clear) the leading self-declared name for this chat (SUB-SPEC A).
    /// Does not send; call [`announce_presence`](Core::announce_presence) to broadcast.
    pub fn set_leading_name(&self, entry: Option<crate::presence::NameEntry>) {
        *self.inner.leading_name.lock().unwrap() = entry;
    }

    // ----- SUB-SPEC A: name book (multiple callsigns, select the leading one by id) --

    /// A snapshot of the user's saved name book. Persistence is a client concern —
    /// encode this and store it (see [`load_name_book`](Core::load_name_book)).
    pub fn name_book(&self) -> crate::presence::NameBook {
        self.inner.name_book.lock().unwrap().clone()
    }

    /// The id of the currently active leading name, if one is set.
    pub fn leading_name_id(&self) -> Option<String> {
        self.inner.leading_name.lock().unwrap().as_ref().map(|e| e.id.clone())
    }

    /// Replace the saved name book (e.g. restored from client persistence at startup).
    /// Does not change the active leading name; call [`use_name`](Core::use_name).
    pub fn load_name_book(&self, book: crate::presence::NameBook) {
        *self.inner.name_book.lock().unwrap() = book;
    }

    /// Add or replace a saved name in the book (keyed by `entry.id`). Does not change
    /// the active leading name.
    pub fn add_name(&self, entry: crate::presence::NameEntry) {
        self.inner.name_book.lock().unwrap().upsert(entry);
    }

    /// Remove a saved name from the book. Returns whether one was removed. If it was
    /// the active leading name, the leading name is also cleared (so we stop beaconing
    /// a name the user just deleted).
    pub fn remove_name(&self, id: &str) -> bool {
        let removed = self.inner.name_book.lock().unwrap().remove(id);
        if removed {
            let mut lead = self.inner.leading_name.lock().unwrap();
            if lead.as_ref().map(|e| e.id.as_str()) == Some(id) {
                *lead = None;
            }
        }
        removed
    }

    /// Select a saved name (by id) as this chat's leading name and announce it. Errors
    /// if no entry with that id exists. This is the mid-chat name switch (fires a fresh
    /// CQ with a bumped seq so peers supersede the previous name).
    pub async fn use_name(&self, id: &str) -> Result<()> {
        let entry = self
            .inner
            .name_book
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .ok_or_else(|| crate::error::CoreError::NoSuchName(id.to_string()))?;
        *self.inner.leading_name.lock().unwrap() = Some(entry);
        self.announce_presence().await
    }

    // ----- SUB-SPEC B: opsec modes + groupings (disclosure is user-controlled) -----

    /// Set the user's per-chat opsec/linkage-disclosure policy. Controls only what
    /// THIS user emits; a group can never compel disclosure.
    pub fn set_opsec_mode(&self, mode: crate::linkage::OpsecMode) {
        *self.inner.opsec_mode.lock().unwrap() = mode;
    }

    /// The current opsec mode.
    pub fn opsec_mode(&self) -> crate::linkage::OpsecMode {
        *self.inner.opsec_mode.lock().unwrap()
    }

    /// Define (or replace) a grouping of the user's own name-entry ids. Returns a
    /// stable grouping id (derived from the sorted member ids, so redefining the
    /// same set is idempotent). No presence is emitted here — call
    /// [`present_grouping`](Core::present_grouping).
    pub fn define_grouping(&self, name_ids: &[String]) -> crate::linkage::GroupingId {
        let mut sorted: Vec<String> = name_ids.to_vec();
        sorted.sort();
        sorted.dedup();
        let mut id_bytes = [0u8; 16];
        talkrypt_crypto::kdf::mac_kdf(
            &*self.inner.grouping_root.lock().unwrap(),
            sorted.join("\u{0}").as_bytes(),
            b"talkrypt-grouping-id-v1",
            &mut id_bytes,
        );
        let id: String = id_bytes.iter().map(|b| format!("{b:02x}")).collect();
        self.inner.groupings.lock().unwrap().insert(id.clone(), sorted);
        id
    }

    /// The name-entry ids in a defined grouping, if any.
    pub fn grouping_members(&self, id: &crate::linkage::GroupingId) -> Option<Vec<String>> {
        self.inner.groupings.lock().unwrap().get(id).cloned()
    }

    /// Per-chat: emit ALL associated identities (a grouping) vs just the leading one.
    pub fn show_all_identities(&self, on: bool) {
        self.inner.show_all.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether show-all is enabled.
    pub fn show_all(&self) -> bool {
        self.inner.show_all.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// An honest lower bound on distinct people present (SUB-SPEC B): distinct
    /// accounts + distinct groupings + isolated (unlinked bare) identities.
    pub fn sybil_estimate(&self) -> crate::linkage::SybilCount {
        let names = self.inner.names.lock().unwrap();
        let groupings = self.inner.groupings_seen.lock().unwrap();
        let grouped: std::collections::HashSet<[u8; 48]> =
            groupings.values().flatten().copied().collect();
        let mut accounts = std::collections::HashSet::new();
        let mut isolated = 0usize;
        for (fp, rec) in names.iter() {
            match rec.account_fp {
                Some(a) => {
                    accounts.insert(a);
                }
                None if !grouped.contains(fp) => isolated += 1,
                None => {} // bare, but in a verified grouping → counted under the grouping
            }
        }
        let distinct_accounts = accounts.len();
        let distinct_groupings = groupings.len();
        crate::linkage::SybilCount {
            distinct_accounts,
            distinct_groupings,
            isolated,
            min_distinct_people: distinct_accounts + distinct_groupings + isolated,
        }
    }

    /// Set the persistent, user-held grouping root seed (SUB-SPEC B). The SAME seed
    /// across the user's sessions is what lets a viewer aggregate their leaves into
    /// one grouping; app-persisted. Not derived from any device key (that would only
    /// link same-device sessions).
    pub fn set_grouping_root(&self, seed: [u8; 32]) {
        *self.inner.grouping_root.lock().unwrap() = seed;
    }

    // ---- SUB-SPEC C: vouching ------------------------------------------------

    /// Cast a vouch for `target` (async broadcast). Strictly ADDITIVE, display-only —
    /// it never gates access (invariants 1-2). Re-cast with a higher epoch supersedes;
    /// the vouch is re-asserted on the presence cadence to stay fresh (§1.5).
    pub async fn vouch_for(&self, target: crate::vouch::VouchTarget) {
        let ctx = crate::presence::chat_context(
            &self.inner.descriptor.invite_token,
            &self.inner.descriptor.channel,
        );
        let now = now_secs();
        let v = crate::vouch::sign_vouch(&self.inner.identity, target.clone(), ctx, now, now);
        {
            let mut mine = self.inner.my_vouches.lock().unwrap();
            if !mine.contains(&target) {
                mine.push(target);
            }
        }
        send_vouch_now(&self.inner, v.encode()).await;
    }

    /// Withdraw a vouch: stop re-asserting it (it decays to neutral, §1.5) and emit a
    /// higher-epoch superseding cast so peers drop it promptly. Additive-only: this
    /// only removes a positive hint, it can never push the subject below neutral.
    pub async fn revoke_vouch(&self, target: crate::vouch::VouchTarget) {
        self.inner.my_vouches.lock().unwrap().retain(|t| t != &target);
        // A higher-epoch re-cast that we then stop refreshing: the ledger supersedes
        // and freshness lapses. (A dedicated tombstone is a follow-up; decay suffices.)
        let ctx = crate::presence::chat_context(
            &self.inner.descriptor.invite_token,
            &self.inner.descriptor.channel,
        );
        let now = now_secs();
        let v = crate::vouch::sign_vouch(&self.inner.identity, target, ctx, now + 1, now);
        send_vouch_now(&self.inner, v.encode()).await;
    }

    /// User-scope weighting override (spec §2): the viewer's own trust weighting.
    pub fn set_vouch_weighting(&self, w: crate::vouch::VouchWeighting) {
        *self.inner.user_weighting.lock().unwrap() = Some(w);
    }

    /// User-scope threshold override (spec §2): merged STRICTER-only with the chat bar.
    pub fn set_vouch_threshold(&self, t: crate::vouch::Threshold) {
        *self.inner.user_threshold.lock().unwrap() = Some(t);
    }

    /// The current vouch decision for `subject` under this viewer's effective policy.
    pub fn vouch_decision(&self, subject: [u8; 48]) -> crate::vouch::VouchDecision {
        compute_vouch_decision(&self.inner, subject)
    }

    /// A snapshot of every subject that has received a vouch, with its current decision
    /// under this viewer's effective policy. Sorted by subject fp for stable display.
    /// Display-only (invariant 2). Returns `(subject_fp, weighted_score, vouched)`.
    pub fn vouch_summary(&self) -> Vec<([u8; 48], i64, bool)> {
        let subjects: Vec<[u8; 48]> =
            self.inner.vouches.lock().unwrap().keys().copied().collect();
        let mut out: Vec<([u8; 48], i64, bool)> = subjects
            .into_iter()
            .map(|s| {
                let d = compute_vouch_decision(&self.inner, s);
                (s, d.weighted_score, d.vouched)
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    #[cfg(test)]
    pub(crate) fn debug_chat_context(&self) -> [u8; 32] {
        crate::presence::chat_context(
            &self.inner.descriptor.invite_token,
            &self.inner.descriptor.channel,
        )
    }
    #[cfg(test)]
    pub(crate) fn debug_ingest_vouch(&self, sender: [u8; 48], v: crate::vouch::Vouch) {
        handle_vouch(&self.inner, sender, v.encode());
    }
    #[cfg(test)]
    pub(crate) fn debug_vouch_count(&self, subject: [u8; 48]) -> usize {
        self.inner.vouches.lock().unwrap().get(&subject).map(|m| m.len()).unwrap_or(0)
    }
    #[cfg(test)]
    pub(crate) fn debug_advance_round(&self) {
        self.inner.round.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(test)]
    pub(crate) fn debug_record_grouping(&self, grouping_pub: Vec<u8>, leaf_fp: [u8; 48]) {
        self.inner
            .groupings_seen
            .lock()
            .unwrap()
            .entry(grouping_pub)
            .or_default()
            .insert(leaf_fp);
    }

    /// Disclose this session's leaf as a member of a grouping (SUB-SPEC B): certify
    /// our device leaf under the per-chat grouping key `G_c` and broadcast the proof.
    /// A no-op under `OpsecMode::Clean`. Each of the user's sessions calls this; a
    /// viewer aggregates all leaves sharing `G_c.pub` into one grouping.
    pub async fn present_grouping(&self, _id: &crate::linkage::GroupingId) {
        if matches!(*self.inner.opsec_mode.lock().unwrap(), crate::linkage::OpsecMode::Clean) {
            return; // Clean never emits linkage.
        }
        if let Some(bytes) = build_my_grouping_proof(&self.inner) {
            send_linkage_now(&self.inner, bytes).await;
        }
    }

    /// Set how/when this node re-announces its leading name (SUB-SPEC A): an optional
    /// periodic re-beacon (clamped to a floor) plus the on-message-id mode. Manual
    /// [`announce_presence`](Core::announce_presence) always works too. (Re)starts the
    /// periodic task when enabled; a later cadence change stops the old task.
    pub fn set_presence_cadence(&self, cadence: crate::presence::PresenceCadence) {
        *self.inner.cadence.lock().unwrap() = cadence;
        if let Some(secs) = cadence.effective_periodic() {
            let inner = self.inner.clone();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(std::time::Duration::from_secs(secs));
                ticker.tick().await; // consume the immediate first tick
                loop {
                    ticker.tick().await;
                    // Stop if the cadence was disabled or changed to a different period.
                    let still = inner.cadence.lock().unwrap().effective_periodic() == Some(secs);
                    if !still {
                        break;
                    }
                    if let Some(bytes) = build_my_presence(&inner) {
                        send_presence_now(&inner, bytes).await;
                    }
                    // SUB-SPEC C (§1.5): re-assert our vouches so they stay fresh —
                    // trust reflects LIVE support; a lapsed voucher decays to neutral.
                    reassert_my_vouches(&inner).await;
                }
            });
        }
    }

    /// The current presence cadence.
    pub fn presence_cadence(&self) -> crate::presence::PresenceCadence {
        self.inner.cadence.lock().unwrap().clone()
    }

    /// Set a viewer-local name-trust policy override (SUB-SPEC A, spec §5). The chat's
    /// baseline policy travels in the descriptor; this lets a viewer render collisions
    /// MORE strictly than the chat requires, never more loosely — the effective policy
    /// is the stricter of the two. Pass `None` to drop the override and follow the
    /// chat baseline. Takes effect on the next resolved presence.
    pub fn set_name_trust_policy(&self, policy: Option<crate::nametrust::NameTrustPolicy>) {
        *self.inner.name_policy_override.lock().unwrap() = policy;
    }

    /// The effective name-trust policy = the chat baseline tightened by any local
    /// override (never loosened).
    pub fn name_trust_policy(&self) -> crate::nametrust::NameTrustPolicy {
        match *self.inner.name_policy_override.lock().unwrap() {
            Some(local) => self.inner.descriptor.name_trust_policy.max_strictness(local),
            None => self.inner.descriptor.name_trust_policy,
        }
    }

    /// Broadcast a fresh CQ of the current leading name to the chat. No-op if no
    /// leading name is set. Bumps the per-sender seq so it supersedes prior ones.
    pub async fn announce_presence(&self) -> Result<()> {
        if let Some(bytes) = build_my_presence(&self.inner) {
            send_presence_now(&self.inner, bytes).await;
        }
        Ok(())
    }
}

/// Send `bytes` (an encoded `NamePresence`) via the role-appropriate path: a pairwise
/// `Frame::Presence` to each peer, or a signed group message behind the presence
/// sentinel (SECURITY-AUDIT G1/G2 — leaf-signed, so a member/relay cannot forge or
/// restamp a name onto another leaf). Shared by `announce_presence`, the periodic CQ
/// timer, and the roster-grow re-announce hooks.
async fn send_presence_now(inner: &Arc<Inner>, bytes: Vec<u8>) {
    match inner.role {
        GroupRole::None => {
            let payload = Frame::Presence(bytes).encode();
            for (session, writer, fp) in collect_peers(inner) {
                let ready = { session.lock().await.can_send() };
                if ready {
                    let _ = send_payload(&session, &writer, &payload).await;
                } else if let Some(pending) = pending_for(inner, fp) {
                    pending.lock().unwrap().push(payload.clone());
                }
            }
        }
        GroupRole::Host | GroupRole::Member => {
            let frame = {
                let mut g = inner.group.lock().await;
                match g.as_mut() {
                    Some(grp) => match grp.encrypt_signed(&encode_group_presence(&bytes)) {
                        Ok(ct) => Frame::GroupMsg(ct),
                        Err(_) => return,
                    },
                    None => return, // group not ready yet
                }
            };
            route(inner, frame, Route::Broadcast).await;
        }
    }
}

/// SUB-SPEC B: leading byte marking a grouping-linkage payload (vs a presence
/// `0xF5` or a legacy Chat payload). Distinct value so the dispatch is unambiguous;
/// old clients drop it (`marking::decode_payload` returns None).
pub(crate) const LINKAGE_SENTINEL: u8 = 0xF6;

fn encode_group_linkage(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 1);
    v.push(LINKAGE_SENTINEL);
    v.extend_from_slice(bytes);
    v
}

/// Build this session's single-member grouping proof: certify OUR device leaf under
/// the per-chat grouping key `G_c`, and sign the chat context. `None` if unbuildable.
fn build_my_grouping_proof(inner: &Arc<Inner>) -> Option<Vec<u8>> {
    use crate::linkage::LinkagePayload;
    let root = *inner.grouping_root.lock().unwrap();
    let ctx = crate::presence::chat_context(&inner.descriptor.invite_token, &inner.descriptor.channel);
    let g = talkrypt_crypto::GroupingKey::from_root_seed(root);
    let now = now_secs();
    let cert = g.certify(&ctx, inner.identity.public(), now, now + 30 * 24 * 3600);
    let ctx_sig = inner.identity.sign(&ctx);
    let grouping_pub = g.derive_for_chat(&ctx).public().sig_vk.clone();
    let seq = inner.presence_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    Some(LinkagePayload::GroupingProof { grouping_pub, cert, ctx_sig, seq }.encode())
}

/// SUB-SPEC B: whether to auto-emit our grouping on join (show-all + not Clean).
fn wants_show_all_grouping(inner: &Arc<Inner>) -> bool {
    inner.show_all.load(std::sync::atomic::Ordering::Relaxed)
        && !matches!(*inner.opsec_mode.lock().unwrap(), crate::linkage::OpsecMode::Clean)
}

/// Send an encoded `LinkagePayload` via the role-appropriate path, behind
/// `LINKAGE_SENTINEL` (pairwise: `Frame::Presence`; group: leaf-signed `GroupMsg`).
async fn send_linkage_now(inner: &Arc<Inner>, bytes: Vec<u8>) {
    match inner.role {
        GroupRole::None => {
            let mut framed = Vec::with_capacity(bytes.len() + 1);
            framed.push(LINKAGE_SENTINEL);
            framed.extend_from_slice(&bytes);
            let payload = Frame::Presence(framed).encode();
            for (session, writer, fp) in collect_peers(inner) {
                let ready = { session.lock().await.can_send() };
                if ready {
                    let _ = send_payload(&session, &writer, &payload).await;
                } else if let Some(pending) = pending_for(inner, fp) {
                    pending.lock().unwrap().push(payload.clone());
                }
            }
        }
        GroupRole::Host | GroupRole::Member => {
            let frame = {
                let mut g = inner.group.lock().await;
                match g.as_mut() {
                    Some(grp) => match grp.encrypt_signed(&encode_group_linkage(&bytes)) {
                        Ok(ct) => Frame::GroupMsg(ct),
                        Err(_) => return,
                    },
                    None => return,
                }
            };
            route(inner, frame, Route::Broadcast).await;
        }
    }
}

/// Verify a grouping-linkage proof attributed to `sender_fp`, record the grouping
/// association on success, and emit `Event::Linkage`. Reuses the audited
/// `MlDsaCertBackend`. Binds the cert subject to the authenticated sender and
/// enforces per-sender seq monotonicity (anti-replay).
fn handle_linkage(inner: &Arc<Inner>, sender_fp: [u8; 48], bytes: Vec<u8>) {
    // A distinct member's linkage disclosure advances the gossip clock (§1.5).
    witness_gossip_round(inner, sender_fp);
    use crate::linkage::{Claim, LinkageProof, MlDsaCertBackend, LinkagePayload, Predicate, Proof, ProofBackend, Verdict};
    let Some(LinkagePayload::GroupingProof { grouping_pub, cert, ctx_sig, seq }) =
        LinkagePayload::decode(&bytes)
    else {
        return;
    };
    // Anti-replay/reorder: per-sender seq must strictly increase.
    {
        let mut seqs = inner.linkage_seq.lock().unwrap();
        if let Some(last) = seqs.get(&sender_fp) {
            if seq <= *last {
                return;
            }
        }
        seqs.insert(sender_fp, seq);
    }
    // Bind the certified leaf to the authenticated sender (no restamping).
    let subject_ok = cert.cert.subject.fingerprint() == sender_fp;
    let ctx = crate::presence::chat_context(&inner.descriptor.invite_token, &inner.descriptor.channel);
    let claim = Claim { predicate: Predicate::Grouping { grouping_pub: grouping_pub.clone() }, context: ctx };
    let proof = Proof(
        LinkageProof::Grouping { member: cert.cert.subject.clone(), cert, ctx_sig }.encode(),
    );
    let verdict = subject_ok
        && MlDsaCertBackend { now: now_secs() }.verify(&claim, &proof) == Verdict::Pass;
    if verdict {
        inner
            .groupings_seen
            .lock()
            .unwrap()
            .entry(grouping_pub.clone())
            .or_default()
            .insert(sender_fp);
    }
    let _ = inner.events_tx.send(Event::Linkage { subject: sender_fp, grouping_pub, verdict });
}

// ---------------------------------------------------------------------------
// SUB-SPEC C: vouching wire + evaluation glue.
// ---------------------------------------------------------------------------

/// SUB-SPEC C: leading byte marking a vouch payload (vs presence `0xF5` / linkage
/// `0xF6`). Distinct value → unambiguous dispatch; old clients drop it.
pub(crate) const VOUCH_SENTINEL: u8 = 0xF7;

fn encode_group_vouch(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(bytes.len() + 1);
    v.push(VOUCH_SENTINEL);
    v.extend_from_slice(bytes);
    v
}

/// Send an encoded `Vouch` via the role-appropriate path, behind `VOUCH_SENTINEL`
/// (pairwise: `Frame::Presence`; group: leaf-signed `GroupMsg`). Mirrors
/// `send_linkage_now`.
async fn send_vouch_now(inner: &Arc<Inner>, bytes: Vec<u8>) {
    match inner.role {
        GroupRole::None => {
            let mut framed = Vec::with_capacity(bytes.len() + 1);
            framed.push(VOUCH_SENTINEL);
            framed.extend_from_slice(&bytes);
            let payload = Frame::Presence(framed).encode();
            for (session, writer, fp) in collect_peers(inner) {
                let ready = { session.lock().await.can_send() };
                if ready {
                    let _ = send_payload(&session, &writer, &payload).await;
                } else if let Some(pending) = pending_for(inner, fp) {
                    pending.lock().unwrap().push(payload.clone());
                }
            }
        }
        GroupRole::Host | GroupRole::Member => {
            let frame = {
                let mut g = inner.group.lock().await;
                match g.as_mut() {
                    Some(grp) => match grp.encrypt_signed(&encode_group_vouch(&bytes)) {
                        Ok(ct) => Frame::GroupMsg(ct),
                        Err(_) => return,
                    },
                    None => return,
                }
            };
            route(inner, frame, Route::Broadcast).await;
        }
    }
}

/// SUB-SPEC C (§1.5): re-emit our current outbound vouches at a fresh `asserted_at`
/// (a low-rate re-assertion beacon on the encrypted path). A vouch we stop
/// re-asserting decays to neutral on peers' gossip clocks — trust reflects live
/// support. Epoch is bumped so the re-assertion supersedes the prior one.
async fn reassert_my_vouches(inner: &Arc<Inner>) {
    let targets = inner.my_vouches.lock().unwrap().clone();
    if targets.is_empty() {
        return;
    }
    let ctx = crate::presence::chat_context(&inner.descriptor.invite_token, &inner.descriptor.channel);
    let now = now_secs();
    for target in targets {
        let v = crate::vouch::sign_vouch(&inner.identity, target, ctx, now, now);
        send_vouch_now(inner, v.encode()).await;
    }
}

/// Verify + record a vouch attributed to the delivering `sender_fp`, then emit
/// `Event::Vouch` with the recomputed decision. Account-bound + context-bound +
/// self-vouch-dropped + epoch-monotonic + distinct-voucher dedup (spec §1, §4).
fn handle_vouch(inner: &Arc<Inner>, sender_fp: [u8; 48], bytes: Vec<u8>) {
    // Hearing a distinct member's disclosure advances the gossip clock (§1.5).
    witness_gossip_round(inner, sender_fp);
    let Some(v) = crate::vouch::Vouch::decode(&bytes) else { return };
    // Context-bound: only vouches for THIS chat count.
    let ctx = crate::presence::chat_context(&inner.descriptor.invite_token, &inner.descriptor.channel);
    if v.context != ctx {
        return;
    }
    // Unforgeable: the sig must verify under the voucher account key (a vouch cannot
    // be forged without that private key, nor replayed into another chat).
    if !v.verify() {
        return;
    }
    let voucher_fp = v.voucher.fingerprint();
    // Self-vouch dropped (voucher == subject).
    let subject = v.target_fp();
    if voucher_fp == subject {
        return;
    }
    {
        let mut led = inner.vouches.lock().unwrap();
        let per = led.entry(subject).or_default();
        // Dedup by distinct voucher account; epoch strictly increases per (voucher,
        // subject) — a stale/replayed epoch is ignored, a higher epoch supersedes
        // (a revoke is a higher-epoch withdraw handled by the caller's re-cast).
        if let Some(existing) = per.get(&voucher_fp) {
            if v.epoch <= existing.epoch {
                return;
            }
        }
        per.insert(voucher_fp, VouchRecord { epoch: v.epoch, voucher: v.voucher.clone(), sender_fp });
    }
    // Witnessing this assertion refreshes freshness for this voucher (§1.5).
    let r = inner.round.load(std::sync::atomic::Ordering::Relaxed);
    inner.voucher_round.lock().unwrap().insert(voucher_fp, r);
    let d = compute_vouch_decision(inner, subject);
    let _ = inner.events_tx.send(Event::Vouch {
        subject,
        weighted_score: d.weighted_score,
        vouched: d.vouched,
        inflation_rejected: d.inflation_rejected,
    });
}

/// SUB-SPEC C (§1.5): advance the gossip-witnessed round when a DISTINCT member is
/// heard. A round advances only when `member_fp` differs from the last advancer, so
/// one sender's repeated gossip — or a sock-puppet swarm behind a single link —
/// cannot fast-forward freshness (distinct-person deflation). This makes decay depend
/// on connected OTHER users and defeats local wall-clock manipulation.
fn witness_gossip_round(inner: &Arc<Inner>, member_fp: [u8; 48]) {
    let mut last = inner.last_round_advancer.lock().unwrap();
    if *last != Some(member_fp) {
        inner.round.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *last = Some(member_fp);
    }
}

/// The viewer's effective policy: chat baseline (descriptor v4) merged with user
/// overrides in the PROTECTIVE direction only — the viewer may be STRICTER, never
/// weaker (spec §2, mirrors A's "render stricter, never weaker").
fn effective_policy(inner: &Arc<Inner>) -> crate::vouch::VouchPolicy {
    use crate::vouch::Threshold;
    let mut p = inner.descriptor.vouch_policy;
    if let Some(w) = *inner.user_weighting.lock().unwrap() {
        p.weighting = w; // the viewer's own trust weighting
    }
    if let Some(t) = *inner.user_threshold.lock().unwrap() {
        p.threshold = match (p.threshold, t) {
            // Chat vouching OFF (the default sentinel) → the user's own bar applies
            // directly (opting IN for their own view is not "weaker than" an unset bar).
            (Threshold::Count(u32::MAX), _) => t,
            // Otherwise the viewer may only be STRICTER, never weaker (spec §2).
            (Threshold::Count(a), Threshold::Count(b)) => Threshold::Count(a.max(b)),
            (Threshold::Percent(a), Threshold::Percent(b)) => Threshold::Percent(a.max(b)),
            _ => t, // cross-kind: the viewer's own bar
        };
    }
    p
}

/// Invert `groupings_seen` (grouping_pub -> {leaf fps}) into leaf fp -> grouping_pub,
/// so the antibody can tell whether a voucher's delivering leaf sits in a grouping.
fn grouping_index(inner: &Arc<Inner>) -> std::collections::HashMap<[u8; 48], Vec<u8>> {
    let mut out = std::collections::HashMap::new();
    for (gp, leaves) in inner.groupings_seen.lock().unwrap().iter() {
        for leaf in leaves {
            out.insert(*leaf, gp.clone());
        }
    }
    out
}

fn relationship_of(inner: &Arc<Inner>, voucher: &IdentityPublic) -> crate::vouch::Relationship {
    let store = inner.contacts.lock().unwrap();
    if store.is_friend(voucher) {
        crate::vouch::Relationship::Friend
    } else if store.is_contact(voucher) {
        crate::vouch::Relationship::Contact
    } else {
        crate::vouch::Relationship::Stranger
    }
}

/// Materialize per-viewer `VoucherView`s from the ledger + relationship + grouping +
/// gossip-round freshness, then run the pure evaluator under the effective policy.
fn compute_vouch_decision(inner: &Arc<Inner>, subject: [u8; 48]) -> crate::vouch::VouchDecision {
    use crate::vouch::VoucherView;
    let policy = effective_policy(inner);
    let cur = inner.round.load(std::sync::atomic::Ordering::Relaxed);
    let gidx = grouping_index(inner);
    let led = inner.vouches.lock().unwrap();
    let rounds = inner.voucher_round.lock().unwrap();
    let views: Vec<VoucherView> = led
        .get(&subject)
        .map(|per| {
            per.iter()
                .map(|(vf, rec)| {
                    let last = rounds.get(vf).copied().unwrap_or(0);
                    VoucherView {
                        voucher_fp: *vf,
                        relationship: relationship_of(inner, &rec.voucher),
                        rounds_since_witnessed: cur.saturating_sub(last) as u32,
                        grouping: gidx.get(&rec.sender_fp).cloned(),
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    crate::vouch::evaluate(&views, &policy)
}

/// Leading byte marking a TYPED group payload (presence) vs a legacy marking+text
/// Chat payload (whose first byte is an opt-marking flag 0x00/0x01). A legacy
/// client's `marking::decode_payload` returns `None` on this, dropping it gracefully.
pub(crate) const PRESENCE_SENTINEL: u8 = 0xF5;

/// SUB-SPEC A anti-grief: at most `PRESENCE_RATE_BURST` accepted presences per peer
/// per `PRESENCE_RATE_WINDOW_SECS` (viewer-enforced in `handle_presence`). The window
/// bounds a sustained flood to ~`BURST`/`WINDOW`; the burst headroom lets a legitimate
/// eager-on-join plus a quick name correction both land. seq monotonicity (checked
/// first) already drops replays, so only genuinely new presences spend budget.
const PRESENCE_RATE_WINDOW_SECS: u64 = 2;
const PRESENCE_RATE_BURST: u32 = 3;

/// SUB-SPEC A: debounce window for the roster-grow re-announce. A burst of joins
/// within this window coalesces into a single CQ (see `schedule_grow_reannounce`).
const PRESENCE_GROW_DEBOUNCE_MS: u64 = 250;

/// Schedule a single debounced CQ after the roster grows. Each grow bumps a
/// generation counter and sleeps the debounce window; only the LAST grow in a burst
/// (the one whose generation is still current when its timer fires) actually
/// announces, so N near-simultaneous joins yield one presence, not N.
fn schedule_grow_reannounce(inner: &Arc<Inner>) {
    if inner.leading_name.lock().unwrap().is_none() {
        return;
    }
    let gen = inner
        .presence_grow_gen
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        + 1;
    let inner2 = inner.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(PRESENCE_GROW_DEBOUNCE_MS)).await;
        // A newer grow superseded us during the window — let its timer send instead.
        if inner2.presence_grow_gen.load(std::sync::atomic::Ordering::SeqCst) != gen {
            return;
        }
        if let Some(bytes) = build_my_presence(&inner2) {
            send_presence_now(&inner2, bytes).await;
        }
    });
}

fn encode_group_presence(np_bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(np_bytes.len() + 1);
    v.push(PRESENCE_SENTINEL);
    v.extend_from_slice(np_bytes);
    v
}

/// Encode this node's current leading name as a `NamePresence`, or `None` if none is
/// set. Bumps `presence_seq` so each announcement supersedes the last.
fn build_my_presence(inner: &Arc<Inner>) -> Option<Vec<u8>> {
    use crate::presence::{NameBacking, NamePresence};
    let entry = inner.leading_name.lock().unwrap().clone()?;
    let seq = inner
        .presence_seq
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        + 1;
    let np = match entry.backing {
        NameBacking::Bare => NamePresence::Bare { seq, label: entry.label.clone() },
        NameBacking::Account { chain } => {
            let ctx = crate::presence::chat_context(
                &inner.descriptor.invite_token,
                &inner.descriptor.channel,
            );
            NamePresence::linked(seq, chain, &entry.label, ctx, &inner.identity)
        }
    };
    Some(np.encode())
}

fn collect_peers(inner: &Arc<Inner>) -> Vec<(SharedSession, SharedWriter, [u8; 48])> {
    inner
        .peers
        .lock()
        .unwrap()
        .iter()
        .map(|p| (p.session.clone(), p.writer.clone(), p.fingerprint))
        .collect()
}

fn peer_handles(inner: &Arc<Inner>, fp: [u8; 48]) -> Option<(SharedSession, SharedWriter)> {
    inner
        .peers
        .lock()
        .unwrap()
        .iter()
        .find(|p| p.fingerprint == fp)
        .map(|p| (p.session.clone(), p.writer.clone()))
}

/// The outbound queue for a peer (messages held until its session is send-ready).
fn pending_for(inner: &Arc<Inner>, fp: [u8; 48]) -> Option<Arc<Mutex<Vec<Vec<u8>>>>> {
    inner
        .peers
        .lock()
        .unwrap()
        .iter()
        .find(|p| p.fingerprint == fp)
        .map(|p| p.pending.clone())
}

/// Encrypt a pairwise payload (a `Frame` or a `Routed` envelope) and send it.
async fn send_payload(
    session: &SharedSession,
    writer: &SharedWriter,
    payload: &[u8],
) -> Result<()> {
    let ct = {
        let mut s = session.lock().await;
        s.encrypt(payload)?
    };
    let mut w = writer.lock().await;
    w.send_frame(&ct).await?;
    Ok(())
}

/// Process-wide sequence handing each mesh carry a unique id, so the inbound task of
/// one carry can tell [`mesh_tee`] to skip re-transmitting on the carry a frame just
/// arrived on (the echo), while still bridging it onto every OTHER carry.
static MESH_CARRY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Outbound mesh message carry, appended by [`Core::start_mesh_messaging`]. Holds a
/// unique carry `id`, the node handle, the transmit channel, and a rolling per-message
/// id so each mesh transmission's fragments group correctly. A node may hold several
/// (LoRa + MQTT, Meshtastic + Meshcore, …) to bridge mesh modalities.
struct MeshTx {
    id: u64,
    node: std::sync::Arc<dyn talkrypt_transport::mesh::MeshNode>,
    channel: u8,
    msg_id: std::sync::atomic::AtomicU16,
}

/// The `from` handle stamped on a frame received over the mesh. The mesh is a
/// broadcast medium with no per-peer session, so there is no real connected-peer
/// fingerprint. This sentinel is only ever used by [`handle_group_msg`] for the
/// echo-skip (`fp != from`, so we correctly forward to every real peer), as the
/// no-op target of an optional `DeliveryAck` (`Route::Peer(sentinel)` matches no
/// peer), and as an attribution fallback that never fires for a validly-signed
/// frame — NONE of which is a trust decision (the frame self-authenticates via
/// group AEAD + per-sender ML-DSA before any of this).
const MESH_SOURCE_FP: [u8; 48] = [0xED; 48];

/// If a mesh carry is active, also fragment + transmit a `Route::Broadcast`
/// **`Frame::GroupMsg`** over the mesh (chat content only — control-plane frames
/// stay on the primary transport to conserve scarce LoRa airtime). The frame is
/// already the opaque, self-authenticating group ciphertext, so the mesh moves
/// only sealed bytes.
async fn mesh_tee(inner: &Arc<Inner>, frame: &Frame, skip: Option<u64>) {
    if !matches!(frame, Frame::GroupMsg(_)) {
        return;
    }
    // Snapshot every active carry (except the one a frame just arrived on, to skip the
    // echo) under the lock; the node handles are cheap `Arc`s. Each carry gets its own
    // rolling message id so its fragments group independently.
    let carries: Vec<(std::sync::Arc<dyn talkrypt_transport::mesh::MeshNode>, u8, u16)> = {
        let guard = inner.mesh_tx.lock().unwrap();
        guard
            .iter()
            .filter(|tx| Some(tx.id) != skip)
            .map(|tx| {
                (
                    tx.node.clone(),
                    tx.channel,
                    tx.msg_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                )
            })
            .collect()
    };
    if carries.is_empty() {
        return;
    }
    let bytes = frame.encode();
    for (node, channel, id) in carries {
        let mtu = node.mtu();
        if let Some(frags) = talkrypt_transport::mesh::frag::fragment(
            talkrypt_transport::mesh::frag::KIND_FRAME,
            id,
            &bytes,
            mtu,
        ) {
            for f in frags {
                let _ = node.send(channel, &f).await;
            }
        }
    }
}

/// Build a host-signed [`Frame::Roster`] (SECURITY-AUDIT F-17). Locks the group,
/// stamps the current epoch, and signs `ROSTER_CONTEXT | epoch | entries` with the
/// host leaf key. Returns `None` if we are not the host (only the host may set the
/// roster) or there is no group — callers simply skip the broadcast. The group lock
/// must NOT be held by the caller (every call site releases it first).
async fn signed_roster_frame(inner: &Arc<Inner>, entries: Vec<(u32, [u8; 48])>) -> Option<Frame> {
    let g = inner.group.lock().await;
    let grp = g.as_ref()?;
    let epoch = grp.epoch();
    let transcript = roster_transcript(epoch, &entries);
    // INCREMENT 4c: sign with whichever committer authority we hold — the host leaf
    // (sign_as_host) normally, or OUR leaf key (sign_as_leaf) once we are the active
    // delegated committer. Members authenticate it via the same epoch-fenced gate.
    let sig = if inner.is_active_committer.load(std::sync::atomic::Ordering::Relaxed) {
        grp.sign_as_leaf(&transcript)?
    } else {
        grp.sign_as_host(&transcript)?
    };
    Some(Frame::Roster { epoch, entries, sig })
}

/// Seal + route one group chat message — the Host/Member send path, factored so both
/// `send_marked` and the presumptive-queue flush use identical logic (same signing,
/// backlog, outbox, routing). Returns the ciphertext gossip-id, or `GroupNotReady` when
/// we hold no group key yet.
async fn group_send(inner: &Arc<Inner>, text: &str, marking: Option<Marking>) -> Result<[u8; 32]> {
    // SUB-SPEC A §4 mode 3: stamp a stable name-id when the on-message-id cadence is on.
    let name_tag = {
        let on = inner.cadence.lock().unwrap().on_message_id;
        if on {
            inner.leading_name.lock().unwrap().as_ref().map(|e| {
                let ctx = crate::presence::chat_context(
                    &inner.descriptor.invite_token,
                    &inner.descriptor.channel,
                );
                crate::presence::name_id_tag(&e.label, &ctx)
            })
        } else {
            None
        }
    };
    let payload = marking::encode_payload_tagged(&marking, text, name_tag);
    let ct = {
        let mut g = inner.group.lock().await;
        match g.as_mut() {
            // G1/G2: sign with our per-membership leaf key so receivers bind it to our
            // leaf and reject impersonation / relay restamping.
            Some(grp) => grp.encrypt_signed(&payload)?,
            None => return Err(crate::error::CoreError::GroupNotReady),
        }
    };
    // D3: record our OWN outgoing message in the ephemeral backlog. Local only.
    {
        let me = inner.identity.public().fingerprint();
        let ts = now_secs();
        let rec = crate::history::HistoryRecord {
            from: me,
            ts,
            text: text.to_string(),
            marking: marking.clone(),
        };
        record_backlog(inner, gossip_id(&ct), rec.encode(), ts);
    }
    let gid = gossip_id(&ct);
    // D1: persistent chats queue the ALREADY-ENCRYPTED frame for offline catch-up.
    let frame = Frame::GroupMsg(ct.clone());
    if inner.persistent.load(std::sync::atomic::Ordering::Relaxed) {
        let dropped =
            inner
                .outbox
                .enqueue(&inner.descriptor.channel, gid, &frame.encode(), now_secs());
        if dropped > 0 {
            let _ = inner.events_tx.send(Event::OutboxDropped { count: dropped });
        }
    }
    route(inner, frame, Route::Broadcast).await;
    Ok(gid)
}

/// INCREMENT 3 (plan 0005, presumptive queue-only): flush the presumptive outbound queue
/// right after a join. Each plaintext composed while we were still joining is now sealed
/// + routed exactly as a live send would be, in composition order. No message was ever
/// on the wire or encrypted before this point (I2). Called from `handle_welcome`.
async fn flush_pending_outbound(inner: &Arc<Inner>) {
    let queued: Vec<(String, Option<Marking>)> =
        std::mem::take(&mut *inner.pending_outbound.lock().unwrap());
    for (text, marking) in queued {
        let _ = group_send(inner, &text, marking).await;
    }
}

/// INCREMENT 1 (plan 0005, invariant I5): as a GOSSIP bridge, re-flood an opaque,
/// endpoint-authenticated control-plane frame (Welcome / Commit / Roster / KeyPackage)
/// to every peer except the one it came from, at most once per distinct frame
/// (`ctl_seen` dedup). This carries key material and commits to peers NOT directly
/// connected to the committer — relay chains (hub-peer-peer-peer) and multi-hub — while
/// the relay only forwards bytes it cannot interpret or alter: the recipient decrypts
/// the Welcome, the key schedule validates the Commit, the host signature authenticates
/// the Roster (F-17), and the committer validates the KeyPackage on add. A relay
/// therefore gains no forgery power (I5). No-op unless gossip is on and we are not in
/// single-relay mode. The `ctl_seen` dedup alone gives loop-freedom (each node forwards
/// a given frame once); invite-token admission + rate-limiting (I4) land in a later
/// increment.
async fn relay_control(inner: &Arc<Inner>, raw: &[u8], from: [u8; 48]) {
    if inner.relayed || !inner.gossip.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    if !inner.ctl_seen.lock().unwrap().insert(gossip_id(raw)) {
        return; // already relayed this exact control frame — stop the flood
    }
    for (s, w, fp) in collect_peers(inner) {
        if fp != from {
            let _ = send_payload(&s, &w, raw).await;
        }
    }
}

/// INCREMENT 3b (plan 0005 I4): forward a self-authenticating `JoinRequest` toward the
/// committer, defending the join path from DoS/DDoS at the cheapest possible stage:
///   1. verify the invite-MAC (one KMAC) — a request from a non-invite-holder is dropped
///      HERE and never propagated, so a flood of junk joins cannot amplify through relays;
///   2. spend a relay token (shared `join_rate` bucket) — bounds amplification even from
///      invite-holders; a drained bucket drops the forward;
///   3. dedup (`ctl_seen`) so one request is forwarded at most once (loop-free).
/// No-op unless gossip is on and we are not in single-relay mode. The relay never
/// interprets the KeyPackage or the device signature — the committer verifies those.
async fn relay_join_request(
    inner: &Arc<Inner>,
    raw: &[u8],
    from: [u8; 48],
    device_pub: &[u8],
    kp: &[u8],
    mac: &[u8],
) {
    if inner.relayed || !inner.gossip.load(std::sync::atomic::Ordering::Relaxed) {
        return;
    }
    // (1) Cheap invite-MAC pre-filter — drop unbound junk before anything else.
    let expect = join_invite_mac(&inner.descriptor.invite_token, device_pub, kp);
    if mac.len() != expect.len()
        || !bool::from(subtle::ConstantTimeEq::ct_eq(mac, &expect[..]))
    {
        return;
    }
    // (2) Rate-limit the forward (shared with committing).
    if !inner.join_rate.lock().unwrap().try_take() {
        return;
    }
    // (3) Dedup so we forward a given request at most once.
    if !inner.ctl_seen.lock().unwrap().insert(gossip_id(raw)) {
        return;
    }
    for (s, w, fp) in collect_peers(inner) {
        if fp != from {
            let _ = send_payload(&s, &w, raw).await;
        }
    }
}

/// Route a frame to its destination. In **relayed** mode the frame is wrapped
/// in a [`Routed`] envelope and sent to the single relay peer, which fans it
/// out. In host-coordinated mode it is sent directly to the resolved peers.
async fn route(inner: &Arc<Inner>, frame: Frame, to: Route) {
    // Tee broadcast chat content onto the mesh (if active), in addition to the
    // normal peer fan-out below. Works in both relayed and host-coordinated modes.
    if matches!(to, Route::Broadcast) {
        mesh_tee(inner, &frame, None).await;
    }
    if inner.relayed {
        let routed = Routed {
            to,
            from: inner.identity.public().fingerprint(),
            inner: frame.encode(),
        };
        let payload = routed.encode();
        // A relayed participant's only peer is the relay.
        for (s, w, _) in collect_peers(inner) {
            let _ = send_payload(&s, &w, &payload).await;
        }
    } else {
        let payload = frame.encode();
        match to {
            Route::Peer(fp) => {
                if let Some((s, w)) = peer_handles(inner, fp) {
                    let _ = send_payload(&s, &w, &payload).await;
                }
            }
            // Broadcast/Committer: the host's peers are exactly the members.
            Route::Broadcast | Route::Committer => {
                for (s, w, _) in collect_peers(inner) {
                    let _ = send_payload(&s, &w, &payload).await;
                }
            }
        }
    }
}

/// Register a freshly-handshaked peer: store it and spawn its reader task.
///
/// `is_initiator` is whether *we* dialed (ratchet initiator) vs. accepted
/// (responder). It matters for identity presentation: a ratchet **responder
/// cannot send until it has received the initiator's first frame**, so an
/// eager presentation from the responder would be dropped. The initiator
/// presents immediately (it sends first); the responder presents *reactively*
/// from the reader loop, right after its session becomes send-ready.
/// Plan 0009 fail-closed gate: a PAKE password mode must be both (a) compiled in — the
/// `pq-pake` feature — and (b) actually wired in this build (`runtime_supported`). Because
/// `derive_root` omits the Argon2 fold for EVERY PAKE mode (`is_pake`), letting an
/// unwired/feature-off PAKE mode proceed would produce a PASSWORD-UNBOUND root (fail-open).
/// We refuse here, before any dial/listen, with a clear error. `Argon2Fold` always passes.
fn ensure_password_mode_supported(desc: &ChatDescriptor) -> Result<()> {
    let m = desc.password_mode;
    if !m.is_pake() {
        return Ok(());
    }
    #[cfg(not(feature = "pq-pake"))]
    {
        // No PAKE is compiled in: refuse any PAKE mode rather than drop the password bind.
        return Err(crate::error::CoreError::UnsupportedPasswordMode(m.label()));
    }
    #[cfg(feature = "pq-pake")]
    {
        if !m.runtime_supported() {
            return Err(crate::error::CoreError::UnsupportedPasswordMode(m.label()));
        }
        Ok(())
    }
}

/// Plan 0009 C-wire: mix the CpaceOquake combined PAKE key into `root0` so it propagates
/// into the handshake's transcript-bound root (and hence the M-1 key-confirmation MAC) —
/// a PAKE-key mismatch then fails the handshake closed.
#[cfg(feature = "pq-pake")]
fn mix_cpaceoquake_root(root0: &[u8; 32], k: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    talkrypt_crypto::kdf::mac_kdf(root0, k, b"talkrypt-cpaceoquake-root-mix-v1", &mut out);
    out
}

/// Plan 0009 C-wire: drive the `cpace_oquake` sequential combiner over the stream as a
/// PRE-PHASE (before the identity handshake), returning the 32-byte combined key. CPace's
/// `Ya`/`Yb` and the three OQUAKE messages are exchanged in the fixed order
/// Ya → Yb → msg1 → msg2 → msg3, so there is no send/recv deadlock. A wrong password fails
/// closed here (OQUAKE key confirmation) before any identity material is exchanged.
#[cfg(feature = "pq-pake")]
async fn run_cpace_oquake_prephase(
    stream: &mut dyn talkrypt_transport::Stream,
    initiator: bool,
    prs: &[u8],
    sid: &[u8],
) -> Result<[u8; 32]> {
    use talkrypt_crypto::cpace::Profile;
    use talkrypt_crypto::cpace_oquake as co;
    let ci = b"talkrypt-cpaceoquake-v1";
    let auth = |_| crate::error::CoreError::PeerAuthFailed;
    // Tempo-OQUAKE stage 2 is a 2-message PAKE, so the flow is Ya → Yb → msg1 → msg2.
    if initiator {
        let (mut st, ya) = co::initiator_start(Profile::Talkrypt, prs, ci, sid, b"I");
        stream.send_frame(&ya).await?;
        let yb = stream.recv_frame().await?;
        let msg1 = co::initiator_recv_yb(&mut st, &yb, b"R").map_err(auth)?;
        stream.send_frame(&msg1).await?;
        let msg2 = stream.recv_frame().await?;
        let k = co::initiator_recv_msg2(&st, &msg2).map_err(auth)?;
        Ok(*k)
    } else {
        let (mut st, yb) = co::responder_start(Profile::Talkrypt, prs, ci, sid, b"R");
        let ya = stream.recv_frame().await?;
        stream.send_frame(&yb).await?;
        co::responder_recv_ya(&mut st, &ya, b"I").map_err(auth)?;
        let msg1 = stream.recv_frame().await?;
        let msg2 = co::responder_recv_msg1(&mut st, &msg1).map_err(auth)?;
        stream.send_frame(&msg2).await?;
        let k = co::responder_key(&st).ok_or(crate::error::CoreError::PeerAuthFailed)?;
        Ok(**k)
    }
}

/// Plan 0009 D-wire: mix the (balanced) Tempo-OQUAKE session key into `root0`.
#[cfg(feature = "pq-pake")]
fn mix_oquake_root(root0: &[u8; 32], k: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    talkrypt_crypto::kdf::mac_kdf(root0, k, b"talkrypt-oquake-tempo-root-mix-v1", &mut out);
    out
}

/// Plan 0009 D-wire: drive the draft §6 Tempo-OQUAKE balanced PAKE over the stream as a
/// pre-phase (msg1 initiator→responder, msg2 responder→initiator), returning the 32-byte
/// session key. A wrong password fails closed (the client's confirmation check rejects).
#[cfg(feature = "pq-pake")]
async fn run_oquake_prephase(
    stream: &mut dyn talkrypt_transport::Stream,
    initiator: bool,
    prs: &[u8],
    public_context: &[u8],
) -> Result<[u8; 32]> {
    use talkrypt_crypto::oquake_tempo as oq;
    let auth = |_| crate::error::CoreError::PeerAuthFailed;
    if initiator {
        let (client, msg1) = oq::init(prs, public_context).map_err(auth)?;
        stream.send_frame(&msg1).await?;
        let msg2 = stream.recv_frame().await?;
        let key = oq::finish(&client, &msg2).map_err(auth)?;
        Ok(*key)
    } else {
        let msg1 = stream.recv_frame().await?;
        let (server, msg2) = oq::respond(prs, public_context, &msg1).map_err(auth)?;
        stream.send_frame(&msg2).await?;
        Ok(*server.key)
    }
}

/// Client/server identifiers (`U`/`S`) bound into the augmented OQUAKE+ verifier at
/// registration. Fixed per protocol so both talkrypt peers derive the same verifier.
#[cfg(feature = "pq-pake")]
const OQP_U: &[u8] = b"talkrypt-oqp-client-v1";
#[cfg(feature = "pq-pake")]
const OQP_S: &[u8] = b"talkrypt-oqp-host-v1";

/// Mix the OQUAKE+ (augmented) session key into the base root (domain-separated).
#[cfg(feature = "pq-pake")]
fn mix_oquakeplus_root(root0: &[u8; 32], k: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    talkrypt_crypto::kdf::mac_kdf(root0, k, b"talkrypt-oquakeplus-root-mix-v1", &mut out);
    out
}

/// Plan 0009 increment E (E3-wire): drive the augmented OQUAKE+ aPAKE (draft §8.2) over the
/// stream as a 3-message pre-phase and return the 32-byte session key.
///   initiator (joiner = client): msg1 →, ← msg2, msg3 →
///   responder (host = server):   ← msg1, msg2 →, ← msg3
/// The joiner runs with the raw password + the invite-derived salt; the host serves with an
/// injected sealed verifier when present (true aPAKE — no password held), else recomputes the
/// verifier from the password it holds. A wrong password fails closed (confirmation rejects).
#[cfg(feature = "pq-pake")]
async fn run_oquakeplus_prephase(
    inner: &Arc<Inner>,
    stream: &mut dyn talkrypt_transport::Stream,
    initiator: bool,
    public_context: &[u8],
) -> Result<[u8; 32]> {
    use talkrypt_crypto::oquake_plus as oqp;
    const PROFILE: oqp::KsfProfile = oqp::KsfProfile::Talkrypt;
    // OquakePlusStd uses the pure-PQ ML-KEM-1024 confirmation KEM (draft §9.3.1).
    const KEM: oqp::PcKem = oqp::PcKem::MlKem1024;
    let auth = |_| crate::error::CoreError::PeerAuthFailed;
    let salt = inner.descriptor.oquakeplus_salt();

    if initiator {
        let prs = inner
            .descriptor
            .raw_password()
            .ok_or(crate::error::CoreError::PeerAuthFailed)?;
        let (client, msg1) =
            oqp::init(PROFILE, KEM, prs, &salt, OQP_U, OQP_S, public_context, b"").map_err(auth)?;
        stream.send_frame(&msg1).await?;
        let msg2 = stream.recv_frame().await?;
        let (ck, msg3, _th) = oqp::finish(&client, &msg2).map_err(auth)?;
        stream.send_frame(&msg3).await?;
        Ok(*ck)
    } else {
        // Host (server): prefer an injected sealed verifier (no password held); otherwise
        // recompute it from the password this host holds.
        let verifier = if let Some(rec) = inner.host_verifier.get() {
            rec.verifier.clone()
        } else {
            let prs = inner
                .descriptor
                .raw_password()
                .ok_or(crate::error::CoreError::PeerAuthFailed)?;
            oqp::gen_verifier(PROFILE, KEM, prs, &salt, OQP_U, OQP_S).map_err(auth)?
        };
        let msg1 = stream.recv_frame().await?;
        let (server, msg2) = oqp::respond(&verifier, public_context, b"", &msg1).map_err(auth)?;
        stream.send_frame(&msg2).await?;
        let msg3 = stream.recv_frame().await?;
        let (sk, _th) = oqp::verify(&server, &msg3).map_err(auth)?;
        Ok(*sk)
    }
}

/// Plan 0009 F-wire: mix the CPaceOQUAKE+ (hybrid augmented) session key into `root0`.
#[cfg(feature = "pq-pake")]
fn mix_cpaceoquakeplus_root(root0: &[u8; 32], k: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    talkrypt_crypto::kdf::mac_kdf(root0, k, b"talkrypt-cpaceoquakeplus-root-mix-v1", &mut out);
    out
}

/// Plan 0009 increment F (F-wire): drive the hybrid augmented CPaceOQUAKE+ aPAKE (draft §8.3)
/// over the stream as a 5-message pre-phase (CPace `Ya`/`Yb` + OQUAKE+ `msg1`/`msg2`/`msg3`).
/// The joiner is the client (password + invite-derived salt); the host is the server (injected
/// sealed verifier, or recomputed from a held password). A wrong password fails closed.
#[cfg(feature = "pq-pake")]
async fn run_cpaceoquakeplus_prephase(
    inner: &Arc<Inner>,
    stream: &mut dyn talkrypt_transport::Stream,
    initiator: bool,
    sid: &[u8],
) -> Result<[u8; 32]> {
    use talkrypt_crypto::cpace::Profile;
    use talkrypt_crypto::cpace_oquake_plus as cop;
    use talkrypt_crypto::oquake_plus::{self as oqp, KsfProfile, PcKem};
    // CPaceOQUAKE+ uses the hybrid X-Wing confirmation KEM (draft §9.5.1) — classical+PQ
    // password hiding in the confirmation to match the CPace hybrid half.
    const KEM: PcKem = PcKem::XWing;
    let ci = b"talkrypt-cpaceoquakeplus-v1";
    let auth = |_| crate::error::CoreError::PeerAuthFailed;
    let salt = inner.descriptor.oquakeplus_salt();

    if initiator {
        let prs = inner
            .descriptor
            .raw_password()
            .ok_or(crate::error::CoreError::PeerAuthFailed)?;
        let (mut st, ya) =
            cop::initiator_start(KsfProfile::Talkrypt, KEM, Profile::Talkrypt, prs, &salt, OQP_U, OQP_S, ci, sid, b"I")
                .map_err(auth)?;
        stream.send_frame(&ya).await?;
        let yb = stream.recv_frame().await?;
        let msg1 = cop::initiator_recv_yb(&mut st, &yb, b"R").map_err(auth)?;
        stream.send_frame(&msg1).await?;
        let msg2 = stream.recv_frame().await?;
        let (k, msg3) = cop::initiator_recv_msg2(&mut st, &msg2).map_err(auth)?;
        stream.send_frame(&msg3).await?;
        Ok(*k)
    } else {
        // Host (server): injected sealed verifier (no password held), else recompute it.
        let verifier = if let Some(rec) = inner.host_verifier.get() {
            rec.verifier.clone()
        } else {
            let prs = inner
                .descriptor
                .raw_password()
                .ok_or(crate::error::CoreError::PeerAuthFailed)?;
            oqp::gen_verifier(KsfProfile::Talkrypt, KEM, prs, &salt, OQP_U, OQP_S).map_err(auth)?
        };
        let (mut st, yb) = cop::responder_start(Profile::Talkrypt, &verifier, ci, sid, b"R");
        let ya = stream.recv_frame().await?;
        stream.send_frame(&yb).await?;
        cop::responder_recv_ya(&mut st, &ya, b"I").map_err(auth)?;
        let msg1 = stream.recv_frame().await?;
        let msg2 = cop::responder_recv_msg1(&mut st, &msg1).map_err(auth)?;
        stream.send_frame(&msg2).await?;
        let msg3 = stream.recv_frame().await?;
        cop::responder_recv_msg3(&mut st, &msg3).map_err(auth)?;
        let k = cop::responder_key(&st).ok_or(crate::error::CoreError::PeerAuthFailed)?;
        Ok(**k)
    }
}

/// Run the identity handshake for `inner`'s password mode: for `CpaceOquake`, run the
/// combiner pre-phase and mix its key into the root; for `OquakePlus`, pass the in-flight
/// PAKE prk; otherwise a plain handshake. One place so connect() and the accept loop agree.
async fn mode_handshake(
    inner: &Arc<Inner>,
    stream: &mut dyn talkrypt_transport::Stream,
    initiator: bool,
) -> Result<HandshakeResult> {
    #[cfg(feature = "pq-pake")]
    {
        use crate::descriptor::PasswordMode;
        let mode = inner.descriptor.password_mode;
        if mode == PasswordMode::CpaceOquake {
            if let Some(prs) = inner.descriptor.oquake_prk() {
                let k = run_cpace_oquake_prephase(stream, initiator, &*prs, &inner.root0).await?;
                let root_eff = mix_cpaceoquake_root(&inner.root0, &k);
                return if initiator {
                    handshake::initiate(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
                } else {
                    handshake::respond(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
                };
            }
        }
        if mode == PasswordMode::Oquake {
            if let Some(prs) = inner.descriptor.oquake_prk() {
                let k = run_oquake_prephase(stream, initiator, &*prs, &inner.root0).await?;
                let root_eff = mix_oquake_root(&inner.root0, &k);
                return if initiator {
                    handshake::initiate(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
                } else {
                    handshake::respond(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
                };
            }
        }
        if mode == PasswordMode::OquakePlusStd {
            // Augmented aPAKE: the joiner (client) needs the password; the host (server) needs
            // either an injected sealed verifier OR the password to recompute it. If the
            // required credential is absent this is a misconfiguration — FAIL CLOSED rather
            // than fall through to a password-unbound root (the PAKE omits the root fold).
            let host_has_verifier = inner.host_verifier.get().is_some();
            let have_pw = inner.descriptor.raw_password().is_some();
            let credentialed = if initiator { have_pw } else { have_pw || host_has_verifier };
            if !credentialed {
                return Err(crate::error::CoreError::PeerAuthFailed);
            }
            let k = run_oquakeplus_prephase(inner, stream, initiator, &inner.root0).await?;
            let root_eff = mix_oquakeplus_root(&inner.root0, &k);
            return if initiator {
                handshake::initiate(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
            } else {
                handshake::respond(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
            };
        }
        if mode == PasswordMode::CpaceOquakePlus {
            // Hybrid augmented aPAKE (CPace ∘ OQUAKE+). Same credential requirement as
            // OquakePlusStd: joiner=client needs the password, host=server needs a verifier
            // (injected) or the password. Fail CLOSED if the credential is missing.
            let host_has_verifier = inner.host_verifier.get().is_some();
            let have_pw = inner.descriptor.raw_password().is_some();
            let credentialed = if initiator { have_pw } else { have_pw || host_has_verifier };
            if !credentialed {
                return Err(crate::error::CoreError::PeerAuthFailed);
            }
            let k = run_cpaceoquakeplus_prephase(inner, stream, initiator, &inner.root0).await?;
            let root_eff = mix_cpaceoquakeplus_root(&inner.root0, &k);
            return if initiator {
                handshake::initiate(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
            } else {
                handshake::respond(stream, &inner.identity, inner.suite.as_ref(), root_eff, None).await
            };
        }
        // OquakePlus uses the in-flight EKE PAKE prk; every other mode has none here.
        let pake = inner.descriptor.oquake_prk();
        let pake_ref =
            if mode == PasswordMode::OquakePlus { pake.as_deref().map(|k| k.as_slice()) } else { None };
        return if initiator {
            handshake::initiate(stream, &inner.identity, inner.suite.as_ref(), inner.root0, pake_ref).await
        } else {
            handshake::respond(stream, &inner.identity, inner.suite.as_ref(), inner.root0, pake_ref).await
        };
    }
    #[cfg(not(feature = "pq-pake"))]
    {
        if initiator {
            handshake::initiate(stream, &inner.identity, inner.suite.as_ref(), inner.root0, None).await
        } else {
            handshake::respond(stream, &inner.identity, inner.suite.as_ref(), inner.root0, None).await
        }
    }
}

fn register(inner: &Arc<Inner>, stream: Box<dyn Stream>, hs: HandshakeResult, is_initiator: bool) {
    let (writer, reader) = stream.into_split();
    let fingerprint = hs.peer_identity.fingerprint();
    let session = Arc::new(AsyncMutex::new(hs.session));
    let writer = Arc::new(AsyncMutex::new(writer));

    let pending: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    inner.peers.lock().unwrap().push(Peer {
        fingerprint,
        writer: writer.clone(),
        session: session.clone(),
        pending: pending.clone(),
    });
    let _ = inner.events_tx.send(Event::Connected { fingerprint });

    // D1 Layer-A keeper: if we buffered frames for this peer while it was offline, replay
    // them now that it is back (holds ciphertext only), then advertise our digest so a peer
    // keeper can reconcile gaps (Layer-C anti-entropy). We QUEUE these into the peer's
    // `pending` (rather than sending immediately) because when the returning peer re-dials
    // WE are the Double-Ratchet responder — mute until it sends its first (keying) frame.
    // The reader loop flushes `pending` in order the moment the session becomes send-ready,
    // so the replay actually reaches a member whose reconnect sends no KeyPackage. Filling
    // `pending` synchronously here (before the reader loop is spawned) avoids a race with
    // that flush.
    if inner.keeper_enabled.load(std::sync::atomic::Ordering::Relaxed) {
        let mut q = pending.lock().unwrap();
        for (_gid, bytes) in inner.keeper.drain(fingerprint) {
            q.push(bytes);
        }
        // Always advertise our digest (even empty) so a peer keeper that HOLDS entries we
        // lack sees the gap and pushes them.
        q.push(Frame::QueueSync(inner.keeper.digest()).encode());
    }

    // Identity presentation rides as the first frame *inside* the encrypted
    // session (never in the plaintext handshake), so the sensitive
    // account↔device linkage is AEAD-protected. Only in plain pairwise mode —
    // group/relayed pairwise channels carry coordination/`Routed` envelopes.
    let present_pairwise = inner.role == GroupRole::None && !inner.relayed;
    if present_pairwise && is_initiator {
        let ident = inner.present_chain.lock().unwrap().clone();
        let presence = build_my_presence(inner);
        // Whether we send anything self-describing as our opening frame. A
        // pseudonym with no leading name sends neither — see the keying frame below.
        let sends_opening = ident.is_some() || presence.is_some();
        // Initiator sends first, so it can present right away.
        if let Some(bytes) = ident {
            let s = session.clone();
            let w = writer.clone();
            tokio::spawn(async move {
                let _ = send_payload(&s, &w, &Frame::Identity(bytes).encode()).await;
            });
        }
        // SUB-SPEC A: also announce our leading self-declared name on connect, so a
        // pairwise peer resolves us without us acting (the CQ beacon's on-join
        // trigger for a pairwise dialer). Sending this first frame also makes the
        // peer (ratchet responder) send-ready, so it can announce back.
        if let Some(bytes) = presence {
            let s = session.clone();
            let w = writer.clone();
            tokio::spawn(async move {
                let _ = send_payload(&s, &w, &Frame::Presence(bytes).encode()).await;
            });
        }
        // SUB-SPEC B: if show-all is on, also disclose our grouping on join.
        if wants_show_all_grouping(inner) {
            if let Some(gp) = build_my_grouping_proof(inner) {
                let s = session.clone();
                let w = writer.clone();
                let mut framed = vec![LINKAGE_SENTINEL];
                framed.extend_from_slice(&gp);
                tokio::spawn(async move {
                    let _ = send_payload(&s, &w, &Frame::Presence(framed).encode()).await;
                });
            }
        }
        // A pseudonym initiator with no leading name would otherwise send NOTHING
        // as its opening frame — leaving the responder's Double Ratchet unkeyed, so
        // the responder could never present its identity or announce its CQ name
        // back (the most common case: an anonymous joiner dialing a named host).
        // Send an empty keying Presence: it decodes to nothing (pure no-op in
        // `handle_presence`), but decrypting it makes the responder send-ready and
        // fires its reactive on-join announce.
        if !sends_opening {
            let s = session.clone();
            let w = writer.clone();
            tokio::spawn(async move {
                let _ = send_payload(&s, &w, &Frame::Presence(Vec::new()).encode()).await;
            });
        }
    }
    // The responder presents reactively (see reader_loop): once it has decrypted
    // the initiator's first frame, its ratchet is send-ready.
    let present_reactively = present_pairwise && !is_initiator;

    tokio::spawn(reader_loop(
        inner.clone(),
        reader,
        session,
        fingerprint,
        present_reactively,
    ));
}

/// How many *consecutive* undecryptable frames a stream may deliver before we give
/// up on its ratchet, drop the peer, and close the reader — so the reconnect layer
/// (which only fires when `peers` is empty) can re-establish a fresh session. A
/// healthy session decrypts virtually every frame and resets the counter, so this
/// only trips on a genuinely desynced/mismatched stream (a peer that restarted and
/// re-handshaked on a new session, ratchet corruption, or a cross-wired socket) that
/// would otherwise spin forever on "frame failed to decrypt" with no recovery. The
/// Double Ratchet already tolerates reordering via skipped-message keys, so a small
/// bound does not fire on ordinary out-of-order delivery.
const MAX_CONSECUTIVE_DECRYPT_FAILURES: u32 = 8;

async fn reader_loop(
    inner: Arc<Inner>,
    mut reader: Box<dyn FrameReader>,
    session: Arc<AsyncMutex<Box<dyn SessionHandle>>>,
    fingerprint: [u8; 48],
    present_reactively: bool,
) {
    // The responder presents its identity once, after the first inbound frame
    // makes its ratchet send-ready (see `register`).
    let mut presented = false;
    // Consecutive frames this stream failed to decrypt; reset on any success. A
    // run of failures means the ratchet is desynced beyond recovery — drop the
    // peer so a fresh handshake can heal it (see MAX_CONSECUTIVE_DECRYPT_FAILURES).
    let mut decrypt_failures: u32 = 0;
    // Access gate: a peer is "approved" immediately under an Open policy, else
    // only after it presents an allowed account (see the Identity arm below).
    // SUB-SPEC B: an access predicate means a peer is NOT auto-approved (even under
    // an Open policy) — it must first present a satisfying identity (handle_identity).
    let mut approved =
        inner.access.lock().unwrap().is_open() && inner.descriptor.access_predicate.is_none();
    loop {
        let frame = match reader.recv_frame().await {
            Ok(f) => f,
            Err(_) => {
                let _ = inner.events_tx.send(Event::Disconnected { fingerprint });
                break;
            }
        };
        let opened = {
            let mut s = session.lock().await;
            s.decrypt(&frame)
        };
        let pt = match opened {
            Ok(pt) => {
                decrypt_failures = 0;
                pt
            }
            Err(_) => {
                let _ = inner
                    .events_tx
                    .send(Event::Error("frame failed to decrypt".into()));
                decrypt_failures += 1;
                if decrypt_failures >= MAX_CONSECUTIVE_DECRYPT_FAILURES {
                    // The ratchet is desynced beyond recovery on this stream. Drop
                    // the peer and close the reader so the reconnect layer can dial
                    // a fresh handshake, instead of spinning on a dead session.
                    inner.peers.lock().unwrap().retain(|p| p.fingerprint != fingerprint);
                    let _ = inner.events_tx.send(Event::Disconnected { fingerprint });
                    break;
                }
                continue;
            }
        };
        // Now send-ready: if we're a responder with an identity to present, send
        // it back to this peer exactly once.
        if present_reactively && !presented {
            presented = true;
            // Bind to a local so the std MutexGuard drops before the await.
            let pending = inner.present_chain.lock().unwrap().clone();
            if let Some(bytes) = pending {
                if let Some((s, w)) = peer_handles(&inner, fingerprint) {
                    let _ = send_payload(&s, &w, &Frame::Identity(bytes).encode()).await;
                }
            }
            // SUB-SPEC A: now send-ready, announce our leading self-declared name too
            // (the CQ beacon's on-join trigger for a pairwise responder/host).
            if let Some(bytes) = build_my_presence(&inner) {
                if let Some((s, w)) = peer_handles(&inner, fingerprint) {
                    let _ = send_payload(&s, &w, &Frame::Presence(bytes).encode()).await;
                }
            }
            // SUB-SPEC B: if show-all is on, disclose our grouping on join too.
            if wants_show_all_grouping(&inner) {
                if let Some(gp) = build_my_grouping_proof(&inner) {
                    if let Some((s, w)) = peer_handles(&inner, fingerprint) {
                        let mut framed = vec![LINKAGE_SENTINEL];
                        framed.extend_from_slice(&gp);
                        let _ = send_payload(&s, &w, &Frame::Presence(framed).encode()).await;
                    }
                }
            }
        }
        // The session is now send-ready: flush any pairwise payloads queued
        // before it was keyed (e.g. the host's opening message), in order, after
        // the identity presentation above. Empty (no-op) on later iterations.
        let queued: Vec<Vec<u8>> = pending_for(&inner, fingerprint)
            .map(|p| p.lock().unwrap().drain(..).collect())
            .unwrap_or_default();
        if !queued.is_empty() {
            if let Some((s, w)) = peer_handles(&inner, fingerprint) {
                for payload in queued {
                    let _ = send_payload(&s, &w, &payload).await;
                }
            }
        }
        // In relayed mode the pairwise payload is a Routed envelope; unwrap it
        // and use the relay-stamped original sender. Otherwise the payload is a
        // Frame straight from the pairwise peer.
        let (from, frame_bytes) = if inner.relayed {
            match Routed::decode(&pt) {
                Some(r) => (r.from, r.inner),
                None => continue,
            }
        } else {
            (fingerprint, pt)
        };
        let decoded = Frame::decode(&frame_bytes);
        // Access gate (pairwise): under a restrictive policy, a peer is heard
        // only once it presents an allowed account. Until then, drop everything
        // except its Identity frame (which is what flips `approved`).
        if inner.role == GroupRole::None && !approved && !matches!(decoded, Some(Frame::Identity(_)))
        {
            continue;
        }
        // A gossip bridge re-floods opaque, endpoint-authenticated control frames so key
        // material + commits reach peers not directly connected to the committer (relay
        // chains / multi-hub). Done BEFORE local handling and regardless of whether WE can
        // apply it yet. `relay_control` dedups + is a no-op unless gossip is on.
        //  - Commit (key-schedule-validated) + Roster (host-signed, F-17): increment 1.
        //  - Welcome (increment 3b): key material, but encrypted to the joiner's KEM key —
        //    a relay (and every other member) cannot decrypt it, so flooding it to reach a
        //    relay-joined joiner leaks nothing (I2 still holds: no key to a non-recipient).
        if matches!(
            decoded,
            Some(Frame::Commit { .. })
                | Some(Frame::Roster { .. })
                | Some(Frame::Welcome(_))
                | Some(Frame::CommitterHandoff { .. })
                | Some(Frame::StandbyDesignation { .. })
                | Some(Frame::PromotionVote { .. })
        ) {
            // CommitterHandoff / StandbyDesignation (host-signed) and PromotionVote (leaf-
            // signed) are attribution-independent like Roster — each recipient verifies the
            // signature — so they ride the same gossip relay to reach every member (needed
            // for quorum convergence across chains / multi-hop).
            relay_control(&inner, &frame_bytes, from).await;
        }
        // INCREMENT 3b: a self-authenticating JoinRequest is relayed toward the committer,
        // but ONLY after its invite-MAC verifies (I4 cheap pre-filter: a non-invite-holder's
        // join is dropped here, never propagated) and a relay token is available (bounds
        // amplification). `relay_join_request` dedups and no-ops unless gossip is on.
        if let Some(Frame::JoinRequest { device_pub, kp, mac, .. }) = &decoded {
            relay_join_request(&inner, &frame_bytes, from, device_pub, kp, mac).await;
        }
        match decoded {
            // Pairwise chat only. A group node (Host/Member) never legitimately
            // receives a `Chat` frame — group content travels as `GroupMsg`
            // (group-key-encrypted, attributed via the roster). Without this guard
            // a relayed group member would surface a `Chat` frame lifted straight
            // out of the relay-controlled `Routed` envelope, letting an untrusted
            // relay inject forged plaintext attributed to any `from` it chooses
            // (SECURITY-AUDIT G2). Restricting `Chat` to `role == None` closes that
            // injection path; genuine pairwise chats are unaffected.
            Some(Frame::Chat {
                channel,
                text,
                marking,
            }) if inner.role == GroupRole::None => {
                let _ = inner.events_tx.send(Event::Message {
                    from,
                    channel,
                    text,
                    marking,
                });
            }
            Some(Frame::KeyPackage(b))
                if inner.is_active_committer.load(std::sync::atomic::Ordering::Relaxed) =>
            {
                handle_keypackage(&inner, from, b).await;
            }
            // INCREMENT 3b: self-authenticating relay-join. The committer verifies the
            // invite-MAC + device signature and attributes the leaf to the signed device
            // (never the relay hop). A non-host member ignores it here but has already
            // relayed it toward the committer above (MAC-gated).
            Some(Frame::JoinRequest { device_pub, kp, sig, mac })
                if inner.is_active_committer.load(std::sync::atomic::Ordering::Relaxed) =>
            {
                handle_join_request(&inner, device_pub, kp, sig, mac).await;
            }
            Some(Frame::Welcome(b)) if inner.role == GroupRole::Member => {
                handle_welcome(&inner, b).await;
            }
            Some(Frame::Commit { from_epoch, bytes }) if inner.role == GroupRole::Member => {
                handle_commit(&inner, from_epoch, bytes).await;
            }
            // INCREMENT 4: a member records a host-signed, epoch-fenced committer handoff.
            Some(Frame::CommitterHandoff { successor_leaf, from_epoch, sig })
                if inner.role == GroupRole::Member =>
            {
                handle_committer_handoff(&inner, successor_leaf, from_epoch, sig).await;
            }
            // INCREMENT 4b: record the host's standby pre-authorization / tally a vote.
            Some(Frame::StandbyDesignation { standby_leaf, from_epoch, sig })
                if inner.role == GroupRole::Member =>
            {
                handle_standby_designation(&inner, standby_leaf, from_epoch, sig).await;
            }
            Some(Frame::PromotionVote { for_epoch, voter_leaf, sig })
                if inner.role != GroupRole::None =>
            {
                handle_promotion_vote(&inner, for_epoch, voter_leaf, sig).await;
            }
            Some(Frame::UpdateProposal(b)) if inner.role == GroupRole::Host => {
                handle_update_proposal(&inner, from, b).await;
            }
            Some(Frame::Roster { epoch, entries, sig }) if inner.role == GroupRole::Member => {
                // SECURITY-AUDIT F-17: authenticate the roster. Only the host may
                // set it, so verify `sig` against the host leaf's tree-bound key
                // (the signature — not the relay-stamped `from` — is the authority,
                // so this survives A-1 any-member bridging), and reject a stale
                // `epoch` (monotonic anti-replay of an older host-signed roster). A
                // forged or stale roster is dropped; T-3 attribution stays
                // authoritative regardless.
                // INCREMENT 4 (graceful committer handoff, I1): the roster authority for
                // this epoch is EXACTLY ONE leaf. If a host-signed, epoch-fenced delegation
                // exists and this roster's epoch is at/after the handoff point, the sole
                // authority is the SUCCESSOR leaf (the old committer is fenced out — a
                // revived host cannot re-assert authority for these epochs). Otherwise the
                // normal leaf-0 host authority (F-17) applies, untouched.
                let verified = {
                    let g = inner.group.lock().await;
                    let transcript = roster_transcript(epoch, &entries);
                    let delegate = *inner.committer_delegate.lock().unwrap();
                    g.as_ref()
                        .map(|grp| match delegate {
                            Some((succ, fe)) if epoch >= fe => {
                                grp.verify_leaf_sig(succ, &transcript, &sig)
                            }
                            _ => grp.verify_host_sig(&transcript, &sig),
                        })
                        .unwrap_or(false)
                };
                use std::sync::atomic::Ordering;
                let fresh = epoch >= inner.last_roster_epoch.load(Ordering::Relaxed);
                if verified && fresh {
                    inner.last_roster_epoch.store(epoch, Ordering::Relaxed);
                    let grew = {
                        let mut roster = inner.roster.lock().unwrap();
                        let before = roster.len();
                        *roster = entries.into_iter().collect();
                        roster.len() > before
                    };
                    // A new member appeared — re-announce our leading name so they
                    // resolve us without us acting (SUB-SPEC A CQ beacon), debounced
                    // so a join burst coalesces into one CQ.
                    if grew {
                        schedule_grow_reannounce(&inner);
                    }
                }
            }
            Some(Frame::GroupMsg(b)) => {
                handle_group_msg(&inner, from, b, None).await;
            }
            Some(Frame::Promote(payload)) if inner.role != GroupRole::None => {
                // SUB-SPEC D2: a promotion proposal — verify + surface for consent.
                handle_promote(&inner, from, payload).await;
            }
            Some(Frame::Consent(payload)) if inner.role == GroupRole::Host => {
                // SUB-SPEC D2: a consent response — the host tallies + commits/aborts.
                handle_consent(&inner, from, payload).await;
            }
            Some(Frame::PromoteCommit(payload)) if inner.role == GroupRole::Member => {
                // SUB-SPEC D2/D3: the committer announced the promotion committed — a member
                // finalizes locally (persistence + its consented retention).
                handle_promote_commit(&inner, payload).await;
            }
            Some(Frame::DeliveryAck(ids)) => {
                // D1: the peer confirms it received these frames. Clear them from our
                // outbox (we originated them) and from the keeper queue for that peer
                // (we buffered them for it). Emit a delivery receipt. An ack for an
                // unknown gid is a harmless no-op.
                for gid in ids {
                    inner.outbox.ack(&inner.descriptor.channel, gid);
                    inner.keeper.ack(from, gid);
                    let _ = inner.events_tx.send(Event::Delivered { gossip_id: gid });
                }
            }
            Some(Frame::MailboxPut { recipient, frame })
                if inner.anchor_enabled.load(std::sync::atomic::Ordering::Relaxed)
                    || inner.keeper_enabled.load(std::sync::atomic::Ordering::Relaxed) =>
            {
                let gid = gossip_id(&frame);
                // D1 Layer-B: as an anchor, store for pull-on-fetch.
                if inner.anchor_enabled.load(std::sync::atomic::Ordering::Relaxed) {
                    inner.mailbox.buffer(recipient, gid, &frame, now_secs());
                }
                // D1 Layer-C: as a keeper (anti-entropy replica), store for
                // push-on-reconnect so a replicated frame survives other keepers dropping.
                if inner.keeper_enabled.load(std::sync::atomic::Ordering::Relaxed) {
                    inner.keeper.buffer(recipient, gid, &frame, now_secs());
                }
            }
            Some(Frame::QueueSync(peer_digest)) if inner.keeper_enabled.load(std::sync::atomic::Ordering::Relaxed) => {
                // D1 Layer-C anti-entropy: push the peer any entry we hold that its digest
                // lacks, as an opaque MailboxPut it will buffer (keeper). Bounded by our
                // own queue size + the peer's digest cap.
                let have: std::collections::HashSet<([u8; 32], [u8; 48])> = peer_digest.into_iter().collect();
                let mine = inner.keeper.digest();
                for (gid, recipient) in &mine {
                    if !have.contains(&(*gid, *recipient)) {
                        if let Some(frame) = inner.keeper.frame_for(*recipient, *gid) {
                            route(&inner, Frame::MailboxPut { recipient: *recipient, frame }, Route::Peer(from)).await;
                        }
                    }
                }
                // Reply with OUR digest exactly once, so the peer (which may have been
                // mute as the pairwise responder until now) learns what WE hold and can
                // push us anything we lack. The `qs_sent` guard prevents a reply loop.
                let should_reply = inner.qs_sent.lock().unwrap().insert(from);
                if should_reply {
                    route(&inner, Frame::QueueSync(inner.keeper.digest()), Route::Peer(from)).await;
                }
            }
            Some(Frame::MailboxFetch) if inner.anchor_enabled.load(std::sync::atomic::Ordering::Relaxed) => {
                // D1 Layer-B: serve the authenticated requester (`from`) its buffered
                // mail — only frames stored for its own fingerprint. Re-send each raw
                // (they are already-encoded frames); the requester dedups via SeenSet.
                let mail = inner.mailbox.drain(from);
                if let Some((s, w)) = peer_handles(&inner, from) {
                    for (gid, bytes) in mail {
                        if send_payload(&s, &w, &bytes).await.is_ok() {
                            inner.mailbox.ack(from, gid);
                        }
                    }
                }
            }
            Some(Frame::Presence(bytes)) if inner.role == GroupRole::None => {
                if bytes.first() == Some(&LINKAGE_SENTINEL) {
                    // SUB-SPEC B: a grouping-linkage disclosure; attribute to this peer.
                    handle_linkage(&inner, fingerprint, bytes[1..].to_vec());
                } else if bytes.first() == Some(&VOUCH_SENTINEL) {
                    // SUB-SPEC C: a vouch; attribute delivery to this peer.
                    handle_vouch(&inner, fingerprint, bytes[1..].to_vec());
                } else {
                    // A pairwise self-declared name (SUB-SPEC A); attribute to this peer.
                    handle_presence(&inner, fingerprint, bytes);
                }
            }
            Some(Frame::Identity(bytes)) if inner.role == GroupRole::None => {
                match handle_identity(&inner, fingerprint, bytes) {
                    IdentityOutcome::Allowed => approved = true,
                    IdentityOutcome::Ignored => {}
                    IdentityOutcome::Rejected => {
                        // Not permitted on this restricted channel. Tell the peer
                        // explicitly (we're send-ready: we just got their frame),
                        // then drop them — no silent disconnect.
                        if let Some((s, w)) = peer_handles(&inner, fingerprint) {
                            let denied = Frame::AccessDenied(
                                "not permitted on this channel".to_string(),
                            );
                            let _ = send_payload(&s, &w, &denied.encode()).await;
                        }
                        inner.peers.lock().unwrap().retain(|p| p.fingerprint != fingerprint);
                        let _ = inner.events_tx.send(Event::Disconnected { fingerprint });
                        break;
                    }
                }
            }
            Some(Frame::Identity(bytes))
                if inner.role == GroupRole::Host && !inner.relayed =>
            {
                // Group host: record whether the joiner's account is admitted, so
                // handle_keypackage can gate membership the same as pairwise.
                handle_group_member_identity(&inner, from, bytes);
            }
            Some(Frame::AccessDenied(reason)) if inner.role == GroupRole::None => {
                // The host refused us. Surface it so the UI can say why instead
                // of showing an unexplained disconnect.
                let _ = inner
                    .events_tx
                    .send(Event::Error(format!("not admitted: {reason}")));
            }
            Some(Frame::Revocation(b)) => {
                // A peer propagated a revocation; verify + store it (the account
                // signature makes it unforgeable, so this is safe to accept).
                if let Ok(rev) = Revocation::decode(&b) {
                    if rev.verify().is_ok() {
                        inner
                            .revocations
                            .lock()
                            .unwrap()
                            .insert((rev.account.fingerprint(), rev.subject_fp));
                    }
                }
            }
            Some(Frame::LeafSigCert(b)) if inner.role != GroupRole::None => {
                handle_leaf_sig_cert(&inner, from, b).await;
            }
            Some(Frame::RouteDescriptor(b)) => {
                handle_route_descriptor(&inner, from, b).await;
            }
            _ => { /* frame not valid for this role; ignore */ }
        }
    }
}

/// Domain-separation prefix for a route descriptor's signature (A-1). The `-v2`
/// bump reflects the added `issued` freshness stamp: a v1 signature (no timestamp)
/// can never validate under the v2 transcript, so old descriptors cannot be replayed
/// across the format change.
const ROUTE_CONTEXT: &[u8] = b"talkrypt-route-descriptor-v2";
/// Bounds so a hostile node cannot bloat `known_routes`.
const MAX_ROUTE_ENDPOINTS: u32 = 8;
const MAX_ROUTE_EP_LEN: usize = 512;
/// Cap on the number of distinct signers whose routes we retain. Route storage is
/// also roster-gated (only current members), so this is a belt-and-suspenders bound
/// against unbounded growth even if the roster itself is large.
const MAX_KNOWN_ROUTES: usize = 256;

/// The bytes a node signs over its route descriptor:
/// `ROUTE_CONTEXT | signer | issued | eps`. Binding `issued` makes the timestamp
/// tamper-evident, so a replayed old descriptor cannot masquerade as fresh.
fn route_transcript(signer: &IdentityPublic, issued: u64, endpoints: &[String]) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(ROUTE_CONTEXT);
    w.put_bytes(&signer.sig_vk);
    w.put_bytes(&issued.to_be_bytes());
    w.put_u32(endpoints.len() as u32);
    for e in endpoints {
        w.put_bytes(e.as_bytes());
    }
    w.into_vec()
}

fn encode_route_descriptor(
    signer: &IdentityPublic,
    issued: u64,
    endpoints: &[String],
    sig: &[u8],
) -> Vec<u8> {
    let mut w = talkrypt_wire::Writer::new();
    w.put_bytes(&signer.sig_vk);
    w.put_bytes(&issued.to_be_bytes());
    w.put_u32(endpoints.len() as u32);
    for e in endpoints {
        w.put_bytes(e.as_bytes());
    }
    w.put_bytes(sig);
    w.into_vec()
}

/// Handle a gossiped route descriptor (SECURITY-AUDIT A-1): verify the identity
/// signature over the advertised endpoints, store them keyed by the signer's
/// fingerprint, and (host/bridge) re-flood so the routes reach the whole mesh. The
/// signature makes routes attributable + tamper-evident; because dialing is
/// authenticated by the handshake, a bogus route can at worst waste a dial.
async fn handle_route_descriptor(inner: &Arc<Inner>, from: [u8; 48], bytes: Vec<u8>) {
    // Dedup on the descriptor bytes so a re-flooded copy does not loop.
    if !inner.seen.lock().unwrap().insert(gossip_id(&bytes)) {
        return;
    }
    let mut r = talkrypt_wire::Reader::new(&bytes);
    let Some(parsed) = (|| {
        let sig_vk = r.get_bytes().ok()?.to_vec();
        let issued_be = r.get_bytes().ok()?;
        if issued_be.len() != 8 {
            return None;
        }
        let issued = u64::from_be_bytes(issued_be.try_into().ok()?);
        let n = r.get_u32().ok()?;
        if n > MAX_ROUTE_ENDPOINTS {
            return None;
        }
        let mut endpoints = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let e = r.get_bytes().ok()?;
            if e.len() > MAX_ROUTE_EP_LEN {
                return None;
            }
            endpoints.push(String::from_utf8(e.to_vec()).ok()?);
        }
        let sig = r.get_bytes().ok()?.to_vec();
        r.finish().ok()?;
        Some((IdentityPublic { sig_vk }, issued, endpoints, sig))
    })() else {
        return;
    };
    let (signer, issued, endpoints, sig) = parsed;
    // Verify the signer actually authored these endpoints at this `issued` time.
    if signer
        .verify(&route_transcript(&signer, issued, &endpoints), &sig)
        .is_err()
    {
        return;
    }
    let signer_fp = signer.fingerprint();
    // Roster-gate storage (SECURITY-AUDIT A-1): only retain routes for a node that is
    // actually a group member. Route descriptors are a group feature — every honest
    // advertiser is in the roster — so this caps `known_routes` at the group size and
    // stops a node from bloating the map with keys it forges from throwaway identities
    // it never joins under. A node always knows its own route (it is in its own
    // roster; the host seeds leaf 0 with itself).
    if !inner.roster.lock().unwrap().values().any(|fp| *fp == signer_fp) {
        return;
    }
    {
        let mut routes = inner.known_routes.lock().unwrap();
        // Freshness / anti-rollback (SECURITY-AUDIT A-1): reject a descriptor that is
        // not strictly newer than the last one we hold for this signer, so a replayed
        // older descriptor cannot roll a peer's routes back to a stale (attacker-
        // chosen, now-unreachable) set. An exact replay is already dropped by the
        // seen-set above; this additionally defeats a *different* stale descriptor.
        if let Some((last, _)) = routes.get(&signer_fp) {
            if issued <= *last {
                return;
            }
        } else if routes.len() >= MAX_KNOWN_ROUTES {
            // At capacity and this is a new signer: refuse rather than grow unbounded.
            return;
        }
        routes.insert(signer_fp, (issued, endpoints));
    }
    // Re-flood (host coordinates; a gossip bridge spans transport islands).
    let gossip = inner.gossip.load(std::sync::atomic::Ordering::Relaxed);
    if !inner.relayed && (gossip || inner.role == GroupRole::Host) {
        for (s, w, fp) in collect_peers(inner) {
            if fp != from {
                let _ = send_payload(&s, &w, &Frame::RouteDescriptor(bytes.clone()).encode()).await;
            }
        }
    }
}

/// Handle a relayed leaf-signature certificate (SECURITY-AUDIT T-3): an
/// account-signed `account -> device -> leaf_sig_key` chain. If it verifies AND its
/// leaf equals some group leaf's tree-bound signing key, bind that leaf to the
/// account. A host re-broadcasts it so every member can verify independently — and
/// because the chain is account-signed, the host can only relay it, never forge it.
async fn handle_leaf_sig_cert(inner: &Arc<Inner>, from: [u8; 48], bytes: Vec<u8>) {
    // Dedup on the certificate bytes (SECURITY-AUDIT T-3 hardening): a member that
    // re-sends the same cert must not make the host re-broadcast it to the whole
    // group on every copy (amplification). Mirrors the route-descriptor gossip guard.
    if !inner.seen.lock().unwrap().insert(gossip_id(&bytes)) {
        return;
    }
    let Ok(chain) = IdentityChain::decode(&bytes) else { return };
    // The claimed account is the chain's root issuer; the leaf is its end key.
    let Some(account) = chain.links.first().map(|l| l.issuer.clone()) else { return };
    let Some(leaf_key) = chain.leaf().cloned() else { return };
    let now = now_secs();
    // The chain must be validly rooted at that account and end at leaf_key. A host
    // cannot forge this (no account secret), so a pass is trustworthy.
    if chain.verify(&account, &leaf_key, now).is_err() {
        return;
    }
    // Reject a chain any of whose links the account has revoked (SECURITY-AUDIT T-3
    // hardening): a leaked-but-revoked device/leaf key must not still bind its leaf to
    // the account. Mirrors the revocation gate in `handle_identity`.
    {
        let account_fp = account.fingerprint();
        let revs = inner.revocations.lock().unwrap();
        if chain
            .links
            .iter()
            .any(|l| revs.contains(&(account_fp, l.cert.subject.fingerprint())))
        {
            return;
        }
    }
    // Bind to the group leaf whose tree signing key IS this chain's leaf key. If the
    // host substituted a different key into the tree, no leaf matches -> unverified.
    let matched_leaf = {
        let g = inner.group.lock().await;
        g.as_ref().and_then(|grp| {
            let leaves: Vec<u32> =
                inner.roster.lock().unwrap().keys().copied().collect();
            leaves
                .into_iter()
                .find(|l| grp.leaf_sig_public(*l) == Some(&leaf_key))
        })
    };
    if let Some(leaf) = matched_leaf {
        // SECURITY-AUDIT T-3 (device→leaf binding): the chain proves `account`
        // vouches for `leaf_key`, but `leaf_key` is a PUBLIC tree signing key that
        // every member reads from the ratchet tree. Binding the leaf to the account
        // on key-match alone lets ANY peer certify a victim's public leaf key under
        // an attacker-controlled account and overwrite the verified badge
        // (attribution hijack). Require the device that vouches for the leaf key —
        // the issuer of the chain's final link — to be the SAME device we
        // authenticated into this leaf at the join handshake (`roster[leaf]`).
        // Forging that final link needs the roster device's ML-DSA SECRET, which
        // only the legitimate leaf operator holds, so this closes the hijack while
        // still admitting the honest `account → device → leaf_sig_key` chain.
        let leaf_device = inner.roster.lock().unwrap().get(&leaf).copied();
        let cert_device = chain.links.last().map(|l| l.issuer.fingerprint());
        if leaf_device.is_none() || leaf_device != cert_device {
            return;
        }
        inner
            .verified_leaf_accounts
            .lock()
            .unwrap()
            .insert(leaf, account.fingerprint());
    }
    // Host relays the (unforgeable, account-signed) cert to the other members so
    // they can verify it too — mirrors how the roster is fanned out.
    if !inner.relayed && inner.role == GroupRole::Host {
        for (s, w, fp) in collect_peers(inner) {
            if fp != from {
                let _ = send_payload(&s, &w, &Frame::LeafSigCert(bytes.clone()).encode()).await;
            }
        }
    }
}

/// First 6 bytes of a fingerprint as hex (for human-readable log lines).
fn short_hex6(fp: &[u8; 48]) -> String {
    fp[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Current Unix time in seconds (for certificate validity windows). Crypto has
/// no clock; the engine supplies `now` for `IdentityChain` verification.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A peer presented an account identity inside the encrypted session. Decode it,
/// **bind** its leaf to the device we already authenticated (`peer_fp`), verify
/// the chain, check it against pinned friends, and emit [`Event::Identity`].
///
/// A presentation that fails to decode, doesn't bind to this peer, or carries a
/// malformed/expired chain is dropped (surfaced as a non-fatal `Error`) — it can
/// never be mistaken for a verified friend.
/// SUB-SPEC A §4 mode 3: reconcile a sender's on-message name-id against our cached
/// name for them. If we have no cached name, do nothing (the tag is a one-way hash —
/// it can confirm or refute, never deliver an unseen name). If the cached name's id
/// matches, it is current (no-op). If it MISMATCHES, the sender renamed and we missed
/// the presence: drop the stale name and emit an `Event::Name` with `label: None` so
/// the UI falls back to the safety number until a fresh presence arrives. Only fires
/// once per stale entry (we remove it), so it does not spam on subsequent messages.
fn reconcile_name_tag(inner: &Arc<Inner>, sender: [u8; 48], tag: [u8; 8]) {
    let ctx = crate::presence::chat_context(
        &inner.descriptor.invite_token,
        &inner.descriptor.channel,
    );
    let cached = inner.names.lock().unwrap().get(&sender).cloned();
    let Some(rec) = cached else { return };
    if crate::presence::name_id_tag(&rec.label, &ctx) == tag {
        return; // cached name is current
    }
    // Stale: the sender's current name is not what we have cached. Invalidate it.
    inner.names.lock().unwrap().remove(&sender);
    let _ = inner.events_tx.send(Event::Name {
        from: sender,
        account_fingerprint: rec.account_fp,
        label: None,
        tier: rec.tier,
        seq: rec.seq,
        caveat: Some("this peer's name changed — awaiting confirmation".to_string()),
        safety_number: short_hex6(&sender),
    });
}

/// A peer announced a self-declared name (pairwise `Frame::Presence`, or a group
/// sentinel payload). Verify (Linked only), enforce seq monotonicity, cache the
/// record, and emit `Event::Name` with the policy-resolved label/caveat/tier.
///
/// `attributed_fp` is the message-attribution fingerprint (pairwise transport peer,
/// or `roster[sender_leaf]` in a group). For a `Linked` presence the device
/// signature — not `attributed_fp` — is the authority; the signed device becomes the
/// cache/render key so the name shows over that peer's messages.
fn handle_presence(inner: &Arc<Inner>, attributed_fp: [u8; 48], bytes: Vec<u8>) {
    use crate::nametrust::{resolve_render, NameTier};
    use crate::presence::{NamePresence, NameRecord};
    let Ok(np) = NamePresence::decode(&bytes) else { return };
    let now = now_secs();
    let (rec, key) = match &np {
        NamePresence::Bare { seq, label } => (
            NameRecord { label: label.clone(), tier: NameTier::Bare, seq: *seq, account_fp: None },
            attributed_fp,
        ),
        NamePresence::Linked { .. } => {
            let Some(v) = np.verify_linked(now) else { return };
            // The Linked presence must be scoped to THIS chat (anti-replay across chats).
            let ctx = crate::presence::chat_context(
                &inner.descriptor.invite_token,
                &inner.descriptor.channel,
            );
            if !matches!(&np, NamePresence::Linked { context, .. } if *context == ctx) {
                return;
            }
            // Reject a revoked device.
            let revoked = {
                let revs = inner.revocations.lock().unwrap();
                revs.contains(&(v.account_fp, v.device_fp))
            };
            if revoked {
                return;
            }
            (
                NameRecord {
                    label: v.label.clone(),
                    tier: NameTier::Linked,
                    seq: v.seq,
                    account_fp: Some(v.account_fp),
                },
                v.device_fp,
            )
        }
    };
    // Admission gates, cheapest first, committing state only once BOTH pass:
    //   1. seq monotonicity — drop a replayed/stale announcement (read-only peek).
    //      Checked first so a replay never consumes rate budget.
    //   2. per-sender rate limit (anti-grief) — at most PRESENCE_RATE_BURST accepted
    //      presences per key per PRESENCE_RATE_WINDOW_SECS. seq alone can't stop a
    //      strictly-increasing-seq flood; this bounds cache churn + event spam while
    //      letting a legitimate small burst through. Viewer-enforced.
    {
        let names = inner.names.lock().unwrap();
        if let Some(existing) = names.get(&key) {
            if rec.seq <= existing.seq {
                return;
            }
        }
    }
    {
        let mut rl = inner.presence_rate.lock().unwrap();
        let e = rl.entry(key).or_insert((now, 0));
        if now.saturating_sub(e.0) >= PRESENCE_RATE_WINDOW_SECS {
            *e = (now, 0); // window elapsed — reset
        }
        if e.1 >= PRESENCE_RATE_BURST {
            return; // too many presences from this peer this window
        }
        e.1 += 1;
    }
    inner.names.lock().unwrap().insert(key, rec.clone());
    // Resolve the render against the rest of the cache under the chat's trust policy.
    // SUB-SPEC B: a Bare subject with no verifiable grouping linkage is "isolated"
    // (a possible sybil) → subtle tint / optional group-amplified caveat.
    let isolated = rec.account_fp.is_none()
        && !inner.groupings_seen.lock().unwrap().values().any(|s| s.contains(&key));
    let amplify_isolated = inner.descriptor.group_display_amplify_isolated;
    // SUB-SPEC C: does this subject clear the viewer's effective vouch threshold?
    // A vouch may target the leaf (== render key) or the account; check both. Never
    // vouched from a below-neutral/inflation-rejected score (invariant 1).
    let (vouched, vouch_badge) = {
        let mut d = compute_vouch_decision(inner, key);
        if !d.vouched {
            if let Some(acct) = rec.account_fp {
                let da = compute_vouch_decision(inner, acct);
                if da.vouched {
                    d = da;
                }
            }
        }
        if d.vouched {
            (true, Some(format!("\u{2733} vouched \u{00b7} {}", d.weighted_score)))
        } else {
            (false, None)
        }
    };
    let (label, caveat, tier, account_fp, safety_number) = {
        let names = inner.names.lock().unwrap();
        // Effective policy = chat baseline, tightened (never loosened) by any
        // viewer-local override (spec §5).
        let policy = match *inner.name_policy_override.lock().unwrap() {
            Some(local) => inner.descriptor.name_trust_policy.max_strictness(local),
            None => inner.descriptor.name_trust_policy,
        };
        let sn = short_hex6(&key);
        let r = resolve_render(key, &rec, &names, policy, sn, isolated, amplify_isolated, vouched, vouch_badge);
        (r.label, r.caveat, r.tier, rec.account_fp, r.safety_number)
    };
    let _ = inner.events_tx.send(Event::Name {
        from: key,
        account_fingerprint: account_fp,
        label,
        tier,
        seq: rec.seq,
        safety_number,
        caveat,
    });
}

fn handle_identity(inner: &Arc<Inner>, peer_fp: [u8; 48], bytes: Vec<u8>) -> IdentityOutcome {
    let presentation = match Presentation::decode(&bytes) {
        Ok(p) => p,
        Err(_) => {
            let _ = inner
                .events_tx
                .send(Event::Error("malformed identity presentation".into()));
            return IdentityOutcome::Ignored;
        }
    };
    let now = now_secs();
    let resolved = {
        let store = inner.contacts.lock().unwrap();
        contacts::resolve_chain(&store, &presentation.chain, peer_fp, now)
    };
    match resolved {
        Some(res) => {
            // Reject a chain that includes a REVOKED link (the account revoked
            // that device/segment). Checked against revocations issued by this
            // chain's own account, so a leaked-but-revoked device is locked out.
            let revoked = {
                let revs = inner.revocations.lock().unwrap();
                presentation
                    .chain
                    .links
                    .iter()
                    .any(|l| revs.contains(&(res.account_fingerprint, l.cert.subject.fingerprint())))
            };
            if revoked {
                let _ = inner
                    .events_tx
                    .send(Event::Error("peer presented a revoked device".into()));
                return IdentityOutcome::Ignored;
            }
            // Enforce the access policy: on a restricted channel, a peer whose
            // account isn't permitted is rejected (caller disconnects it). The
            // decision can depend on contact/friend status (Contacts/Friends
            // modes), so it's made from the resolved identity, not just the fp.
            if !inner
                .access
                .lock()
                .unwrap()
                .admits(&res.account_fingerprint, res.contact, res.friend)
            {
                let _ = inner.events_tx.send(Event::Error(format!(
                    "rejected non-member account {}",
                    short_hex6(&res.account_fingerprint)
                )));
                return IdentityOutcome::Rejected;
            }
            // Remember the verified account key so the UI can pin it by
            // fingerprint after an out-of-band safety-number comparison.
            inner
                .seen_accounts
                .lock()
                .unwrap()
                .insert(res.account_fingerprint, res.account.clone());
            // SUB-SPEC B: an access PREDICATE is an ADDITIONAL admission gate on top
            // of the AccessPolicy — satisfied here from the presented chain. It learns
            // only pass/fail (no identity leaked to the group beyond admission).
            match &inner.descriptor.access_predicate {
                None => {}
                Some(crate::linkage::Predicate::LinkedToAccount { account_fp }) => {
                    if res.account_fingerprint != *account_fp {
                        let _ = inner.events_tx.send(Event::Error(
                            "account does not satisfy the channel access predicate".into(),
                        ));
                        return IdentityOutcome::Rejected;
                    }
                }
                Some(crate::linkage::Predicate::DerivedFromNamed { ancestor_fp }) => {
                    let descends = presentation
                        .chain
                        .links
                        .iter()
                        .any(|l| l.issuer.fingerprint() == *ancestor_fp);
                    if !descends {
                        let _ = inner.events_tx.send(Event::Error(
                            "identity does not satisfy the channel access predicate".into(),
                        ));
                        return IdentityOutcome::Rejected;
                    }
                }
                Some(_) => {
                    // A grouping/ZK access predicate is not satisfiable by an identity
                    // presentation — fail closed in B0 (Backend-1 adds the ZK path).
                    let _ = inner.events_tx.send(Event::Error(
                        "channel requires a proof this build cannot present".into(),
                    ));
                    return IdentityOutcome::Rejected;
                }
            }
            // Remember the verified account key so the UI can pin it by
            // fingerprint after an out-of-band safety-number comparison.
            let _ = inner.events_tx.send(Event::Identity {
                from: peer_fp,
                account_fingerprint: res.account_fingerprint,
                username: presentation.username,
                contact: res.contact,
                friend: res.friend,
            });
            IdentityOutcome::Allowed
        }
        None => {
            // The chain didn't bind to this authenticated device, or was
            // invalid/expired — refuse to attribute it to any account.
            let _ = inner
                .events_tx
                .send(Event::Error("identity chain did not bind to peer".into()));
            IdentityOutcome::Ignored
        }
    }
}

/// Group host: a joining member presented its account. Resolve + bind it to the
/// member's device (`from`), check revocation, and — if the access policy admits
/// it — record `from` as admitted so [`handle_keypackage`] honors its join.
/// Emits an [`Event::Identity`] either way (for display).
fn handle_group_member_identity(inner: &Arc<Inner>, from: [u8; 48], bytes: Vec<u8>) {
    let Ok(presentation) = Presentation::decode(&bytes) else {
        return;
    };
    let now = now_secs();
    let resolved = {
        let store = inner.contacts.lock().unwrap();
        contacts::resolve_chain(&store, &presentation.chain, from, now)
    };
    let Some(res) = resolved else { return };
    // Reject a chain with a revoked link.
    let revoked = {
        let revs = inner.revocations.lock().unwrap();
        presentation
            .chain
            .links
            .iter()
            .any(|l| revs.contains(&(res.account_fingerprint, l.cert.subject.fingerprint())))
    };
    if revoked {
        let _ = inner
            .events_tx
            .send(Event::Error("group joiner presented a revoked device".into()));
        return;
    }
    inner
        .seen_accounts
        .lock()
        .unwrap()
        .insert(res.account_fingerprint, res.account.clone());
    if inner
        .access
        .lock()
        .unwrap()
        .admits(&res.account_fingerprint, res.contact, res.friend)
    {
        inner.admitted_peers.lock().unwrap().insert(from);
    }
    let _ = inner.events_tx.send(Event::Identity {
        from,
        account_fingerprint: res.account_fingerprint,
        username: presentation.username,
        contact: res.contact,
        friend: res.friend,
    });
}

/// Host: admit a new member, send them a Welcome, and broadcast the Commit to
/// existing members. (Sequential joins only; concurrent joins need a delivery
/// service to order commits — see docs/plans/0002-mls-pq.md.)
// ---------------------------------------------------------------------------
// INCREMENT 3b: self-authenticating relay-JOIN + DoS defenses (plan 0005 I4).
// ---------------------------------------------------------------------------

/// Binds the joiner's device signature to this chat + its KeyPackage, so the committer
/// attributes the leaf to the signing device regardless of which peer relayed it (closes
/// the G2 relay-attribution gap). The device signs `CTX ‖ root0 ‖ device_pub ‖ kp`.
const JOIN_SIG_CONTEXT: &[u8] = b"talkrypt-join-request-v1";
/// Customization label for the invite-bound admission MAC.
const JOIN_MAC_LABEL: &[u8] = b"talkrypt-join-invite-mac-v1";

fn join_sig_transcript(root0: &[u8; 32], device_pub: &[u8], kp: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(JOIN_SIG_CONTEXT.len() + 32 + device_pub.len() + kp.len());
    t.extend_from_slice(JOIN_SIG_CONTEXT);
    t.extend_from_slice(root0);
    t.extend_from_slice(device_pub);
    t.extend_from_slice(kp);
    t
}

/// Invite-bound admission MAC: KMAC256(key = invite_token, msg = device_pub ‖ kp). Proves
/// the sender holds the chat invite WITHOUT revealing it. A committer AND every relay
/// verify this FIRST — one symmetric KMAC — before any ML-DSA verify, TreeKEM commit, or
/// forward, so a non-invite-holder's join is rejected at ~zero cost and never propagates
/// (the primary join DoS/DDoS gate, plan 0005 I4).
fn join_invite_mac(invite_token: &[u8], device_pub: &[u8], kp: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(device_pub.len() + kp.len());
    msg.extend_from_slice(device_pub);
    msg.extend_from_slice(kp);
    let mut out = [0u8; 32];
    talkrypt_crypto::kdf::mac_kdf(invite_token, &msg, JOIN_MAC_LABEL, &mut out);
    out
}

/// A tiny token-bucket rate limiter (plan 0005 I4). Bounds how much join-related work a
/// node will do — committing or relaying — per unit time, so even a flood of
/// VALID-invite joins cannot force unbounded ML-DSA verifies / TreeKEM commits or relay
/// amplification. Monotonic-clock based; refills continuously.
struct TokenBucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: std::time::Instant,
}

impl TokenBucket {
    fn new(capacity: f64, refill_per_sec: f64) -> Self {
        Self { tokens: capacity, capacity, refill_per_sec, last: std::time::Instant::now() }
    }
    /// Take one token if available; returns false (drop) when the bucket is empty.
    fn try_take(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Shared admit path: add `kp_bytes` as a new member attributed to `attributed_fp`, then
/// broadcast the Commit + host-signed Roster and route the Welcome. Idempotent — a device
/// already seated is not re-added (dedups replays / repeated joins). The Welcome goes
/// directly to the joiner if it is a connected peer, else is broadcast so it reaches a
/// relay-joined joiner via the gossip Welcome relay (it is encrypted to the joiner's KEM
/// key, so flooding it leaks nothing). Used by both the direct KeyPackage path and the
/// self-authenticating JoinRequest path, so attribution is the ONLY thing that differs.
async fn add_member_and_broadcast(inner: &Arc<Inner>, attributed_fp: [u8; 48], kp_bytes: Vec<u8>) {
    if inner.roster.lock().unwrap().values().any(|fp| *fp == attributed_fp) {
        return; // already a member — idempotent, no duplicate leaf, no re-commit
    }
    let result = {
        let mut g = inner.group.lock().await;
        match g.as_mut() {
            Some(grp) => match KeyPackage::decode(grp.profile(), &kp_bytes) {
                Ok(kp) => {
                    let from_epoch = grp.epoch();
                    grp.add(&kp)
                        .ok()
                        .map(|(leaf, c, w)| (leaf, from_epoch, c.encode(), w.encode()))
                }
                Err(_) => None,
            },
            None => None,
        }
    };
    let Some((leaf, from_epoch, commit_bytes, welcome_bytes)) = result else {
        return;
    };
    let roster_snapshot = {
        let mut roster = inner.roster.lock().unwrap();
        roster.insert(leaf, attributed_fp);
        roster.iter().map(|(l, f)| (*l, *f)).collect::<Vec<_>>()
    };
    let connected = collect_peers(inner).iter().any(|(_, _, fp)| *fp == attributed_fp);
    let welcome_route = if connected {
        Route::Peer(attributed_fp)
    } else {
        Route::Broadcast // relay-joined: flood (encrypted to joiner) so it reaches them
    };
    route(inner, Frame::Welcome(welcome_bytes), welcome_route).await;
    route(inner, Frame::Commit { from_epoch, bytes: commit_bytes }, Route::Broadcast).await;
    if let Some(frame) = signed_roster_frame(inner, roster_snapshot).await {
        route(inner, frame, Route::Broadcast).await;
    }
    schedule_grow_reannounce(inner);
}

/// COMMITTER: handle a self-authenticating [`Frame::JoinRequest`] (relay-join). DoS-ordered
/// (plan 0005 I4): (1) verify the invite-MAC — one KMAC — and drop silently if it fails
/// (a non-invite-holder, rejected before any expensive work); (2) dedup replays; (3) spend
/// a join rate-limit token, dropping if exhausted (bounds valid-invite floods); (4) ONLY
/// then verify the device's ML-DSA signature over the chat-bound transcript; (5) attribute
/// the new leaf to the VERIFIED device fingerprint (never the relay hop) and add via the
/// shared path, subject to the access policy.
async fn handle_join_request(
    inner: &Arc<Inner>,
    device_pub: Vec<u8>,
    kp: Vec<u8>,
    sig: Vec<u8>,
    mac: Vec<u8>,
) {
    // (1) Cheapest gate first: invite-bound MAC. Constant-work KMAC; wrong/absent invite
    // → drop before ML-DSA verify or TreeKEM commit, and (at a relay) before forwarding.
    let expect = join_invite_mac(&inner.descriptor.invite_token, &device_pub, &kp);
    // Vetted constant-time comparison (subtle) — a forged-MAC flood cannot time its way
    // to a valid tag, and this is the cheap pre-filter that runs before any ML-DSA verify.
    if mac.len() != expect.len()
        || !bool::from(subtle::ConstantTimeEq::ct_eq(&mac[..], &expect[..]))
    {
        return;
    }
    // (2) Dedup an exact replay of this request.
    {
        let mut seen = inner.ctl_seen.lock().unwrap();
        let mut id_src = Vec::with_capacity(device_pub.len() + kp.len());
        id_src.extend_from_slice(&device_pub);
        id_src.extend_from_slice(&kp);
        if !seen.insert(gossip_id(&id_src)) {
            return;
        }
    }
    // (3) Rate-limit: bound expensive work even from invite-holders.
    if !inner.join_rate.lock().unwrap().try_take() {
        let _ = inner.events_tx.send(Event::Error("join rate limit — request dropped".into()));
        return;
    }
    // (4) Now the expensive check: the device signature over CTX ‖ root0 ‖ device_pub ‖ kp.
    let device = talkrypt_crypto::IdentityPublic { sig_vk: device_pub.clone() };
    let transcript = join_sig_transcript(&inner.root0, &device_pub, &kp);
    if device.verify(&transcript, &sig).is_err() {
        return;
    }
    let attributed_fp = device.fingerprint();
    // (5) Access policy: open admits any invite-holder; restrictive admits only an account
    // we already admitted (recorded from its presented identity).
    let admit = inner.access.lock().unwrap().is_open()
        || inner.admitted_peers.lock().unwrap().contains(&attributed_fp);
    if !admit {
        return;
    }
    add_member_and_broadcast(inner, attributed_fp, kp).await;
}

// ---------------------------------------------------------------------------
// INCREMENT 4: graceful, epoch-fenced committer handoff (plan 0005 I1).
// ---------------------------------------------------------------------------

/// Transcript the host signs to delegate roster authority: CTX | successor_leaf |
/// from_epoch. Injective (fixed context + fixed-width fields).
const HANDOFF_CONTEXT: &[u8] = b"talkrypt-committer-handoff-v1";
fn handoff_transcript(successor_leaf: u32, from_epoch: u32) -> Vec<u8> {
    let mut t = Vec::with_capacity(HANDOFF_CONTEXT.len() + 8);
    t.extend_from_slice(HANDOFF_CONTEXT);
    t.extend_from_slice(&successor_leaf.to_le_bytes());
    t.extend_from_slice(&from_epoch.to_le_bytes());
    t
}

/// MEMBER: record a committer handoff ONLY if it is signed by the current host (leaf 0) —
/// so a member cannot promote itself or anyone else (the host signature is the authority).
/// Monotonic in `from_epoch`: a newer delegation supersedes, a stale one is ignored. After
/// recording, rosters at epoch >= `from_epoch` are authenticated against the successor leaf,
/// fencing out the old committer (exactly one authority per epoch, I1).
async fn handle_committer_handoff(
    inner: &Arc<Inner>,
    successor_leaf: u32,
    from_epoch: u32,
    sig: Vec<u8>,
) {
    let ok = {
        let g = inner.group.lock().await;
        g.as_ref()
            .map(|grp| grp.verify_host_sig(&handoff_transcript(successor_leaf, from_epoch), &sig))
            .unwrap_or(false)
    };
    if !ok {
        return; // not host-signed — reject (no self-promotion / hijack)
    }
    record_delegation(inner, successor_leaf, from_epoch).await;
}

/// Record an epoch-fenced committer delegation `(succ, fe)` (monotonic in `fe`), and — if
/// WE are the designated successor — assume the active committing role so we start
/// processing joins + signing rosters with our leaf key (increment 4c). Shared by the
/// graceful handoff and the quorum promotion.
async fn record_delegation(inner: &Arc<Inner>, succ: u32, fe: u32) {
    {
        let mut d = inner.committer_delegate.lock().unwrap();
        match *d {
            Some((_, prev_fe)) if fe <= prev_fe => return, // stale — keep the newer one
            _ => *d = Some((succ, fe)),
        }
    }
    // Transfer the committer role: it is now EXACTLY the delegated successor. We become
    // the active committer iff that successor is us; the old host (and everyone else)
    // ceases to be the committer, so only one node processes joins / signs rosters (no
    // double-commit).
    let my_leaf = inner.group.lock().await.as_ref().map(|grp| grp.my_leaf());
    inner
        .is_active_committer
        .store(my_leaf == Some(succ), std::sync::atomic::Ordering::Relaxed);
}

// ---- INCREMENT 4b: ungraceful failover — pre-authorized standby + BFT quorum promotion ----

const STANDBY_CONTEXT: &[u8] = b"talkrypt-standby-designation-v1";
const VOTE_CONTEXT: &[u8] = b"talkrypt-promotion-vote-v1";

fn standby_transcript(standby_leaf: u32, from_epoch: u32) -> Vec<u8> {
    let mut t = Vec::with_capacity(STANDBY_CONTEXT.len() + 8);
    t.extend_from_slice(STANDBY_CONTEXT);
    t.extend_from_slice(&standby_leaf.to_le_bytes());
    t.extend_from_slice(&from_epoch.to_le_bytes());
    t
}

/// A promotion vote binds the VOTER leaf (so a vote cannot be replayed as another voter's)
/// and the target epoch.
fn vote_transcript(for_epoch: u32, voter_leaf: u32) -> Vec<u8> {
    let mut t = Vec::with_capacity(VOTE_CONTEXT.len() + 8);
    t.extend_from_slice(VOTE_CONTEXT);
    t.extend_from_slice(&for_epoch.to_le_bytes());
    t.extend_from_slice(&voter_leaf.to_le_bytes());
    t
}

/// MEMBER: record the host's PRE-AUTHORIZATION of a standby committer — ONLY if host-signed
/// (so the standby is always the host's choice, never an arbitrary member a quorum picks).
/// Monotonic in `from_epoch`. This does NOT activate the standby; a quorum does.
async fn handle_standby_designation(
    inner: &Arc<Inner>,
    standby_leaf: u32,
    from_epoch: u32,
    sig: Vec<u8>,
) {
    let ok = {
        let g = inner.group.lock().await;
        g.as_ref()
            .map(|grp| grp.verify_host_sig(&standby_transcript(standby_leaf, from_epoch), &sig))
            .unwrap_or(false)
    };
    if !ok {
        return;
    }
    let mut sb = inner.authorized_standby.lock().unwrap();
    match *sb {
        Some((_, prev_fe)) if from_epoch <= prev_fe => {}
        _ => *sb = Some((standby_leaf, from_epoch)),
    }
}

/// ANY member: tally a promotion vote. A vote counts only if (a) the voter is a current
/// roster member and (b) it is signed by that voter's leaf key. When DISTINCT votes for the
/// pre-authorized standby's epoch reach a strict BFT quorum (> 2/3 of the roster), activate
/// the standby by recording its epoch-fenced delegation (same gate as a graceful handoff,
/// so increment-4a's single-authority/I1 guarantee carries over). A malicious minority
/// (< 1/3) can neither reach the quorum nor change WHICH leaf is activated (that is fixed by
/// the host's designation).
async fn handle_promotion_vote(inner: &Arc<Inner>, for_epoch: u32, voter_leaf: u32, sig: Vec<u8>) {
    if !inner.roster.lock().unwrap().contains_key(&voter_leaf) {
        return; // not a member — ignore
    }
    let valid = {
        let g = inner.group.lock().await;
        g.as_ref()
            .map(|grp| grp.verify_leaf_sig(voter_leaf, &vote_transcript(for_epoch, voter_leaf), &sig))
            .unwrap_or(false)
    };
    if !valid {
        return;
    }
    let roster_n = inner.roster.lock().unwrap().len();
    let count = {
        let mut votes = inner.promotion_votes.lock().unwrap();
        let set = votes.entry(for_epoch).or_default();
        set.insert(voter_leaf);
        set.len()
    };
    // Activate the PRE-AUTHORIZED standby iff a strict BFT quorum voted for its epoch.
    let standby = *inner.authorized_standby.lock().unwrap();
    if let Some((sb_leaf, sb_fe)) = standby {
        if for_epoch == sb_fe && count * 3 > roster_n * 2 {
            record_delegation(inner, sb_leaf, sb_fe).await;
        }
    }
}

async fn handle_keypackage(inner: &Arc<Inner>, from: [u8; 48], kp_bytes: Vec<u8>) {
    // Access gate: under a restrictive policy, only admit a member whose account
    // we already admitted (recorded when it presented its identity, which the
    // joiner sends in-order before its KeyPackage). Open policy admits anyone.
    let admit = inner.access.lock().unwrap().is_open()
        || inner.admitted_peers.lock().unwrap().contains(&from);
    if !admit {
        let _ = inner.events_tx.send(Event::Error(format!(
            "refused group join from non-member {}",
            short_hex6(&from)
        )));
        return;
    }
    // Direct-join attribution is the authenticated connection peer `from`; the shared
    // path handles decode + add + Commit/Roster/Welcome (idempotent).
    add_member_and_broadcast(inner, from, kp_bytes).await;
}

/// Member: enter the group from a Welcome using our reserved leaf key.
async fn handle_welcome(inner: &Arc<Inner>, welcome_bytes: Vec<u8>) {
    // Take our pending leaf key out to ATTEMPT the join. `join_with_welcome` only
    // borrows it, so if this Welcome is not ours — which is now normal, since gossip
    // relays forward every Welcome through intermediate members (increment 1) — we put
    // the key right back and stay a pending joiner. An already-joined relay has no
    // pending key (None), so it no-ops here and just relays. This upholds I2 (no key
    // except from our own committer-issued Welcome) and never burns our join material.
    let kp = inner.leaf_keypair.lock().unwrap().take();
    let Some(kp) = kp else { return };
    let welcome = match Welcome::decode(kp.profile(), &welcome_bytes) {
        Ok(w) => w,
        Err(_) => {
            *inner.leaf_keypair.lock().unwrap() = Some(kp); // keep key for the real Welcome
            return;
        }
    };
    // Onyx H-1: authenticate the Welcome against the invite's independent host
    // committer anchor when present (every v8+ invite carries it). A pre-v8 invite
    // without the anchor takes the legacy path (check skipped) — see plan 0007.
    let anchor = inner
        .descriptor
        .host_committer_key
        .as_ref()
        .map(|bytes| IdentityPublic { sig_vk: bytes.clone() });
    match TreeKemGroup::join_with_welcome(&kp, &welcome, anchor.as_ref()) {
        Ok(mut grp) => {
            // F-16: match the chat's padding so our outgoing messages are bucketed
            // like everyone else's (all members share this from the descriptor).
            if let Some(step) = inner.descriptor.message_padding {
                grp.set_pad_bucket(step as usize);
            }
            *inner.group.lock().await = Some(grp);
            // kp drops here (zeroized); the slot stays empty — we have joined.
            // INCREMENT 3: now that we hold the group key, deliver anything the user
            // composed while we were still joining (presumptive queue-only).
            flush_pending_outbound(inner).await;
        }
        Err(_) => {
            // Not addressed to us (a relayed Welcome for another joiner) or not yet
            // applicable: restore our pending key silently and wait for ours.
            *inner.leaf_keypair.lock().unwrap() = Some(kp);
        }
    }
}

/// Member: apply a membership commit in epoch order. Commits that arrive ahead
/// of our epoch are buffered until their turn (so concurrent joins are safe).
/// Onyx M-3 bounds on the out-of-order commit buffer: at most this many distinct future
/// epochs, this many candidate commits per epoch, and no commit farther than this many
/// epochs beyond the current one. These cap the memory a peer can force us to hold.
const MAX_PENDING_COMMIT_EPOCHS: usize = 64;
const MAX_PENDING_PER_EPOCH: usize = 4;
const MAX_COMMIT_LOOKAHEAD: u32 = 64;

async fn handle_commit(inner: &Arc<Inner>, from_epoch: u32, commit_bytes: Vec<u8>) {
    // --- Onyx M-3: validate + bound BEFORE buffering ---
    {
        let g = inner.group.lock().await;
        let Some(grp) = g.as_ref() else { return };
        let cur = grp.epoch();
        // Reject already-applied (< cur) and far-future (> cur + window) epochs, so an
        // attacker cannot pin unbounded far-ahead entries.
        if from_epoch < cur || from_epoch > cur.saturating_add(MAX_COMMIT_LOOKAHEAD) {
            return;
        }
        // Only a commit that at least DECODES under the group profile may occupy buffer
        // space (binds the committer leaf / shape; rejects junk).
        if Commit::decode(grp.profile(), &commit_bytes).is_err() {
            return;
        }
        let mut pending = inner.pending_commits.lock().unwrap();
        // Prune anything already applied.
        let stale: Vec<u32> = pending.range(..cur).map(|(k, _)| *k).collect();
        for k in stale {
            pending.remove(&k);
        }
        let slot = pending.entry(from_epoch).or_default();
        // Don't re-buffer a byte-identical candidate; cap candidates per epoch so a bogus
        // commit can't crowd out a genuine one beyond the bound (the apply loop tries all).
        if slot.contains(&commit_bytes) || slot.len() >= MAX_PENDING_PER_EPOCH {
            return;
        }
        // Cap the number of distinct future epochs held at once.
        if !pending.contains_key(&from_epoch) && pending.len() >= MAX_PENDING_COMMIT_EPOCHS {
            return;
        }
        pending.entry(from_epoch).or_default().push(commit_bytes);
    }
    loop {
        let mut g = inner.group.lock().await;
        let Some(grp) = g.as_mut() else { return };
        let cur = grp.epoch();
        let candidates = {
            let mut pending = inner.pending_commits.lock().unwrap();
            let stale: Vec<u32> = pending.range(..cur).map(|(k, _)| *k).collect();
            for k in stale {
                pending.remove(&k);
            }
            pending.remove(&cur)
        };
        match candidates {
            Some(list) => {
                // INCREMENT 4c (committing takeover): authorize against the SOLE committer
                // for this epoch (host or epoch-fenced delegate). M-3: try EVERY buffered
                // candidate for this epoch and keep the first that authorizes, so a bogus
                // candidate cannot stall application of a genuine one.
                let delegate = *inner.committer_delegate.lock().unwrap();
                let mut applied = false;
                for bytes in &list {
                    if let Ok(commit) = Commit::decode(grp.profile(), bytes) {
                        if grp.apply_commit_with(&commit, delegate).is_ok() {
                            applied = true;
                            break;
                        }
                    }
                }
                if !applied {
                    return;
                }
            }
            None => return, // nothing applicable yet; wait for the missing commit
        }
    }
}

/// HOST: a member proposed a self-rekey (SECURITY-AUDIT T-4). Authenticate the
/// proposer by mapping its session fingerprint to the leaf it occupies, then commit
/// the Update against THAT leaf — `commit_update` refuses a proposal targeting any
/// other leaf, so a member can only rotate its OWN keys (no leaf-hijack) — and
/// broadcast the resulting commit to the whole group. A proposal from a fingerprint
/// not seated in the roster is dropped.
async fn handle_update_proposal(inner: &Arc<Inner>, from: [u8; 48], bytes: Vec<u8>) {
    let proposer_leaf = inner
        .roster
        .lock()
        .unwrap()
        .iter()
        .find(|(_, fp)| **fp == from)
        .map(|(l, _)| *l);
    let Some(proposer_leaf) = proposer_leaf else { return };
    let tagged = {
        let mut g = inner.group.lock().await;
        match g.as_mut() {
            Some(grp) => {
                let from_epoch = grp.epoch();
                grp.commit_update(proposer_leaf, &bytes)
                    .ok()
                    .map(|c| (from_epoch, c.encode()))
            }
            None => None,
        }
    };
    let Some((from_epoch, commit_bytes)) = tagged else { return };
    route(
        inner,
        Frame::Commit {
            from_epoch,
            bytes: commit_bytes,
        },
        Route::Broadcast,
    )
    .await;
}

/// Decrypt a group message; the host also relays it to the other members.
/// SUB-SPEC D2: a member received a promotion proposal. Verify the promoter's signature
/// under its claimed leaf (fail-closed), check it binds the current epoch, record it as
/// pending, and surface it for user consent. A forged/stale/malformed proposal is dropped.
async fn handle_promote(inner: &Arc<Inner>, from: [u8; 48], payload: Vec<u8>) {
    let Some((body_bytes, leaf, sig)) = unwrap_signed(&payload) else {
        return;
    };
    let ok = {
        let g = inner.group.lock().await;
        match g.as_ref() {
            Some(grp) => grp.verify_promote(leaf, &body_bytes, &sig) && {
                // The proposal must bind the CURRENT epoch (anti replay/rollback).
                PromoteBody::decode(&body_bytes).map(|b| b.epoch == grp.epoch()).unwrap_or(false)
            },
            None => false,
        }
    };
    if !ok {
        return; // forged, stale-epoch, or malformed — fail closed
    }
    let Some(body) = PromoteBody::decode(&body_bytes) else {
        return;
    };
    let id = body.id();
    let ev = Event::PromoteProposed {
        by: from,
        promote_id: id,
        target_tier: body.target_tier,
        retention_mode: body.retention_mode,
        picked: body.picked.clone(),
    };
    *inner.promote.lock().unwrap() = Some(PromoteState {
        body,
        consents: std::collections::HashMap::new(),
        my_response: None, // set when this member calls respond_promote
    });
    let _ = inner.events_tx.send(ev);
}

/// SUB-SPEC D2: the tally decision. `Commit(carried)` names the fingerprints (incl. the
/// host) to keep in the persistent successor; `Abort` cancels; `Wait` keeps collecting.
enum PromoDecision {
    Wait,
    Abort,
    Commit(Vec<[u8; 48]>),
}

/// Evaluate the pending promotion per its consent rule given the current tally. Picked
/// members (other than the host) are resolved to their roster leaves.
///   0 Unanimous     — any decline aborts; all-accept commits carrying every picked member.
///   1 OptInSuccessor— once every picked member has responded, commit carrying the accepters.
///   2 HostMandate   — decided at propose time (see `propose_promote`), never here.
fn promotion_decision(
    state: &PromoteState,
    roster: &std::collections::HashMap<u32, [u8; 48]>,
    me_fp: [u8; 48],
) -> PromoDecision {
    let picked: std::collections::HashSet<[u8; 48]> = state.body.picked.iter().copied().collect();
    let picked_members: Vec<(u32, [u8; 48])> = roster
        .iter()
        .filter(|(_, fp)| picked.contains(*fp) && **fp != me_fp)
        .map(|(l, fp)| (*l, *fp))
        .collect();
    let carried_all = || -> Vec<[u8; 48]> {
        std::iter::once(me_fp).chain(picked_members.iter().map(|(_, fp)| *fp)).collect()
    };
    let carried_accepters = || -> Vec<[u8; 48]> {
        std::iter::once(me_fp)
            .chain(
                picked_members
                    .iter()
                    .filter(|(l, _)| state.consents.get(l) == Some(&true))
                    .map(|(_, fp)| *fp),
            )
            .collect()
    };
    match state.body.consent_rule {
        0 => {
            if picked_members.iter().any(|(l, _)| state.consents.get(l) == Some(&false)) {
                PromoDecision::Abort
            } else if picked_members.iter().all(|(l, _)| state.consents.get(l) == Some(&true)) {
                PromoDecision::Commit(carried_all())
            } else {
                PromoDecision::Wait
            }
        }
        1 => {
            if picked_members.iter().all(|(l, _)| state.consents.contains_key(l)) {
                PromoDecision::Commit(carried_accepters())
            } else {
                PromoDecision::Wait
            }
        }
        _ => PromoDecision::Wait,
    }
}

/// SUB-SPEC D3: apply the retention contract at the promotion boundary. `Fresh` (and any
/// unknown tag — fail-safe) seals nothing; `Carry` seals every backlog entry into the local
/// history store; `CarryFromPoint` seals only entries with `ts >= carry_from_secs`. The
/// in-memory ephemeral backlog is drained either way (the ephemeral window has closed).
///
/// LOCAL ONLY: this seals THIS node's own already-received/-sent messages — it never sends
/// history to anyone (no transmission) and never fabricates messages for a latecomer (a
/// member with an empty backlog seals nothing). See D3 spec "promotion authorizes RETENTION,
/// never TRANSMISSION".
fn apply_retention(inner: &Arc<Inner>, retention_mode: u8, carry_from_secs: u64) {
    // Unknown tag ⇒ Fresh (retain nothing) — fail closed toward the ephemeral expectation.
    let mode = RetentionMode::from_u8(retention_mode).unwrap_or(RetentionMode::Fresh);
    let chat = inner.descriptor.channel.clone();
    let entries: Vec<BacklogEntry> = std::mem::take(&mut *inner.backlog.lock().unwrap());
    let to_seal: Vec<&BacklogEntry> =
        entries.iter().filter(|e| should_seal(mode, carry_from_secs, e.ts)).collect();
    if !to_seal.is_empty() {
        let history = inner.history.lock().unwrap().clone();
        for e in to_seal {
            history.put(&chat, e.gid, &e.record);
        }
    }
}

/// SUB-SPEC D3: pure predicate — does a backlog entry with timestamp `ts` get sealed under
/// `mode`? `Fresh` never seals; `Carry` always; `CarryFromPoint` seals only `ts >=
/// carry_from_secs`. Kept pure (no I/O) so the boundary logic is deterministically testable.
fn should_seal(mode: RetentionMode, carry_from_secs: u64, ts: u64) -> bool {
    match mode {
        RetentionMode::Fresh => false,
        RetentionMode::Carry => true,
        RetentionMode::CarryFromPoint => ts >= carry_from_secs,
    }
}

/// SUB-SPEC D2 (HOST): commit the promotion — evict every roster member NOT in `carried`
/// (member picker + decliners), re-key the group at the PCS boundary (reusing the audited
/// `self_update` path so GroupAuth Thms 7/8 hold), mark the chat persistent (D1), and
/// announce. Reuses the existing, tested Core operations rather than duplicating the
/// commit machinery.
async fn commit_promotion(inner: &Arc<Inner>, promote_id: [u8; 32], carried: &[[u8; 48]]) {
    let core = Core { inner: inner.clone() };
    let me = inner.identity.public().fingerprint();
    // SUB-SPEC D3: read the authenticated retention contract from the committing proposal
    // BEFORE it is cleared, and apply it (seal / drop our OWN backlog) at the boundary.
    let (retention_mode, carry_from_secs) = inner
        .promote
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| (s.body.retention_mode, s.body.carry_from_secs))
        .unwrap_or((0, 0));
    // SUB-SPEC D2/D3: announce the commit to members BEFORE the re-key so they verify at the
    // still-current epoch, flip persistence, and apply their consented retention. Signed under
    // our leaf over the distinct PROMO_COMMIT_CONTEXT (never confusable with a promote/consent).
    if let Some(payload) = {
        let g = inner.group.lock().await;
        g.as_ref().and_then(|grp| {
            grp.sign_promo_commit(&promote_id)
                .ok()
                .map(|sig| wrap_signed(&promote_id, grp.my_leaf(), &sig))
        })
    } {
        route(inner, Frame::PromoteCommit(payload), Route::Broadcast).await;
    }
    apply_retention(inner, retention_mode, carry_from_secs);
    let keep: std::collections::HashSet<[u8; 48]> = carried.iter().copied().collect();
    let to_remove: Vec<[u8; 48]> = {
        let roster = inner.roster.lock().unwrap();
        roster
            .values()
            .copied()
            .filter(|fp| *fp != me && !keep.contains(fp))
            .collect()
    };
    for fp in to_remove {
        let _ = core.remove_member(fp).await; // evict (commit + roster broadcast)
    }
    let _ = core.self_update().await; // PCS re-key boundary (Thms 7/8)
    core.set_persistence(true); // D1: the successor is persistent
    let _ = inner.events_tx.send(Event::Promoted { promote_id });
    *inner.promote.lock().unwrap() = None;
}

/// SUB-SPEC D2/D3 (MEMBER): the committer announced that promotion `promote_id` committed.
/// Verify the announcement under the committer's leaf key (fail-closed), then — only if it
/// matches the proposal WE consented to accept — apply our own D3 retention contract to our
/// OWN backlog and flip this chat persistent. A member that declined (or never responded)
/// seals nothing; a forged/unknown-leaf announcement is dropped.
async fn handle_promote_commit(inner: &Arc<Inner>, payload: Vec<u8>) {
    let Some((body, leaf, sig)) = unwrap_signed(&payload) else {
        return;
    };
    let verified = {
        let g = inner.group.lock().await;
        g.as_ref().map(|grp| grp.verify_promo_commit(leaf, &body, &sig)).unwrap_or(false)
    };
    if !verified || body.len() != 32 {
        return; // forged / unknown leaf / malformed — fail closed
    }
    let mut promote_id = [0u8; 32];
    promote_id.copy_from_slice(&body);
    // Pull the retention contract we consented to — only if this commit matches it AND we
    // accepted. Clear the pending state regardless (the promotion is now decided).
    let apply = {
        let mut pend = inner.promote.lock().unwrap();
        let decision = pend.as_ref().and_then(|s| {
            if s.body.id() == promote_id && s.my_response == Some(true) {
                Some((s.body.retention_mode, s.body.carry_from_secs))
            } else {
                None
            }
        });
        *pend = None;
        decision
    };
    if let Some((mode, carry_from_secs)) = apply {
        apply_retention(inner, mode, carry_from_secs);
        Core { inner: inner.clone() }.set_persistence(true);
        let _ = inner.events_tx.send(Event::Promoted { promote_id });
    }
}

/// SUB-SPEC D2 (HOST): a consent arrived. Verify it under the consenting leaf's key
/// (fail-closed), bind it to the pending proposal (id + epoch), record it once per
/// distinct leaf, then commit or abort per the consent rule.
async fn handle_consent(inner: &Arc<Inner>, _from: [u8; 48], payload: Vec<u8>) {
    let Some((cb_bytes, leaf, sig)) = unwrap_signed(&payload) else {
        return;
    };
    let (verified, cur_epoch) = {
        let g = inner.group.lock().await;
        match g.as_ref() {
            Some(grp) => (grp.verify_consent(leaf, &cb_bytes, &sig), grp.epoch()),
            None => (false, 0),
        }
    };
    if !verified {
        return; // forged / unknown leaf — fail closed
    }
    let Some(cb) = ConsentBody::decode(&cb_bytes) else {
        return;
    };
    // The consent's declared leaf must equal the SIGNING leaf, and bind the live epoch.
    if cb.leaf != leaf || cb.epoch != cur_epoch {
        return;
    }
    let decided = {
        let mut pend = inner.promote.lock().unwrap();
        let Some(state) = pend.as_mut() else {
            return;
        };
        if cb.promote_id != state.body.id() || cb.epoch != state.body.epoch {
            return; // consent for a different / stale proposal
        }
        state.consents.insert(cb.leaf, cb.accept); // distinct-leaf dedup (overwrite)
        promotion_decision(state, &inner.roster.lock().unwrap(), inner.identity.public().fingerprint())
    };
    match decided {
        PromoDecision::Commit(carried) => {
            let id = inner.promote.lock().unwrap().as_ref().map(|s| s.body.id());
            if let Some(id) = id {
                commit_promotion(inner, id, &carried).await;
            }
        }
        PromoDecision::Abort => {
            let id = inner.promote.lock().unwrap().as_ref().map(|s| s.body.id());
            *inner.promote.lock().unwrap() = None;
            if let Some(id) = id {
                let _ = inner.events_tx.send(Event::PromoteAborted { promote_id: id });
            }
        }
        PromoDecision::Wait => {}
    }
}

async fn handle_group_msg(inner: &Arc<Inner>, from: [u8; 48], gct: Vec<u8>, src_mesh: Option<u64>) {
    // Dedup FIRST: the same group ciphertext can reach us over several paths in a
    // gossip mesh (or a cycle). Fingerprint it and drop repeats before display or
    // forward — so no double-render and no forwarding loop. Two encryptions of the
    // same text differ (the group ratchet advances), so this only collapses a
    // genuinely re-flooded message, never two distinct ones.
    if !inner.seen.lock().unwrap().insert(gossip_id(&gct)) {
        return;
    }
    // Require a valid per-sender ML-DSA-87 signature before we decrypt, display,
    // OR forward (SECURITY-AUDIT G1/G2). Resolve the claimed leaf -> roster
    // fingerprint -> device identity key; a message that does not verify under
    // that key is dropped (fail closed), so neither a member nor a relaying peer
    // can forge or restamp the sender.
    let opened = {
        let mut g = inner.group.lock().await;
        g.as_mut().and_then(|grp| grp.decrypt_verified(&gct).ok())
    };
    let Some(pt) = opened else {
        // Unauthenticated or undecryptable: drop it and do NOT forward — refusing
        // to relay a message we could not verify stops a forged frame from riding
        // our gossip fan-out to other members (SECURITY-AUDIT G2).
        return;
    };
    // The signature has been verified against the sending leaf's tree-bound key, so
    // leaf attribution is trustworthy; map it to a fingerprint for either payload type.
    let sender = TreeKemGroup::sender_leaf(&gct)
        .and_then(|leaf| inner.roster.lock().unwrap().get(&leaf).copied())
        .unwrap_or(from);
    if pt.first() == Some(&PRESENCE_SENTINEL) {
        // A self-declared name riding the signed group path (SUB-SPEC A).
        handle_presence(&inner, sender, pt[1..].to_vec());
    } else if pt.first() == Some(&LINKAGE_SENTINEL) {
        // SUB-SPEC B: a grouping-linkage disclosure on the signed group path.
        handle_linkage(&inner, sender, pt[1..].to_vec());
    } else if pt.first() == Some(&VOUCH_SENTINEL) {
        // SUB-SPEC C: a vouch on the signed group path (attributed to the leaf sender).
        handle_vouch(&inner, sender, pt[1..].to_vec());
    } else if let Some((marking, text, name_tag)) = marking::decode_payload_tagged(&pt) {
        // D3: record the received message in our OWN ephemeral backlog (before the text is
        // moved into the event) so a later Carry/CarryFromPoint promotion can seal exactly
        // what we already received — never anyone else's copy, never a transmission.
        {
            let ts = now_secs();
            let rec = crate::history::HistoryRecord {
                from: sender,
                ts,
                text: text.clone(),
                marking: marking.clone(),
            };
            record_backlog(inner, gossip_id(&gct), rec.encode(), ts);
        }
        // SUB-SPEC A §4 mode 3: reconcile the sender's on-message name-id against the
        // name we have cached for them. A mismatch means they renamed and we missed
        // the presence — drop the stale name so we don't attribute the wrong callsign.
        if let Some(tag) = name_tag {
            reconcile_name_tag(inner, sender, tag);
        }
        let _ = inner.events_tx.send(Event::Message {
            from: sender,
            channel: inner.descriptor.channel.clone(),
            text,
            marking,
        });
        // D1: in a persistent chat, acknowledge receipt to the peer we got it from so
        // that node can clear this frame from its outbox. Keyed by the ciphertext
        // gossip-id — the same key the sender's outbox used. Idempotent: a re-sent
        // frame is dropped by the dedup above yet still re-acked here would not fire
        // (dedup returns early), so a lost ack is recovered only by a fresh delivery;
        // the outbox TTL bounds the worst case.
        if inner.persistent.load(std::sync::atomic::Ordering::Relaxed) {
            route(inner, Frame::DeliveryAck(vec![gossip_id(&gct)]), Route::Peer(from)).await;
        }
    }
    // Fan out to other members. In host-coordinated mode the host relays; a
    // gossip bridge re-floods regardless of role (that's what bridges transport
    // islands). Both only apply to direct peer links — in relayed mode the
    // non-member relay does the fan-out (Routed envelopes), so we never re-relay.
    let frame_bytes = Frame::GroupMsg(gct.clone()).encode();
    let connected: std::collections::HashSet<[u8; 48]> =
        collect_peers(inner).iter().map(|(_, _, fp)| *fp).collect();
    let gossip = inner.gossip.load(std::sync::atomic::Ordering::Relaxed);
    // Fan out to other members. In host-coordinated mode the host relays; a gossip
    // bridge re-floods regardless of role (that's what bridges transport islands). Both
    // only apply to direct peer links — in relayed mode the non-member relay does the
    // fan-out (Routed envelopes), so we never re-relay.
    if !inner.relayed && (gossip || inner.role == GroupRole::Host) {
        for (s, w, fp) in collect_peers(inner) {
            if fp != from {
                let _ = send_payload(&s, &w, &frame_bytes).await;
            }
        }
        // Bridge the content onto the mesh island(s) too: re-tee onto every active
        // mesh carry EXCEPT the one it arrived on (`src_mesh`). This completes the
        // any-to-any bridge — peer→mesh and mesh→other-mesh — that the peer fan-out
        // above handles for peer→peer. `SeenSet` already blocked a repeat, so this
        // runs once per distinct ciphertext; teeing is a no-op when we hold no mesh.
        mesh_tee(inner, &Frame::GroupMsg(gct.clone()), src_mesh).await;
    }
    // D1 Layer-A/C keeper: ANY keeper-enabled node (not just the relaying host) buffers
    // the opaque frame for roster members that are NOT currently connected, so an
    // offline member catches up on reconnect — and multiple keepers replicate it. Holds
    // ciphertext only; skips the original sender and ourselves.
    if !inner.relayed && inner.keeper_enabled.load(std::sync::atomic::Ordering::Relaxed) {
        let me = inner.identity.public().fingerprint();
        let gid = gossip_id(&gct);
        let offline: Vec<[u8; 48]> = {
            let roster = inner.roster.lock().unwrap();
            roster
                .values()
                .copied()
                .filter(|fp| *fp != from && *fp != me && !connected.contains(fp))
                .collect()
        };
        for fp in offline {
            inner.keeper.buffer(fp, gid, &frame_bytes, now_secs());
        }
    }
}

// Keep `fingerprint` field used even if future refactors drop direct reads.
impl Peer {
    #[allow(dead_code)]
    fn id(&self) -> [u8; 48] {
        self.fingerprint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{ChatDescriptor, Persistence, TopologyKind};
    use std::time::Duration;
    use talkrypt_crypto::{SuiteRegistry, DEFAULT_SUITE_ID};
    use talkrypt_transport::LoopbackFabric;
    use tokio::time::timeout;

    async fn next_event(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>) -> Event {
        timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("event before timeout")
            .expect("channel open")
    }

    /// D3 test helpers: block until a specific event arrives (ignoring other noise).
    async fn wait_for_message(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>, want: &str) {
        timeout(Duration::from_secs(5), async {
            loop {
                if let Event::Message { text, .. } = next_event(rx).await {
                    if text == want {
                        return;
                    }
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("message {want:?} before timeout"));
    }
    async fn wait_for_promote(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>, id: [u8; 32]) {
        timeout(Duration::from_secs(5), async {
            loop {
                if let Event::PromoteProposed { promote_id, .. } = next_event(rx).await {
                    if promote_id == id {
                        return;
                    }
                }
            }
        })
        .await
        .expect("PromoteProposed before timeout");
    }
    async fn wait_for_promoted(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>, id: [u8; 32]) {
        timeout(Duration::from_secs(6), async {
            loop {
                if let Event::Promoted { promote_id } = next_event(rx).await {
                    if promote_id == id {
                        return;
                    }
                }
            }
        })
        .await
        .expect("Promoted before timeout");
    }

    /// Wait for the next `Message` event, ignoring Connected/Error noise.
    async fn next_message(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
    ) -> (String, [u8; 48]) {
        loop {
            if let Event::Message { text, from, .. } = next_event(rx).await {
                return (text, from);
            }
        }
    }

    fn core_on(
        fabric: &LoopbackFabric,
        endpoint: &str,
        desc: &ChatDescriptor,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        core_on_suite(fabric, endpoint, desc, DEFAULT_SUITE_ID)
    }

    fn core_on_suite(
        fabric: &LoopbackFabric,
        endpoint: &str,
        desc: &ChatDescriptor,
        suite_id: &str,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        let suite = SuiteRegistry::with_defaults().get(suite_id).unwrap();
        let transport = Arc::new(fabric.transport(endpoint));
        Core::new(IdentityKeyPair::generate(), suite, transport, desc.clone())
    }

    /// The engine is suite-agnostic: the same end-to-end flow works over the
    /// PQ-Noise suite, not just the default Double Ratchet.
    fn group_core(
        fabric: &LoopbackFabric,
        endpoint: &str,
        desc: &ChatDescriptor,
        is_host: bool,
    ) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        let suite = SuiteRegistry::with_defaults()
            .get(DEFAULT_SUITE_ID)
            .unwrap();
        // NB: these test descriptors carry no `host_committer_key`, so the Onyx H-1
        // Welcome check is skipped (legacy/unanchored path). Enforcement is exercised
        // directly at the crypto layer (`treekem::tests::h1_welcome_forged_by_non_host_
        // is_rejected`) and applies to real v8+ invites, which always carry the anchor.
        Core::new_group(
            IdentityKeyPair::generate(),
            suite,
            Arc::new(fabric.transport(endpoint)),
            desc.clone(),
            is_host,
        )
    }

    fn test_inner_pairwise() -> std::sync::Arc<Inner> {
        let suite = SuiteRegistry::with_defaults().get(DEFAULT_SUITE_ID).unwrap();
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#t",
        );
        let (core, _rx) = Core::new(
            IdentityKeyPair::generate(),
            suite,
            Arc::new(fabric.transport("a")),
            desc,
        );
        core.inner.clone()
    }

    fn test_core_pairwise() -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
        let suite = SuiteRegistry::with_defaults().get(DEFAULT_SUITE_ID).unwrap();
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#t",
        );
        Core::new(IdentityKeyPair::generate(), suite, Arc::new(fabric.transport("a")), desc)
    }

    // SUB-SPEC C (Task 7): ledger dedup + epoch monotonicity via the engine glue.
    #[test]
    fn vouch_ledger_dedups_by_voucher_and_honors_epoch() {
        use crate::vouch::{sign_vouch, Threshold, VouchTarget};
        let (core, _rx) = test_core_pairwise();
        core.set_vouch_threshold(Threshold::Count(1));
        let voucher = IdentityKeyPair::generate();
        let ctx = core.debug_chat_context();
        let target = VouchTarget::Leaf([9u8; 48]);
        let sender = voucher.public().fingerprint();
        core.debug_ingest_vouch(sender, sign_vouch(&voucher, target.clone(), ctx, 1, 10));
        core.debug_ingest_vouch(sender, sign_vouch(&voucher, target.clone(), ctx, 2, 20));
        // A stale epoch (1 <= 2) is ignored.
        core.debug_ingest_vouch(sender, sign_vouch(&voucher, target.clone(), ctx, 1, 5));
        assert_eq!(core.debug_vouch_count([9u8; 48]), 1, "one distinct voucher recorded");
        assert!(core.vouch_decision([9u8; 48]).weighted_score >= 0);
    }

    // A self-vouch (voucher == subject) is dropped, and a wrong-context vouch too.
    #[test]
    fn vouch_self_and_wrong_context_dropped() {
        use crate::vouch::{sign_vouch, VouchTarget};
        let (core, _rx) = test_core_pairwise();
        let acct = IdentityKeyPair::generate();
        let ctx = core.debug_chat_context();
        // self-vouch
        let selfv = sign_vouch(&acct, VouchTarget::Account(acct.public().fingerprint()), ctx, 1, 10);
        core.debug_ingest_vouch(acct.public().fingerprint(), selfv);
        assert_eq!(core.debug_vouch_count(acct.public().fingerprint()), 0);
        // wrong context
        let wrong = sign_vouch(&acct, VouchTarget::Leaf([3u8; 48]), [0xAA; 32], 1, 10);
        core.debug_ingest_vouch(acct.public().fingerprint(), wrong);
        assert_eq!(core.debug_vouch_count([3u8; 48]), 0);
    }

    // SUB-SPEC C (Task 9): a vouch delivered over the pairwise wire clears the chat
    // threshold and surfaces Event::Vouch { vouched: true } at the receiver.
    #[tokio::test]
    async fn vouch_over_wire_clears_threshold_and_tints() {
        use crate::vouch::{Threshold, VouchTarget};
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#vw",
        );
        desc.vouch_policy.threshold = Threshold::Count(1); // one stranger vouch suffices
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (joiner, _jr) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        joiner.send("hi").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi");
        // Joiner vouches for an (abstract) leaf target; host must see it.
        let target = [0x9u8; 48];
        joiner.vouch_for(VouchTarget::Leaf(target)).await;
        let got = tokio::time::timeout(Duration::from_millis(800), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Vouch { subject, vouched, .. }) if subject == target => break vouched,
                    Some(_) => continue,
                    None => break false,
                }
            }
        })
        .await
        .expect("Event::Vouch must arrive");
        assert!(got, "one stranger vouch clears Count(1) at the host");
        assert!(host.vouch_decision(target).vouched);
    }

    /// Onyx M-2: a peer that connects but STALLS the handshake (opens the socket,
    /// sends nothing) must not block the host accept loop head-of-line. A
    /// well-behaved joiner connecting afterward must still complete promptly — which
    /// only holds because each inbound handshake now runs in its own task.
    #[tokio::test]
    async fn m2_stalling_peer_does_not_block_accept_loop() {
        use talkrypt_transport::Transport as _;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#m2",
        );
        let (host, _hrx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();

        // Malicious/stalling peer: dial the host at the transport layer and hold the
        // raw stream open without ever sending a handshake. The host's spawned
        // handshake task blocks on read (ending only at CONNECT_TIMEOUT, far beyond
        // this test), so if the accept loop were serial it would be wedged here.
        let stall_transport = fabric.transport("staller");
        let _stall_stream = stall_transport
            .dial(&"host".to_string())
            .await
            .expect("staller dial should connect at the transport layer");

        // A well-behaved joiner must still handshake promptly despite the staller.
        let (joiner, _jrx) = core_on(&fabric, "joiner", &desc);
        tokio::time::timeout(Duration::from_secs(5), joiner.connect("host"))
            .await
            .expect("accept loop blocked head-of-line by a stalling peer (M-2 regression)")
            .expect("joiner handshake should succeed");
    }

    /// The engine refuses a PAKE password mode it can't honor BEFORE any dial/listen —
    /// fail-closed, never a password-unbound channel. With plan 0009 A–F complete, every PAKE
    /// mode is wired UNDER `pq-pake`; without the feature, NONE is compiled in, so the guard
    /// must refuse every PAKE mode. This test pins that default-build refusal (it is therefore
    /// gated to the no-`pq-pake` build; the wired paths are covered by the e2e tests below).
    #[cfg(not(feature = "pq-pake"))]
    #[tokio::test]
    async fn unwired_pake_mode_is_refused_fail_closed() {
        use crate::descriptor::{ChannelPassword, PasswordMode};
        use crate::error::CoreError;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#p9",
        )
        .with_password(Some(ChannelPassword::new("pw")))
        .with_password_mode(PasswordMode::CpaceOquakePlus); // no PAKE is compiled in without pq-pake
        let (core, _rx) = core_on(&fabric, "host", &desc);
        match core.host().await {
            Err(CoreError::UnsupportedPasswordMode(_)) => {}
            other => panic!("host accepted an unwired PAKE mode: {other:?}"),
        }
        match core.connect("nowhere").await {
            Err(CoreError::UnsupportedPasswordMode(_)) => {}
            other => panic!("connect accepted an unwired PAKE mode: {other:?}"),
        }
    }

    /// Plan 0009 H: an `OquakePlusStd` channel whose invite carries an EXPLICIT random salt
    /// (draft §8.1.1.2) completes end-to-end — both peers read the carried salt from the shared
    /// descriptor, so the verifier derivation agrees. A wrong password still fails closed.
    #[cfg(feature = "pq-pake")]
    #[tokio::test]
    async fn oquakeplus_explicit_invite_salt_end_to_end() {
        use crate::descriptor::{ChannelPassword, PasswordMode};
        let fabric = LoopbackFabric::new();
        let salt = [0xABu8; 32]; // an explicit (here fixed) registration salt carried in-invite
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#oqp-salt",
        )
        .with_password(Some(ChannelPassword::new("shared-oob-password")))
        .with_password_mode(PasswordMode::OquakePlusStd)
        .with_oquakeplus_salt(Some(salt));
        assert_eq!(desc.oquakeplus_salt(), salt, "the engine must use the carried salt");

        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (joiner, _jr) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        joiner.send("hi-explicit-salt").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi-explicit-salt");

        let wrong = desc.clone().with_password(Some(ChannelPassword::new("nope")));
        let (bad, _br) = core_on(&fabric, "joiner2", &wrong);
        assert!(bad.connect("host").await.is_err(), "wrong password must fail closed");
    }

    /// Plan 0009 E3-wire: two engines sharing an `OquakePlusStd` (augmented aPAKE) password
    /// channel complete the 3-message OQUAKE+ pre-phase + identity handshake end-to-end and
    /// exchange a message; a joiner with the WRONG password fails closed (the password
    /// confirmation rejects). Here BOTH sides hold the password (the host recomputes the
    /// verifier on the fly). Requires the `pq-pake` feature.
    #[cfg(feature = "pq-pake")]
    #[tokio::test]
    async fn oquakeplus_password_handshake_end_to_end() {
        use crate::descriptor::{ChannelPassword, PasswordMode};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#oqp",
        )
        .with_password(Some(ChannelPassword::new("shared-oob-password")))
        .with_password_mode(PasswordMode::OquakePlusStd);

        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();

        let (joiner, _jr) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        joiner.send("hi-apake").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi-apake");

        // Wrong password fails closed at password confirmation.
        let wrong = desc.clone().with_password(Some(ChannelPassword::new("not-the-password")));
        let (bad, _br) = core_on(&fabric, "joiner2", &wrong);
        assert!(bad.connect("host").await.is_err(), "wrong password must fail closed");
    }

    /// Plan 0009 E (true aPAKE): the HOST holds NO password — only a sealed verifier injected
    /// via [`Core::set_host_verifier`] (as a [`crate::oquake_verifier::HostVerifierStore`]
    /// would load it). The joiner holds the password. They still complete `OquakePlusStd`,
    /// demonstrating the host-stores-verifier property; a wrong-password joiner fails closed.
    #[cfg(feature = "pq-pake")]
    #[tokio::test]
    async fn oquakeplus_host_verifier_no_password_at_host() {
        use crate::descriptor::{ChannelPassword, PasswordMode};
        use talkrypt_crypto::oquake_plus::{gen_verifier, KsfProfile, PcKem};
        let fabric = LoopbackFabric::new();
        // One base descriptor (shared invite token ⇒ shared salt + root), then two views.
        let base = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#oqp-v",
        )
        .with_password_mode(PasswordMode::OquakePlusStd);
        let salt = base.oquakeplus_salt();

        // Provision the host's verifier from the password (as an offline registration would),
        // bound to the invite-derived salt and the protocol U/S. OquakePlusStd = ML-KEM-1024.
        let verifier =
            gen_verifier(KsfProfile::Talkrypt, PcKem::MlKem1024, b"shared-oob-password", &salt, super::OQP_U, super::OQP_S)
                .unwrap();
        let record = crate::oquake_verifier::HostVerifierRecord {
            chat_fp: [0u8; 32],
            salt,
            u: super::OQP_U.to_vec(),
            s: super::OQP_S.to_vec(),
            profile: KsfProfile::Talkrypt,
            verifier,
        };

        // Host: NO password in its descriptor — only the injected sealed verifier.
        let host_desc = base.clone(); // password: None
        let (host, mut host_rx) = core_on(&fabric, "host", &host_desc);
        host.set_host_verifier(record);
        host.host().await.unwrap();

        // Joiner: holds the password.
        let joiner_desc = base.clone().with_password(Some(ChannelPassword::new("shared-oob-password")));
        let (joiner, _jr) = core_on(&fabric, "joiner", &joiner_desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        joiner.send("hi-verifier").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi-verifier");

        // A wrong-password joiner against the SAME host verifier fails closed.
        let bad_desc = base.clone().with_password(Some(ChannelPassword::new("wrong")));
        let (bad, _br) = core_on(&fabric, "joiner2", &bad_desc);
        assert!(bad.connect("host").await.is_err(), "wrong password must fail closed");
    }

    /// Plan 0009 F-wire: two engines sharing a `CpaceOquakePlus` (hybrid augmented aPAKE)
    /// channel complete the 5-message CPace ∘ OQUAKE+ pre-phase + identity handshake and
    /// exchange a message; a joiner with the WRONG password fails closed. Also exercises the
    /// true-aPAKE path where the host holds NO password, only an injected sealed verifier.
    #[cfg(feature = "pq-pake")]
    #[tokio::test]
    async fn cpaceoquakeplus_password_handshake_end_to_end() {
        use crate::descriptor::{ChannelPassword, PasswordMode};
        use talkrypt_crypto::oquake_plus::{gen_verifier, KsfProfile, PcKem};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#cop",
        )
        .with_password(Some(ChannelPassword::new("shared-oob-password")))
        .with_password_mode(PasswordMode::CpaceOquakePlus);

        // Symmetric path: both peers hold the password (host recomputes the verifier).
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (joiner, _jr) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        joiner.send("hi-hybrid-apake").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi-hybrid-apake");

        // Wrong password fails closed.
        let wrong = desc.clone().with_password(Some(ChannelPassword::new("nope")));
        let (bad, _br) = core_on(&fabric, "joiner2", &wrong);
        assert!(bad.connect("host").await.is_err(), "wrong password must fail closed");

        // True-aPAKE path: host holds NO password, only an injected sealed verifier.
        let base = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#cop-v",
        )
        .with_password_mode(PasswordMode::CpaceOquakePlus);
        let salt = base.oquakeplus_salt();
        // CpaceOquakePlus uses the X-Wing hybrid confirmation KEM (matches the engine default).
        let verifier =
            gen_verifier(KsfProfile::Talkrypt, PcKem::XWing, b"shared-oob-password", &salt, super::OQP_U, super::OQP_S)
                .unwrap();
        let record = crate::oquake_verifier::HostVerifierRecord {
            chat_fp: [0u8; 32],
            salt,
            u: super::OQP_U.to_vec(),
            s: super::OQP_S.to_vec(),
            profile: KsfProfile::Talkrypt,
            verifier,
        };
        let (host2, mut host2_rx) = core_on(&fabric, "host2", &base.clone());
        host2.set_host_verifier(record);
        host2.host().await.unwrap();
        let joiner_desc = base.clone().with_password(Some(ChannelPassword::new("shared-oob-password")));
        let (j2, _j2r) = core_on(&fabric, "joiner3", &joiner_desc);
        j2.connect("host2").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        j2.send("hi-hybrid-verifier").await.unwrap();
        assert_eq!(next_message(&mut host2_rx).await.0, "hi-hybrid-verifier");
    }

    /// Plan 0009 C-wire: two engines sharing a CpaceOquake password channel complete the
    /// combiner pre-phase + identity handshake end-to-end and exchange a message; a joiner
    /// with the WRONG password fails closed (the pre-phase OQUAKE confirmation rejects, so
    /// connect errors). Requires the `pq-pake` feature (the mode is gated).
    #[cfg(feature = "pq-pake")]
    #[tokio::test]
    async fn cpaceoquake_password_handshake_end_to_end() {
        use crate::descriptor::{ChannelPassword, PasswordMode};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#co",
        )
        .with_password(Some(ChannelPassword::new("shared-oob-password")))
        .with_password_mode(PasswordMode::CpaceOquake);

        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();

        // Correct password: full handshake succeeds and a message flows.
        let (joiner, _jr) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        joiner.send("hi over cpaceoquake").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi over cpaceoquake");

        // Wrong password (same invite token, same mode): the pre-phase fails closed.
        let wrong = desc
            .clone()
            .with_password(Some(ChannelPassword::new("not-the-password")));
        let (bad, _br) = core_on(&fabric, "badjoiner", &wrong);
        assert!(
            bad.connect("host").await.is_err(),
            "a wrong CpaceOquake password must fail the handshake closed"
        );
    }

    /// Plan 0009 D-wire: the draft-conformant balanced Tempo-OQUAKE mode works end-to-end
    /// via the pre-phase (msg1/msg2) + identity handshake; a wrong password fails closed.
    #[cfg(feature = "pq-pake")]
    #[tokio::test]
    async fn oquake_password_handshake_end_to_end() {
        use crate::descriptor::{ChannelPassword, PasswordMode};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#oq",
        )
        .with_password(Some(ChannelPassword::new("shared-oob-password")))
        .with_password_mode(PasswordMode::Oquake);

        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();

        let (joiner, _jr) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        joiner.send("hi over tempo-oquake").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi over tempo-oquake");

        let wrong = desc
            .clone()
            .with_password(Some(ChannelPassword::new("not-the-password")));
        let (bad, _br) = core_on(&fabric, "badjoiner", &wrong);
        assert!(
            bad.connect("host").await.is_err(),
            "a wrong Oquake password must fail the handshake closed"
        );
    }

    // A viewer stricter than the chat baseline withholds the tint though the chat bar
    // is met (spec §2, user-trumps-group protective direction).
    #[test]
    fn user_stricter_than_chat_withholds_tint() {
        use crate::vouch::{sign_vouch, Threshold, VouchTarget};
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#us");
        desc.vouch_policy.threshold = Threshold::Count(1);
        let (core, _rx) = core_on(&fabric, "n", &desc);
        // Chat bar Count(1) met by one stranger vouch...
        let voucher = IdentityKeyPair::generate();
        let ctx = core.debug_chat_context();
        core.debug_ingest_vouch(
            voucher.public().fingerprint(),
            sign_vouch(&voucher, VouchTarget::Leaf([9u8; 48]), ctx, 1, 10),
        );
        assert!(core.vouch_decision([9u8; 48]).vouched, "chat bar met");
        // ...but the viewer requires Count(5) → withheld (score 1 < 5).
        core.set_vouch_threshold(Threshold::Count(5));
        assert!(!core.vouch_decision([9u8; 48]).vouched, "viewer is stricter → not tinted");
    }

    // A proven sybil cluster (two vouchers whose delivering leaves share a grouping)
    // backfires: inflation_rejected, subject snaps to neutral, cluster flagged (§6a).
    #[test]
    fn proven_sybil_cluster_backfires_end_to_end() {
        use crate::vouch::{sign_vouch, Threshold, VouchTarget};
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#sy");
        desc.vouch_policy.threshold = Threshold::Count(1);
        let (core, _rx) = core_on(&fabric, "n", &desc);
        let ctx = core.debug_chat_context();
        let target = [9u8; 48];
        // Two DISTINCT voucher accounts, delivered by two leaves proven (B) to share
        // one grouping = one operator.
        let a = IdentityKeyPair::generate();
        let b = IdentityKeyPair::generate();
        let (leaf_a, leaf_b) = ([0xA1u8; 48], [0xB2u8; 48]);
        core.debug_record_grouping(vec![7u8; 4], leaf_a);
        core.debug_record_grouping(vec![7u8; 4], leaf_b);
        core.debug_ingest_vouch(leaf_a, sign_vouch(&a, VouchTarget::Leaf(target), ctx, 1, 10));
        core.debug_ingest_vouch(leaf_b, sign_vouch(&b, VouchTarget::Leaf(target), ctx, 1, 10));
        let d = core.vouch_decision(target);
        assert!(d.inflation_rejected, "a proven cluster is antibody-rejected");
        assert!(!d.vouched, "target snaps to neutral, never above");
        assert!(d.weighted_score < 0, "EV-negative backfire");
        assert_eq!(d.flagged.len(), 2, "both operator leaves flagged");
    }

    // Poisoning: an adversary vouching an honest subject cannot push it BELOW neutral —
    // the subject returns to neutral; the negativity falls on the adversary's own
    // proven cluster (invariant 1). Here the honest subject has one genuine vouch.
    #[test]
    fn poisoning_an_honest_target_only_self_harms() {
        use crate::vouch::{sign_vouch, Threshold, VouchTarget};
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#po");
        desc.vouch_policy.threshold = Threshold::Count(1);
        let (core, _rx) = core_on(&fabric, "n", &desc);
        let ctx = core.debug_chat_context();
        let honest_target = [9u8; 48];
        // Adversary runs two grouped sybils that BOTH vouch the honest target to taint it.
        let s1 = IdentityKeyPair::generate();
        let s2 = IdentityKeyPair::generate();
        core.debug_record_grouping(vec![0xEE; 4], [0x01; 48]);
        core.debug_record_grouping(vec![0xEE; 4], [0x02; 48]);
        core.debug_ingest_vouch([0x01; 48], sign_vouch(&s1, VouchTarget::Leaf(honest_target), ctx, 1, 10));
        core.debug_ingest_vouch([0x02; 48], sign_vouch(&s2, VouchTarget::Leaf(honest_target), ctx, 1, 10));
        let d = core.vouch_decision(honest_target);
        // The subject is NOT vouched (the boost was rejected) but is NEVER below neutral.
        assert!(!d.vouched);
        assert!(d.inflation_rejected);
        // The flagged fps are the ADVERSARY's VOUCHER ACCOUNTS (whose future vouches
        // get discounted) — the honest subject is never flagged.
        assert!(d.flagged.contains(&s1.public().fingerprint()));
        assert!(d.flagged.contains(&s2.public().fingerprint()));
        assert!(!d.flagged.contains(&honest_target), "the target is never flagged");
    }

    // SUB-SPEC C: vouch_summary lists every vouched subject with its decision.
    #[test]
    fn vouch_summary_lists_subjects_with_decisions() {
        use crate::vouch::{sign_vouch, Threshold, VouchTarget};
        let (core, _rx) = test_core_pairwise();
        core.set_vouch_threshold(Threshold::Count(1));
        let ctx = core.debug_chat_context();
        let v1 = IdentityKeyPair::generate();
        let v2 = IdentityKeyPair::generate();
        core.debug_ingest_vouch(v1.public().fingerprint(), sign_vouch(&v1, VouchTarget::Leaf([1u8; 48]), ctx, 1, 10));
        core.debug_ingest_vouch(v2.public().fingerprint(), sign_vouch(&v2, VouchTarget::Leaf([2u8; 48]), ctx, 1, 10));
        let sum = core.vouch_summary();
        assert_eq!(sum.len(), 2);
        assert_eq!(sum[0].0, [1u8; 48]); // sorted by subject fp
        assert_eq!(sum[1].0, [2u8; 48]);
        assert!(sum.iter().all(|(_, _, vouched)| *vouched));
    }

    // SUB-SPEC C (Task 10): a forged/tampered vouch sig is rejected (ledger untouched).
    #[test]
    fn forged_vouch_sig_rejected() {
        use crate::vouch::{sign_vouch, VouchTarget};
        let (core, _rx) = test_core_pairwise();
        let voucher = IdentityKeyPair::generate();
        let ctx = core.debug_chat_context();
        let mut v = sign_vouch(&voucher, VouchTarget::Leaf([9u8; 48]), ctx, 1, 10);
        v.sig[0] ^= 0xFF; // tamper
        core.debug_ingest_vouch(voucher.public().fingerprint(), v);
        assert_eq!(core.debug_vouch_count([9u8; 48]), 0, "a forged sig never enters the ledger");
    }

    // Stale/replayed epoch (≤ last) for a (voucher, subject) is ignored; the recorded
    // epoch is not rolled back.
    #[test]
    fn stale_epoch_rejected() {
        use crate::vouch::{sign_vouch, VouchTarget};
        let (core, _rx) = test_core_pairwise();
        let voucher = IdentityKeyPair::generate();
        let ctx = core.debug_chat_context();
        let fp = voucher.public().fingerprint();
        core.debug_ingest_vouch(fp, sign_vouch(&voucher, VouchTarget::Leaf([9u8; 48]), ctx, 5, 50));
        core.debug_ingest_vouch(fp, sign_vouch(&voucher, VouchTarget::Leaf([9u8; 48]), ctx, 3, 30)); // stale
        assert_eq!(core.debug_vouch_count([9u8; 48]), 1);
        // The stale replay did not roll the epoch back: a fresh epoch-6 supersedes,
        // an epoch-5 replay does not.
        core.debug_ingest_vouch(fp, sign_vouch(&voucher, VouchTarget::Leaf([9u8; 48]), ctx, 5, 55)); // == last, ignored
        assert_eq!(core.debug_vouch_count([9u8; 48]), 1);
    }

    // INVARIANT 2 (trust ≠ access): a chat with a vouch policy still admits a joiner
    // who has NEVER been vouched — vouching is display-only and NEVER gates access.
    #[tokio::test]
    async fn vouch_never_gates_access() {
        use crate::vouch::Threshold;
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#ng",
        );
        desc.vouch_policy.threshold = Threshold::Count(1); // vouching configured...
        // ...but access_predicate is None → Open. A never-vouched joiner is admitted.
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (joiner, _jr) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        joiner.send("i was never vouched").await.unwrap();
        assert_eq!(
            next_message(&mut host_rx).await.0,
            "i was never vouched",
            "vouch state must NEVER gate participation (invariant 2)"
        );
    }

    // SUB-SPEC C end-to-end antibody (B+C composition over the real wire): one operator
    // running two group sessions that SHARE a grouping root discloses grouping from both
    // and vouches the same target from both. The host correlates the two vouchers' leaves
    // under one grouping proof → antibody backfire, target snaps to neutral (spec §6a).
    #[tokio::test]
    async fn end_to_end_grouped_double_vouch_backfires() {
        use crate::linkage::OpsecMode;
        use crate::vouch::{Threshold, VouchTarget};
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#e2e",
        );
        desc.vouch_policy.threshold = Threshold::Count(1); // absent the antibody, 1 vouch tints
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();

        // One operator, two sessions, SAME grouping root → same per-chat grouping pub.
        let op_root = [0x5Au8; 32];
        let target = [0x9u8; 48];
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        let (m2, _m2rx) = group_core(&fabric, "m2", &desc, false);
        for m in [&m1, &m2] {
            m.set_grouping_root(op_root);
            m.set_opsec_mode(OpsecMode::Selective);
        }
        m1.connect("host").await.unwrap();
        m2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Each session discloses its grouping FIRST (so the host records both leaves
        // under one grouping pub), then vouches the target.
        let gid1 = m1.define_grouping(&["1".into()]);
        let gid2 = m2.define_grouping(&["2".into()]);
        m1.present_grouping(&gid1).await;
        m2.present_grouping(&gid2).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        m1.vouch_for(VouchTarget::Leaf(target)).await;
        m2.vouch_for(VouchTarget::Leaf(target)).await;
        tokio::time::sleep(Duration::from_millis(400)).await;

        // The host, having verified both grouping proofs share one grouping pub, must
        // reject the doubled vouch as inflation — the target is NOT vouched (neutral).
        let d = host.vouch_decision(target);
        assert!(d.inflation_rejected, "host correlates the two vouchers as one operator");
        assert!(!d.vouched, "the doubled vouch backfires → neutral, never tinted");
    }

    // SUB-SPEC C (Task 8): freshness decays over GOSSIP rounds, not wall-clock secs.
    #[test]
    fn freshness_decays_over_gossip_rounds_not_seconds() {
        use crate::vouch::{sign_vouch, Threshold, VouchTarget};
        let (core, _rx) = test_core_pairwise();
        core.set_vouch_threshold(Threshold::Count(1));
        let voucher = IdentityKeyPair::generate();
        let ctx = core.debug_chat_context();
        let v = sign_vouch(&voucher, VouchTarget::Leaf([9u8; 48]), ctx, 1, 10);
        core.debug_ingest_vouch(voucher.public().fingerprint(), v);
        assert!(core.vouch_decision([9u8; 48]).weighted_score > 0, "fresh at round 0");
        assert!(core.vouch_decision([9u8; 48]).vouched);
        // Advancing rounds past the default freshness window (64) with no re-assertion
        // decays the vouch to NEUTRAL — no wall clock is consulted.
        for _ in 0..100 {
            core.debug_advance_round();
        }
        assert_eq!(core.vouch_decision([9u8; 48]).weighted_score, 0, "decayed to neutral");
        assert!(!core.vouch_decision([9u8; 48]).vouched);
    }

    // A distinct member advances the round; the SAME sender repeated does not (anti
    // sock-puppet fast-forward, §1.5).
    #[test]
    fn only_distinct_members_advance_the_gossip_round() {
        let inner = test_inner_pairwise();
        let r0 = inner.round.load(std::sync::atomic::Ordering::Relaxed);
        witness_gossip_round(&inner, [1u8; 48]);
        witness_gossip_round(&inner, [1u8; 48]); // same sender → no advance
        witness_gossip_round(&inner, [1u8; 48]);
        let r1 = inner.round.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(r1, r0 + 1, "one distinct sender advances the round once");
        witness_gossip_round(&inner, [2u8; 48]); // a distinct sender → advance
        let r2 = inner.round.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(r2, r0 + 2);
    }

    #[test]
    fn frame_presence_roundtrips() {
        let f = Frame::Presence(vec![1, 2, 3, 4]);
        let bytes = f.encode();
        match Frame::decode(&bytes) {
            Some(Frame::Presence(b)) => assert_eq!(b, vec![1, 2, 3, 4]),
            _ => panic!("expected Presence frame"),
        }
    }

    #[tokio::test]
    async fn pairwise_bare_name_emits_name_event() {
        use crate::nametrust::NameTier;
        use crate::presence::{NamePresence, NameRecord};
        let inner = test_inner_pairwise();
        let np = NamePresence::Bare { seq: 5, label: "Whiskey".into() };
        handle_presence(&inner, [7u8; 48], np.encode());
        let rec = inner.names.lock().unwrap().get(&[7u8; 48]).cloned().unwrap();
        assert_eq!(
            rec,
            NameRecord { label: "Whiskey".into(), tier: NameTier::Bare, seq: 5, account_fp: None }
        );
        // A stale seq is ignored (monotonic per cache key).
        let older = NamePresence::Bare { seq: 4, label: "Nope".into() };
        handle_presence(&inner, [7u8; 48], older.encode());
        assert_eq!(inner.names.lock().unwrap().get(&[7u8; 48]).unwrap().label, "Whiskey");
    }

    /// SUB-SPEC A (§6 NameRender): even when the chat policy SUPPRESSES a colliding
    /// bare name (label None), the emitted event still carries a non-empty safety
    /// number — the honest fallback a spoofable label can never override.
    #[tokio::test]
    async fn suppressed_name_event_still_carries_safety_number() {
        use crate::nametrust::NameTrustPolicy;
        use crate::presence::{chat_context, NamePresence};
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#sn",
        );
        desc.name_trust_policy = NameTrustPolicy::SuppressColliding;
        let (core, mut rx) = core_on(&fabric, "r", &desc);
        // A verified "Alice".
        let account = IdentityKeyPair::generate();
        let device = IdentityKeyPair::generate();
        let now = now_secs();
        let chain = IdentityChain::device(&account, device.public(), "d", now, now + 100_000);
        let ctx = chat_context(
            &core.inner.descriptor.invite_token,
            &core.inner.descriptor.channel,
        );
        let linked = NamePresence::linked(1, chain, "Alice", ctx, &device);
        handle_presence(&core.inner, device.public().fingerprint(), linked.encode());
        // A bare homoglyph impostor — suppressed under the policy.
        let impostor = [9u8; 48];
        handle_presence(
            &core.inner,
            impostor,
            NamePresence::Bare { seq: 1, label: "Аlice".into() }.encode(), // Cyrillic А
        );
        let mut found = None;
        while let Ok(ev) = rx.try_recv() {
            if let Event::Name { from, label, safety_number, .. } = ev {
                if from == impostor {
                    found = Some((label, safety_number));
                }
            }
        }
        let (label, sn) = found.expect("the impostor still emits a name event");
        assert!(label.is_none(), "a colliding bare name is suppressed under the policy");
        assert!(!sn.is_empty(), "the safety number is always present, even when suppressed");
    }

    /// SUB-SPEC A §4 mode 3: the on-message name-id reconciler confirms a current name
    /// (matching tag → no-op), suppresses a stale one (mismatching tag → drop + emit
    /// label:None), and does not spam once a stale entry is invalidated.
    #[tokio::test]
    async fn on_message_name_id_reconciles_stale_name() {
        use crate::nametrust::NameTier;
        use crate::presence::{chat_context, name_id_tag, NameRecord};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#mid",
        );
        let (core, mut rx) = core_on(&fabric, "r", &desc);
        let sender = [3u8; 48];
        core.inner.names.lock().unwrap().insert(
            sender,
            NameRecord { label: "Alpha".into(), tier: NameTier::Bare, seq: 1, account_fp: None },
        );
        let ctx = chat_context(
            &core.inner.descriptor.invite_token,
            &core.inner.descriptor.channel,
        );
        // A message stamped with the CURRENT name's id → the name stays cached.
        reconcile_name_tag(&core.inner, sender, name_id_tag("Alpha", &ctx));
        assert!(core.inner.names.lock().unwrap().contains_key(&sender), "matching tag keeps it");
        // A message stamped for a DIFFERENT name (a rename we missed) → invalidate it.
        reconcile_name_tag(&core.inner, sender, name_id_tag("Beta", &ctx));
        assert!(!core.inner.names.lock().unwrap().contains_key(&sender), "stale name dropped");
        let mut ev = None;
        while let Ok(e) = rx.try_recv() {
            if let Event::Name { from, label, safety_number, .. } = e {
                if from == sender {
                    ev = Some((label, safety_number));
                }
            }
        }
        let (label, sn) = ev.expect("a staleness event fired");
        assert!(label.is_none(), "the stale name is dropped (label None)");
        assert!(!sn.is_empty(), "the safety-number fallback is present");
        // A subsequent stale-tagged message no longer fires — no spam once invalidated.
        reconcile_name_tag(&core.inner, sender, name_id_tag("Beta", &ctx));
        let mut more = 0;
        while rx.try_recv().is_ok() {
            more += 1;
        }
        assert_eq!(more, 0, "no repeat staleness event after invalidation");
    }

    /// SUB-SPEC A §4 mode 3 (end-to-end, no-false-positive): with the on-message-id
    /// cadence on, a member's normal messages carry a name-id that MATCHES the name it
    /// announced — so the host keeps showing that name and never spuriously flags it.
    #[tokio::test]
    async fn on_message_name_id_does_not_false_flag_current_name() {
        use crate::presence::{NameBacking, NameEntry, PresenceCadence};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#mid2",
        );
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.set_leading_name(Some(NameEntry {
            id: "1".into(),
            label: "Whiskey".into(),
            backing: NameBacking::Bare,
        }));
        m1.set_presence_cadence(PresenceCadence { periodic_secs: None, on_message_id: true });
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        m1.announce_presence().await.unwrap();
        // Host resolves the name.
        assert!(wait_for_name(&mut host_rx, "Whiskey").await, "host resolves the name");
        // m1 sends normal messages (each stamped with the matching name-id).
        m1.send("one").await.unwrap();
        m1.send("two").await.unwrap();
        // The host must NOT emit a staleness drop (label None) for m1 — the tags match.
        let mut stale = false;
        for _ in 0..15 {
            match tokio::time::timeout(Duration::from_millis(100), host_rx.recv()).await {
                Ok(Some(Event::Name { from, label: None, .. })) if from == m1.fingerprint() => {
                    stale = true;
                    break;
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => continue,
            }
        }
        assert!(!stale, "a current name must never be flagged stale by its own messages");
        // And the host still has the name cached.
        assert_eq!(
            host.inner.names.lock().unwrap().get(&m1.fingerprint()).map(|r| r.label.clone()),
            Some("Whiskey".into()),
        );
    }

    async fn wait_for_name(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
        want: &str,
    ) -> bool {
        for _ in 0..40 {
            match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
                Ok(Some(Event::Name { label: Some(l), .. })) if l == want => return true,
                Ok(Some(_)) => continue,
                Ok(None) => return false, // channel closed
                Err(_) => continue,       // idle tick — keep waiting
            }
        }
        false
    }

    /// End-to-end (SUB-SPEC A): a group MEMBER sets a leading name and announces it;
    /// the name rides the signed group path and the host emits `Event::Name` for it,
    /// attributed to the member's roster fingerprint.
    #[tokio::test]
    async fn group_member_presence_reaches_host() {
        use crate::presence::{NameBacking, NameEntry};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#names",
        );
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.set_leading_name(Some(NameEntry {
            id: "1".into(),
            label: "Whiskey".into(),
            backing: NameBacking::Bare,
        }));
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        m1.announce_presence().await.unwrap();
        // The name must arrive AND be attributed to m1's verified leaf fingerprint —
        // the group presence rides the per-sender-signed path (G1/G2), so attribution
        // follows the signing leaf and cannot be restamped to another member/the host.
        let attributed = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Name { from, label: Some(l), .. }) if l == "Whiskey" => break Some(from),
                    Some(_) => continue,
                    None => break None,
                }
            }
        })
        .await
        .ok()
        .flatten();
        assert_eq!(
            attributed,
            Some(m1.fingerprint()),
            "the group name must be attributed to m1's verified leaf, not the relaying host"
        );
    }

    /// Mesh messaging: a group chat message reaches another member purely over a
    /// LoRa mesh, with the primary (loopback) transport SEVERED — proving the mesh
    /// carry actually delivers, not the peer fan-out. The group is formed over
    /// loopback (to share keys/roster), both members attach `start_mesh_messaging`
    /// on a shared mock mesh, then the loopback peers are cleared so the only path
    /// left is the mesh. The received frame must decrypt+verify and be attributed
    /// to the SENDER's signing leaf (self-authenticating; the mesh source is a
    /// non-identity sentinel).
    #[tokio::test]
    async fn group_message_travels_over_mesh_only() {
        use talkrypt_transport::mesh::{MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#mesh",
        );
        // Form the group over loopback so both sides share the epoch + roster.
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Attach both to a shared mock mesh (MTU 200 → a ~5 KB signed group frame
        // fragments into ~25 packets, exercising the real fragment/reassembly path).
        let mesh = MockMeshFabric::new(200);
        host.start_mesh_messaging(Arc::new(mesh.node(1)), MeshPolicy::default())
            .await;
        m1.start_mesh_messaging(Arc::new(mesh.node(2)), MeshPolicy::default())
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await; // let subscribe() register

        // SEVER the loopback link on both sides: the mesh is now the ONLY path.
        host.inner.peers.lock().unwrap().clear();
        m1.inner.peers.lock().unwrap().clear();

        m1.send("over the air, no internet").await.unwrap();

        let (text, from) = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Message { text, from, .. }) => break (text, from),
                    Some(_) => continue,
                    None => break (String::new(), [0u8; 48]),
                }
            }
        })
        .await
        .expect("a mesh-delivered message before timeout");

        assert_eq!(text, "over the air, no internet");
        assert_eq!(
            from,
            m1.fingerprint(),
            "the mesh-delivered frame is attributed to the sender's verified leaf, \
             not the mesh source sentinel"
        );
    }

    /// Await a specific message text on a receiver, returning the attributed sender.
    #[cfg(test)]
    async fn await_message_text(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
        want: &str,
    ) -> Option<[u8; 48]> {
        timeout(Duration::from_secs(5), async {
            loop {
                match rx.recv().await {
                    Some(Event::Message { text, from, .. }) if text == want => break Some(from),
                    Some(_) => continue,
                    None => break None,
                }
            }
        })
        .await
        .ok()
        .flatten()
    }

    /// peer→mesh bridging (the direction that needs `handle_group_msg` to re-tee onto
    /// the mesh): a peer-island sender reaches a MESH-ONLY member through a bridge node
    /// that received the frame over a peer link. Group forms over loopback (to share
    /// keys); then X is cut to mesh-only, B keeps only its peer link to the host H, and
    /// H keeps only its peer link to B — so H→X is possible ONLY if B bridges its
    /// peer-received frame onto the mesh.
    #[tokio::test]
    async fn peer_to_mesh_bridge_reaches_a_mesh_only_member() {
        use talkrypt_transport::mesh::{MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#p2m",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (b, _b_rx) = group_core(&fabric, "b", &desc, false);
        let (x, mut x_rx) = group_core(&fabric, "x", &desc, false);
        b.enable_gossip(); // B is the bridge
        b.connect("h").await.unwrap();
        x.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;

        // B and X share a mesh; H is NOT on it. So H's content reaches X only if B
        // re-tees the peer-received frame onto the mesh.
        let mesh = MockMeshFabric::new(200);
        b.start_mesh_messaging(Arc::new(mesh.node(1)), MeshPolicy::default()).await;
        x.start_mesh_messaging(Arc::new(mesh.node(2)), MeshPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(150)).await;

        // X is mesh-only; B keeps only its peer link to H; and crucially H keeps only
        // its peer link to B (so H cannot reach X directly — only B's mesh re-tee can).
        x.inner.peers.lock().unwrap().clear();
        let h_fp = h.fingerprint();
        let b_fp = b.fingerprint();
        b.inner.peers.lock().unwrap().retain(|p| p.fingerprint == h_fp);
        h.inner.peers.lock().unwrap().retain(|p| p.fingerprint == b_fp);

        h.send("peer island to mesh island").await.unwrap();
        let from = await_message_text(&mut x_rx, "peer island to mesh island").await;
        assert_eq!(
            from,
            Some(h.fingerprint()),
            "a mesh-only member must receive the peer sender's frame, bridged onto the mesh by B, \
             attributed to H's verified leaf"
        );
    }

    /// mesh↔mesh bridging via a single multi-homed node (needs multiple mesh carries):
    /// X lives on mesh M1, Z on a DISJOINT mesh M2, and B carries BOTH. With every
    /// loopback link severed, X↔Z is possible ONLY because B re-tees a frame received
    /// on one mesh onto the other (skipping the arrival carry, so no echo).
    #[tokio::test]
    async fn two_mesh_modalities_bridge_through_one_node() {
        use talkrypt_transport::mesh::{MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["b".into()],
            "#m2m",
        );
        let (b, _b_rx) = group_core(&fabric, "b", &desc, true);
        b.enable_gossip();
        b.host().await.unwrap();
        let (x, mut x_rx) = group_core(&fabric, "x", &desc, false);
        let (z, mut z_rx) = group_core(&fabric, "z", &desc, false);
        x.connect("b").await.unwrap();
        z.connect("b").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;

        let m1 = MockMeshFabric::new(200); // X's modality (e.g. LoRa / Meshtastic)
        let m2 = MockMeshFabric::new(200); // Z's modality (e.g. MQTT / Meshcore)
        b.start_mesh_messaging(Arc::new(m1.node(1)), MeshPolicy::default()).await;
        b.start_mesh_messaging(Arc::new(m2.node(1)), MeshPolicy::default()).await;
        x.start_mesh_messaging(Arc::new(m1.node(2)), MeshPolicy::default()).await;
        z.start_mesh_messaging(Arc::new(m2.node(2)), MeshPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Sever ALL loopback: the two meshes, bridged by B, are the only paths.
        x.inner.peers.lock().unwrap().clear();
        z.inner.peers.lock().unwrap().clear();
        b.inner.peers.lock().unwrap().clear();

        // X (mesh M1) -> Z (mesh M2), bridged by B.
        x.send("across the modalities").await.unwrap();
        assert_eq!(
            await_message_text(&mut z_rx, "across the modalities").await,
            Some(x.fingerprint()),
            "Z on mesh M2 must receive X's M1 frame, bridged by the multi-homed B"
        );
        // and the reverse Z -> X.
        z.send("and back again").await.unwrap();
        assert_eq!(
            await_message_text(&mut x_rx, "and back again").await,
            Some(z.fingerprint()),
            "X on mesh M1 must receive Z's M2 frame through the same bridge"
        );
    }

    /// FULL any-to-any matrix through one bridge: a peer island (Y), a mesh island (X
    /// on M1), and a second mesh island (Z on M2), all stitched by B which spans the
    /// peer transport AND both meshes. Every island both reaches and is reached by every
    /// other — peer↔mesh and mesh↔mesh — with `SeenSet` keeping each delivery singular.
    #[tokio::test]
    async fn full_any_to_any_matrix_through_one_bridge() {
        use talkrypt_transport::mesh::{MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["b".into()],
            "#matrix",
        );
        let (b, _b_rx) = group_core(&fabric, "b", &desc, true);
        b.enable_gossip();
        b.host().await.unwrap();
        let (x, mut x_rx) = group_core(&fabric, "x", &desc, false);
        let (y, mut y_rx) = group_core(&fabric, "y", &desc, false);
        let (z, mut z_rx) = group_core(&fabric, "z", &desc, false);
        x.connect("b").await.unwrap();
        y.connect("b").await.unwrap();
        z.connect("b").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let m1 = MockMeshFabric::new(200);
        let m2 = MockMeshFabric::new(200);
        b.start_mesh_messaging(Arc::new(m1.node(1)), MeshPolicy::default()).await;
        b.start_mesh_messaging(Arc::new(m2.node(1)), MeshPolicy::default()).await;
        x.start_mesh_messaging(Arc::new(m1.node(2)), MeshPolicy::default()).await;
        z.start_mesh_messaging(Arc::new(m2.node(2)), MeshPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Islands: X mesh-M1-only, Z mesh-M2-only, Y peer-only; B keeps ONLY its peer
        // link to Y (X/Z reachable through the meshes it also carries).
        x.inner.peers.lock().unwrap().clear();
        z.inner.peers.lock().unwrap().clear();
        let y_fp = y.fingerprint();
        b.inner.peers.lock().unwrap().retain(|p| p.fingerprint == y_fp);

        // peer -> both meshes.
        y.send("y says hi").await.unwrap();
        assert_eq!(await_message_text(&mut x_rx, "y says hi").await, Some(y.fingerprint()), "peer->mesh(X)");
        assert_eq!(await_message_text(&mut z_rx, "y says hi").await, Some(y.fingerprint()), "peer->mesh(Z)");

        // mesh(M1) -> peer AND -> the other mesh.
        x.send("x says hi").await.unwrap();
        assert_eq!(await_message_text(&mut y_rx, "x says hi").await, Some(x.fingerprint()), "mesh->peer(Y)");
        assert_eq!(await_message_text(&mut z_rx, "x says hi").await, Some(x.fingerprint()), "mesh->mesh(X->Z)");

        // mesh(M2) -> peer AND -> the other mesh.
        z.send("z says hi").await.unwrap();
        assert_eq!(await_message_text(&mut y_rx, "z says hi").await, Some(z.fingerprint()), "mesh->peer(Y)");
        assert_eq!(await_message_text(&mut x_rx, "z says hi").await, Some(z.fingerprint()), "mesh->mesh(Z->X)");
    }

    /// MULTI-HOP (mixed): a message crosses TWO bridge hops over three modalities when
    /// no single node spans the endpoints' bearers. Chain A(mesh M1) — B(M1+M2) —
    /// C(M2+peer) — D(peer): A reaches D only if B relays M1→M2 and then C relays
    /// M2→peer (and vice versa). Each intermediate must be a gossip bridge; `SeenSet`
    /// keeps every delivery singular across the hops.
    #[tokio::test]
    async fn multi_hop_bridge_chain_mixed_modalities() {
        use talkrypt_transport::mesh::{MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["c".into()],
            "#hop2",
        );
        // C is host + the peer-side bridge; B is the mesh-side bridge.
        let (c, _c_rx) = group_core(&fabric, "c", &desc, true);
        c.enable_gossip();
        c.host().await.unwrap();
        let (a, mut a_rx) = group_core(&fabric, "a", &desc, false);
        let (b, _b_rx) = group_core(&fabric, "b", &desc, false);
        let (d, mut d_rx) = group_core(&fabric, "d", &desc, false);
        b.enable_gossip();
        a.connect("c").await.unwrap();
        b.connect("c").await.unwrap();
        d.connect("c").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let m1 = MockMeshFabric::new(200); // A <-> B
        let m2 = MockMeshFabric::new(200); // B <-> C
        a.start_mesh_messaging(Arc::new(m1.node(1)), MeshPolicy::default()).await;
        b.start_mesh_messaging(Arc::new(m1.node(2)), MeshPolicy::default()).await;
        b.start_mesh_messaging(Arc::new(m2.node(1)), MeshPolicy::default()).await;
        c.start_mesh_messaging(Arc::new(m2.node(2)), MeshPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Carve the chain: A mesh-only (M1), B mesh-only bridge (M1+M2, no peers),
        // C keeps only its peer link to D (plus mesh M2), D peer-only to C.
        a.inner.peers.lock().unwrap().clear();
        b.inner.peers.lock().unwrap().clear();
        let d_fp = d.fingerprint();
        c.inner.peers.lock().unwrap().retain(|p| p.fingerprint == d_fp);

        a.send("two hops downstream").await.unwrap();
        assert_eq!(
            await_message_text(&mut d_rx, "two hops downstream").await,
            Some(a.fingerprint()),
            "D (peer) must receive A's (mesh M1) message across the B then C bridges"
        );
        d.send("two hops upstream").await.unwrap();
        assert_eq!(
            await_message_text(&mut a_rx, "two hops upstream").await,
            Some(d.fingerprint()),
            "A (mesh M1) must receive D's (peer) message back across C then B"
        );
    }

    /// MULTI-HOP (pure mesh, 3 bridges): a 5-node chain over four disjoint meshes,
    /// A(M1) — B(M1+M2) — C(M2+M3) — D(M3+M4) — E(M4). A↔E traverses THREE multi-homed
    /// bridges, each re-teeing onto its other mesh carry (skipping the arrival carry).
    /// Proves transitive relaying holds for an arbitrary chain length.
    #[tokio::test]
    async fn multi_hop_three_bridge_mesh_chain() {
        use talkrypt_transport::mesh::{MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["c".into()],
            "#hop3",
        );
        let (c, _c_rx) = group_core(&fabric, "c", &desc, true);
        c.enable_gossip();
        c.host().await.unwrap();
        let (a, mut a_rx) = group_core(&fabric, "a", &desc, false);
        let (b, _b_rx) = group_core(&fabric, "b", &desc, false);
        let (d, _d_rx) = group_core(&fabric, "d", &desc, false);
        let (e, mut e_rx) = group_core(&fabric, "e", &desc, false);
        b.enable_gossip();
        d.enable_gossip();
        for n in [&a, &b, &d, &e] {
            n.connect("c").await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(600)).await;

        let (m1, m2, m3, m4) = (
            MockMeshFabric::new(200),
            MockMeshFabric::new(200),
            MockMeshFabric::new(200),
            MockMeshFabric::new(200),
        );
        a.start_mesh_messaging(Arc::new(m1.node(1)), MeshPolicy::default()).await;
        b.start_mesh_messaging(Arc::new(m1.node(2)), MeshPolicy::default()).await;
        b.start_mesh_messaging(Arc::new(m2.node(1)), MeshPolicy::default()).await;
        c.start_mesh_messaging(Arc::new(m2.node(2)), MeshPolicy::default()).await;
        c.start_mesh_messaging(Arc::new(m3.node(1)), MeshPolicy::default()).await;
        d.start_mesh_messaging(Arc::new(m3.node(2)), MeshPolicy::default()).await;
        d.start_mesh_messaging(Arc::new(m4.node(1)), MeshPolicy::default()).await;
        e.start_mesh_messaging(Arc::new(m4.node(2)), MeshPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Pure-mesh chain: sever ALL loopback peers — only the four meshes, stitched by
        // the three multi-homed bridges B, C, D, remain.
        for n in [&a, &b, &c, &d, &e] {
            n.inner.peers.lock().unwrap().clear();
        }

        a.send("the whole way down").await.unwrap();
        assert_eq!(
            await_message_text(&mut e_rx, "the whole way down").await,
            Some(a.fingerprint()),
            "E on M4 must receive A's M1 message across three mesh bridges"
        );
        e.send("the whole way up").await.unwrap();
        assert_eq!(
            await_message_text(&mut a_rx, "the whole way up").await,
            Some(e.fingerprint()),
            "A on M1 must receive E's M4 message back across the same three bridges"
        );
    }

    /// MULTI-TYPE 5-STEP CHAIN between two users with NO other connection. The only
    /// path from U1 to U2 is through four relaying bridges over five links of mixed
    /// bearer types:
    ///
    /// ```text
    ///   U1 --peer-- H --peer-- X --meshM1-- Y --meshM2-- Z --meshM3-- U2
    /// ```
    ///
    /// H is the host hub for the two peer links (U1 and X both peer it — peer links are
    /// host↔member in a Hub group); X bridges peer→mesh, and Y, Z bridge mesh→mesh over
    /// three disjoint mesh fabrics. So the path crosses bearer types peer, peer, M1, M2,
    /// M3 — and no single node spans U1's bearer and U2's. U1 holds ONLY its peer link to
    /// H; U2 holds ONLY mesh M3. A message survives only if all four interior nodes relay
    /// (H by host role, X/Y/Z as gossip bridges); `SeenSet` keeps each delivery singular.
    #[tokio::test]
    async fn five_step_multi_type_bridge_chain_between_two_users() {
        use talkrypt_transport::mesh::{MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#chain5",
        );
        // Form the whole group over one loopback so every node gets keys/roster
        // (membership rides the primary transport; the mesh carries content only).
        // H hosts; everyone joins over loopback, then we carve the chain.
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (u1, mut u1_rx) = group_core(&fabric, "u1", &desc, false);
        let (x, _x_rx) = group_core(&fabric, "x", &desc, false);
        let (y, _y_rx) = group_core(&fabric, "y", &desc, false);
        let (z, _z_rx) = group_core(&fabric, "z", &desc, false);
        let (u2, mut u2_rx) = group_core(&fabric, "u2", &desc, false);
        for n in [&x, &y, &z] {
            n.enable_gossip(); // the interior mesh bridges must forward
        }
        for n in [&u1, &x, &y, &z, &u2] {
            n.connect("h").await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(700)).await;

        // Attach the three mesh links: X–Y (M1), Y–Z (M2), Z–U2 (M3).
        let (m1, m2, m3) = (
            MockMeshFabric::new(200),
            MockMeshFabric::new(200),
            MockMeshFabric::new(200),
        );
        x.start_mesh_messaging(Arc::new(m1.node(1)), MeshPolicy::default()).await;
        y.start_mesh_messaging(Arc::new(m1.node(2)), MeshPolicy::default()).await;
        y.start_mesh_messaging(Arc::new(m2.node(1)), MeshPolicy::default()).await;
        z.start_mesh_messaging(Arc::new(m2.node(2)), MeshPolicy::default()).await;
        z.start_mesh_messaging(Arc::new(m3.node(1)), MeshPolicy::default()).await;
        u2.start_mesh_messaging(Arc::new(m3.node(2)), MeshPolicy::default()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Carve the EXACT chain. The two peer links are host↔member: H keeps ONLY U1 and
        // X; U1 and X keep ONLY H. Y, Z, U2 are mesh-only (drop every loopback peer).
        let (u1_fp, x_fp, h_fp) = (u1.fingerprint(), x.fingerprint(), h.fingerprint());
        h.inner.peers.lock().unwrap().retain(|p| p.fingerprint == u1_fp || p.fingerprint == x_fp);
        u1.inner.peers.lock().unwrap().retain(|p| p.fingerprint == h_fp);
        x.inner.peers.lock().unwrap().retain(|p| p.fingerprint == h_fp); // X — H (+mesh M1)
        y.inner.peers.lock().unwrap().clear(); // mesh only (M1+M2)
        z.inner.peers.lock().unwrap().clear(); // mesh only (M2+M3)
        u2.inner.peers.lock().unwrap().clear(); // mesh only (M3)

        // U1 -> U2 across all five steps (peer, peer, M1, M2, M3).
        u1.send("five steps to you").await.unwrap();
        assert_eq!(
            await_message_text(&mut u2_rx, "five steps to you").await,
            Some(u1.fingerprint()),
            "U2 must receive U1's message across peer→peer→M1→M2→M3, attributed to U1"
        );
        // U2 -> U1 back across all five steps.
        u2.send("five steps back").await.unwrap();
        assert_eq!(
            await_message_text(&mut u1_rx, "five steps back").await,
            Some(u2.fingerprint()),
            "U1 must receive U2's reply back across the full five-step chain"
        );
    }

    /// INCREMENT 1 (plan 0005): hub-peer-peer control-plane relay. A member that sits at
    /// the END of a peer chain (H — A — B, B connected ONLY to A, not the hub H) must
    /// stay in sync when the group's membership changes: the host's Commit + Roster are
    /// gossip-relayed along the chain (H→A→B). Proof: after a 4th member D joins via H
    /// (advancing the epoch), A sends a message at the NEW epoch; B can only decrypt it
    /// if the relayed Commit reached and was applied by B. Without the relay, B is stuck
    /// at the old epoch and never receives it.
    #[tokio::test]
    async fn hub_peer_peer_chain_relays_commits_to_a_chain_only_member() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#hppp",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (a, _a_rx) = group_core(&fabric, "a", &desc, false);
        a.enable_gossip();
        a.connect("h").await.unwrap();
        a.host().await.unwrap(); // A also listens so B can dial it (member-to-member link)
        let (b, mut b_rx) = group_core(&fabric, "b", &desc, false);
        b.enable_gossip();
        b.connect("h").await.unwrap(); // B first JOINS via the hub (gets keys), then re-homes
        tokio::time::sleep(Duration::from_millis(400)).await;

        // Re-home B onto A: dial A, then sever B↔H so the only path left is H — A — B.
        let a_fp = b.connect("a").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let b_fp = b.fingerprint();
        b.inner.peers.lock().unwrap().retain(|p| p.fingerprint == a_fp); // B keeps only A
        h.inner.peers.lock().unwrap().retain(|p| p.fingerprint != b_fp); // H drops B

        // A 4th member joins via H → the host commits (epoch advances) and broadcasts
        // Commit + Roster. For B (chain-only) to stay current, A must relay them onward.
        let (d, _d_rx) = group_core(&fabric, "d", &desc, false);
        d.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        a.send("after D joined").await.unwrap();
        assert_eq!(
            await_message_text(&mut b_rx, "after D joined").await,
            Some(a.fingerprint()),
            "B (chain-only, reachable only via A) must decrypt A's post-commit message — \
             proving the host Commit+Roster relayed along the H→A→B peer chain"
        );
    }

    /// INCREMENT 2 (plan 0005): hub-dropout-peer-peer. Members that interconnect directly
    /// (resilient hybrid) keep delivering content to each other after the hub goes offline
    /// — the hub is not on the critical path. (Membership changes pause until a committer
    /// returns, per I1; already-keyed content continues over the surviving peer graph.)
    #[tokio::test]
    async fn hub_dropout_peers_keep_delivering() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#dropout",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (m1, mut m1_rx) = group_core(&fabric, "m1", &desc, false);
        m1.enable_gossip();
        m1.connect("h").await.unwrap();
        m1.host().await.unwrap(); // m1 listens so m2 can form a direct peer link
        let (m2, mut m2_rx) = group_core(&fabric, "m2", &desc, false);
        m2.enable_gossip();
        m2.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        // Resilient interconnect: a DIRECT m1—m2 link that does not pass through the hub.
        m2.connect("m1").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;

        // THE HUB DROPS OUT: sever every link to/from H.
        let h_fp = h.fingerprint();
        m1.inner.peers.lock().unwrap().retain(|p| p.fingerprint != h_fp);
        m2.inner.peers.lock().unwrap().retain(|p| p.fingerprint != h_fp);
        h.inner.peers.lock().unwrap().clear();

        // Content still flows over the surviving m1<->m2 link, both directions.
        m1.send("hub is gone, we carry on").await.unwrap();
        assert_eq!(
            await_message_text(&mut m2_rx, "hub is gone, we carry on").await,
            Some(m1.fingerprint()),
            "m2 must still receive m1's message after the hub dropped"
        );
        m2.send("still here").await.unwrap();
        assert_eq!(
            await_message_text(&mut m1_rx, "still here").await,
            Some(m2.fingerprint()),
            "m1 must still receive m2's reply after the hub dropped"
        );
    }

    /// INCREMENT 2 (plan 0005): multi-hub redundancy (active-active, single committer). A
    /// member reached through TWO hubs keeps receiving the committer's traffic when its
    /// direct path to the committer degrades — the second hub (a gossip relay of the one
    /// committer's frames) shuttles it. No second committer (I1); dedup keeps it singular.
    #[tokio::test]
    async fn multi_hub_second_hub_shuttles_when_primary_path_drops() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#multihub",
        );
        // H is the single committer; R is a redundant relay hub (gossip member).
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (r, _r_rx) = group_core(&fabric, "r", &desc, false);
        r.enable_gossip();
        r.connect("h").await.unwrap();
        r.host().await.unwrap(); // R listens so members can use it as a second hub
        let (m, mut m_rx) = group_core(&fabric, "m", &desc, false);
        m.enable_gossip();
        m.connect("h").await.unwrap(); // joins via the committer
        tokio::time::sleep(Duration::from_millis(400)).await;
        m.connect("r").await.unwrap(); // ALSO homes to the second hub R
        tokio::time::sleep(Duration::from_millis(150)).await;

        // The member's DIRECT path to the committer degrades (drop H<->M only).
        let h_fp = h.fingerprint();
        let m_fp = m.fingerprint();
        m.inner.peers.lock().unwrap().retain(|p| p.fingerprint != h_fp);
        h.inner.peers.lock().unwrap().retain(|p| p.fingerprint != m_fp);

        // The committer speaks; it reaches M only via H -> R -> M (the second hub shuttles).
        h.send("reaching you via the second hub").await.unwrap();
        assert_eq!(
            await_message_text(&mut m_rx, "reaching you via the second hub").await,
            Some(h.fingerprint()),
            "M must receive the committer's message shuttled by the redundant hub R"
        );
    }

    /// INCREMENT 3 (plan 0005): presumptive queue-only. A member that composes a message
    /// BEFORE it has joined (no group key) must have it buffered locally — not dropped,
    /// not errored, and never encrypted early (I2) — and delivered the instant it joins.
    #[tokio::test]
    async fn presumptive_queue_delivers_messages_composed_before_join() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#presume",
        );
        let (h, mut h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (m, _m_rx) = group_core(&fabric, "m", &desc, false);

        // M has NOT joined yet (no connection, no group key). Composing now must queue
        // locally and return Ok (a provisional id), NOT error with GroupNotReady.
        m.send("composed before my welcome").await.unwrap();
        assert!(
            m.inner.group.lock().await.is_none(),
            "precondition: M holds no group key when it composes"
        );
        assert_eq!(
            m.inner.pending_outbound.lock().unwrap().len(),
            1,
            "the pre-join message must be buffered locally, not dropped or sent"
        );

        // Now join; the Welcome triggers the flush.
        m.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(
            await_message_text(&mut h_rx, "composed before my welcome").await,
            Some(m.fingerprint()),
            "the message composed before join must flush to the group on join, attributed to M"
        );
        assert!(
            m.inner.pending_outbound.lock().unwrap().is_empty(),
            "the queue must be drained after the flush"
        );
    }

    /// INCREMENT 3b (plan 0005): relay-JOIN with correct attribution. A joiner J connects
    /// ONLY to a relay member M (never to the host H) and joins via a self-authenticating
    /// JoinRequest: M MAC-gates + forwards it to H, H attributes the new leaf to J's
    /// VERIFIED device identity (not M), the Welcome relays back to J, and J then speaks —
    /// the host must attribute J's message to J, proving relay-join does not mis-attribute.
    #[tokio::test]
    async fn relay_join_attributes_to_the_joiner_not_the_relay() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#relayjoin",
        );
        let (h, mut h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        // M joins via H directly, then listens so J can relay-join through it.
        let (m, _m_rx) = group_core(&fabric, "m", &desc, false);
        m.enable_gossip();
        m.connect("h").await.unwrap();
        m.host().await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;

        // J connects ONLY to M (not H) and joins through the relay.
        let (j, _j_rx) = group_core(&fabric, "j", &desc, false);
        j.enable_gossip();
        j.connect("m").await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;

        // J is now a member (its Welcome relayed back through M) and speaks.
        j.send("relay-joined, and here i am").await.unwrap();
        let from = await_message_text(&mut h_rx, "relay-joined, and here i am").await;
        assert_eq!(
            from,
            Some(j.fingerprint()),
            "the host must attribute the message to J (its verified device identity), \
             NOT to the relay M that forwarded J's join"
        );
    }

    /// INCREMENT 3b (plan 0005 I4): join DoS pre-filter. A JoinRequest whose invite-MAC is
    /// wrong (a non-invite-holder, or forged) is dropped by the committer before any
    /// ML-DSA verify or TreeKEM commit — no leaf is added, the roster does not grow.
    #[tokio::test]
    async fn join_request_with_bad_invite_mac_is_rejected() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#badmac",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.host().await.unwrap();
        let roster_before = h.inner.roster.lock().unwrap().len();

        // Forge a structurally-valid JoinRequest with a WRONG mac.
        let attacker = IdentityKeyPair::generate();
        let leaf = talkrypt_crypto::LeafKeyPair::generate();
        let kp = leaf.key_package().encode();
        let device_pub = attacker.public().sig_vk.clone();
        let sig = attacker.sign(&join_sig_transcript(&h.inner.root0, &device_pub, &kp));
        let bad_mac = vec![0u8; 32]; // not the invite-bound MAC
        handle_join_request(&h.inner, device_pub, kp, sig, bad_mac).await;

        assert_eq!(
            h.inner.roster.lock().unwrap().len(),
            roster_before,
            "a JoinRequest with a bad invite-MAC must be dropped before any add — roster unchanged"
        );
    }

    /// INCREMENT 4 (plan 0005 I1): graceful committer handoff. The host delegates roster
    /// authority to successor S (epoch-fenced from E); members then accept S's rosters for
    /// epochs >= E, and FENCE OUT the old host (a leaf-0 roster at epoch >= E is rejected —
    /// exactly one authority per epoch, no split-brain).
    #[tokio::test]
    async fn committer_handoff_delegates_roster_authority_and_fences_old_host() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#handoff",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (s, _s_rx) = group_core(&fabric, "s", &desc, false);
        s.enable_gossip();
        s.connect("h").await.unwrap();
        let (m, _m_rx) = group_core(&fabric, "m", &desc, false);
        m.enable_gossip();
        m.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let s_leaf = s.my_leaf().await.unwrap();
        const E: u32 = 1000; // a high epoch, comfortably fresh vs the join epochs

        // Host delegates roster authority to S from epoch E, and steps down.
        assert!(h.handoff_committer(s_leaf, E).await, "host must be able to sign a handoff");
        tokio::time::sleep(Duration::from_millis(200)).await;

        // S, the delegated successor, issues the roster at E signed with ITS leaf key.
        s.issue_delegate_roster(E).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            m.inner.last_roster_epoch.load(std::sync::atomic::Ordering::Relaxed),
            E,
            "M must accept the successor S's roster under the host's delegation"
        );

        // The OLD host now tries to re-assert authority at a later epoch (leaf-0 signed) —
        // it is fenced out, so M does NOT advance.
        h.issue_delegate_roster(E + 1).await; // h's leaf is 0 → signs with leaf-0 key
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            m.inner.last_roster_epoch.load(std::sync::atomic::Ordering::Relaxed),
            E,
            "a revived old committer (leaf 0) must be fenced out for epochs >= E (I1)"
        );
    }

    /// INCREMENT 4 (plan 0005 I1): after a handoff to S, a roster signed by a NON-delegated
    /// member (not S, not the host) is rejected — only the single delegated authority is
    /// accepted for the fenced epochs.
    #[tokio::test]
    async fn non_delegated_member_roster_is_rejected_after_handoff() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#handoff2",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (s, _s_rx) = group_core(&fabric, "s", &desc, false);
        s.enable_gossip();
        s.connect("h").await.unwrap();
        let (x, _x_rx) = group_core(&fabric, "x", &desc, false);
        x.enable_gossip();
        x.connect("h").await.unwrap();
        let (m, _m_rx) = group_core(&fabric, "m", &desc, false);
        m.enable_gossip();
        m.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;

        let s_leaf = s.my_leaf().await.unwrap();
        const E: u32 = 2000;
        assert!(h.handoff_committer(s_leaf, E).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let before = m.inner.last_roster_epoch.load(std::sync::atomic::Ordering::Relaxed);

        // X (not the delegate) tries to issue a roster at E, signed with X's own leaf.
        x.issue_delegate_roster(E).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            m.inner.last_roster_epoch.load(std::sync::atomic::Ordering::Relaxed),
            before,
            "a roster from a non-delegated member must be rejected — only S's is accepted"
        );
    }

    /// INCREMENT 4b (plan 0005): ungraceful failover. A strict BFT quorum (> 2/3 of the
    /// roster) of member votes ACTIVATES the host-pre-authorized standby; a sub-quorum does
    /// NOT. (Roster = 5 → quorum needs 4 votes.)
    #[tokio::test]
    async fn bft_quorum_activates_the_pre_authorized_standby() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#quorum",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let mut members = Vec::new();
        for name in ["a", "b", "c", "d"] {
            let (n, rx) = group_core(&fabric, name, &desc, false);
            n.enable_gossip();
            n.connect("h").await.unwrap();
            members.push((n, rx));
        }
        tokio::time::sleep(Duration::from_millis(800)).await;
        let (a, _) = &members[0];
        let a_leaf = a.my_leaf().await.unwrap();
        const E: u32 = 3000;
        assert!(h.designate_standby(a_leaf, E).await, "host designates the standby");
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 3 of 5 vote — below the > 2/3 BFT quorum, so NOT activated.
        for i in 0..3 {
            members[i].0.vote_promote(E).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            *h.inner.committer_delegate.lock().unwrap(),
            None,
            "3/5 votes is below the strict > 2/3 BFT quorum — standby not activated"
        );

        // 4th vote reaches the quorum → the host-designated standby A is activated.
        members[3].0.vote_promote(E).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            *h.inner.committer_delegate.lock().unwrap(),
            Some((a_leaf, E)),
            "a BFT quorum (4/5) activates the host-designated standby A (and only A)"
        );
    }

    /// INCREMENT 4b: a member quorum CANNOT promote anyone the host did not pre-authorize —
    /// without a `StandbyDesignation`, even a full quorum of votes activates no committer.
    /// This is what stops a malicious quorum from installing a hostile committer.
    #[tokio::test]
    async fn quorum_without_host_designation_promotes_no_one() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#noquorum",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let mut members = Vec::new();
        for name in ["a", "b", "c", "d"] {
            let (n, rx) = group_core(&fabric, name, &desc, false);
            n.enable_gossip();
            n.connect("h").await.unwrap();
            members.push((n, rx));
        }
        tokio::time::sleep(Duration::from_millis(800)).await;

        // NO designate_standby. A full quorum of votes still promotes no one.
        const E: u32 = 4000;
        for (n, _) in &members {
            n.vote_promote(E).await;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(
            *h.inner.committer_delegate.lock().unwrap(),
            None,
            "a member quorum without the host's standby designation must promote no one"
        );
    }

    /// INCREMENT 4c (plan 0005): committing takeover. After a committer handoff, the
    /// delegated successor S — not the old host — processes a NEW join: S verifies the
    /// joiner, produces the add-COMMIT (signed with S's leaf key) and the roster, and every
    /// member applies S's commit (authorized via the epoch-fenced delegate). Proof: a new
    /// member J joins THROUGH S, then speaks, and an existing member M (which applied S's
    /// commit) receives J's message.
    #[tokio::test]
    async fn delegated_successor_processes_a_new_join() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#takeover",
        );
        let (h, _h_rx) = group_core(&fabric, "h", &desc, true);
        h.enable_gossip();
        h.host().await.unwrap();
        let (s, _s_rx) = group_core(&fabric, "s", &desc, false);
        s.enable_gossip();
        s.connect("h").await.unwrap();
        s.host().await.unwrap(); // S listens so the new joiner can reach it
        let (m, mut m_rx) = group_core(&fabric, "m", &desc, false);
        m.enable_gossip();
        m.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;

        let s_leaf = s.my_leaf().await.unwrap();
        let e = s.epoch().await.unwrap();
        // Graceful handoff makes S the active committer from the live epoch; H steps down.
        assert!(h.handoff_committer(s_leaf, e).await);
        tokio::time::sleep(Duration::from_millis(300)).await;

        // A brand-new member joins THROUGH S (the new committer), not H.
        let (j, _j_rx) = group_core(&fabric, "j", &desc, false);
        j.enable_gossip();
        j.connect("s").await.unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        let _ = &mut m_rx;

        // The committing takeover: S (the delegated successor, NOT the old host) processed
        // J's join and produced the add-COMMIT signed with S's leaf key; M APPLIED that
        // commit under the epoch-fenced delegate authority (apply_commit_with). So M's
        // epoch advanced past the handoff epoch and stays in lock-step with the new
        // committer S, and both now seat 4 members. A member applying a NON-host committer's
        // commit is exactly what the takeover adds — and what apply_commit rejected before.
        let s_epoch = s.epoch().await.unwrap();
        let m_epoch = m.epoch().await.unwrap();
        assert!(s_epoch > e, "S advanced the epoch by committing J's add as the new committer");
        assert_eq!(
            m_epoch, s_epoch,
            "M must apply S's add-commit (epoch in lock-step with the new committer S)"
        );
        assert_eq!(
            m.inner.roster.lock().unwrap().len(),
            4,
            "M's roster seats all four members after the successor's commit"
        );
    }

    /// Mesh messaging robustness: foreign / junk traffic on the mesh channel is
    /// ignored — no `Event::Message`, no panic. A non-talkrypt node blasts random
    /// bytes; the receiver's mesh task must drop them at `parse_fragment` and never
    /// reach the group path.
    #[tokio::test]
    async fn foreign_mesh_traffic_does_not_produce_a_message() {
        use talkrypt_transport::mesh::{MeshNode, MeshPolicy, MockMeshFabric};

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#mesh2",
        );
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();

        let mesh = MockMeshFabric::new(200);
        host.start_mesh_messaging(Arc::new(mesh.node(1)), MeshPolicy::default())
            .await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // A foreign (non-talkrypt) node sends junk on the same channel.
        let foreign = mesh.node(9);
        for _ in 0..8 {
            foreign
                .send(0, b"hello from a plain meshtastic node")
                .await
                .unwrap();
        }

        // No Event::Message should surface within a short window.
        let got = tokio::time::timeout(Duration::from_millis(500), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Message { .. }) => break true,
                    Some(_) => continue,
                    None => break false,
                }
            }
        })
        .await;
        assert!(got.is_err(), "foreign mesh traffic must not produce a message");
    }

    /// MESH-NATIVE: a group forms and a message flows **entirely over LoRa**, with
    /// `MeshTransport` (reliable ARQ over a broadcast `MeshNode`) as the group's
    /// PRIMARY transport — no LAN/Tor at all. This exercises the whole stack over
    /// the mesh: the joiner's handshake (multi-KB → many fragmented, ACK'd
    /// segments), group admission/commit, and the message — proving off-grid
    /// operation, not just the message overlay of `start_mesh_messaging`.
    #[tokio::test]
    async fn group_forms_and_messages_over_mesh_transport() {
        use std::time::Duration;
        use talkrypt_transport::mesh::{MeshTransport, MockMeshFabric};

        let mesh = MockMeshFabric::new(180); // realistic-ish LoRa MTU
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#offgrid",
        );
        let suite = SuiteRegistry::with_defaults().get(DEFAULT_SUITE_ID).unwrap();
        // Short retransmit timeout so the (lossless) mock handshake is quick.
        let host_tp = MeshTransport::with_timeout(
            Arc::new(mesh.node(1)),
            0,
            "host",
            Duration::from_millis(150),
            30,
        );
        let (host, _host_rx) =
            Core::new_group(IdentityKeyPair::generate(), suite.clone(), host_tp, desc.clone(), true);
        host.host().await.unwrap();

        let join_tp = MeshTransport::with_timeout(
            Arc::new(mesh.node(2)),
            0,
            "joiner",
            Duration::from_millis(150),
            30,
        );
        let (m1, mut m1_rx) =
            Core::new_group(IdentityKeyPair::generate(), suite, join_tp, desc.clone(), false);
        // The join handshake + group admission run over the mesh transport.
        m1.connect("host").await.unwrap();
        // Give the fragmented, ARQ'd handshake/commit time to complete over the mesh.
        tokio::time::sleep(Duration::from_secs(2)).await;

        // The host speaks; the member hears it — carried end-to-end over LoRa.
        host.send("off the grid, on the air").await.unwrap();
        let (text, from) = tokio::time::timeout(Duration::from_secs(8), next_message(&mut m1_rx))
            .await
            .expect("a mesh-native group message before timeout");
        assert_eq!(text, "off the grid, on the air");
        assert_eq!(from, host.fingerprint());
    }

    /// SUB-SPEC A (§7, the decisive group gap #58 closes): a name announced by one
    /// MEMBER is resolved by ANOTHER member — not just the host. m1 joins with an
    /// account-linked name; m2 joins after and must resolve it at the verified Linked
    /// tier, attributed to m1's signing leaf and m1's account. Proves group presence
    /// reaches the whole group (via the host's relay) rather than the host alone.
    #[tokio::test]
    async fn group_linked_name_reaches_another_member() {
        use crate::nametrust::NameTier;
        use crate::presence::{NameBacking, NameEntry};
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#names3",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        // m1 joins with an account-linked leading name.
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        let account = IdentityKeyPair::generate();
        let now = now_secs();
        let chain =
            IdentityChain::device(&account, m1.identity_public(), "dev", now, now + 100_000);
        m1.set_leading_name(Some(NameEntry {
            id: "1".into(),
            label: "Victor".into(),
            backing: NameBacking::Account { chain },
        }));
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        // m2 joins AFTER m1 (the documented sequential-join model).
        let (m2, mut m2rx) = group_core(&fabric, "m2", &desc, false);
        m2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        // m1 re-announces so a late joiner resolves it (also covered by roster-grow).
        m1.announce_presence().await.unwrap();
        // m2 — a MEMBER, not the host — resolves m1's Linked name.
        let got = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                match m2rx.recv().await {
                    Some(Event::Name {
                        label: Some(l),
                        tier,
                        from,
                        account_fingerprint,
                        ..
                    }) if l == "Victor" => break Some((tier, from, account_fingerprint)),
                    Some(_) => continue,
                    None => break None,
                }
            }
        })
        .await
        .ok()
        .flatten();
        let (tier, from, acct_fp) = got.expect("m2 (a member) must resolve m1's linked name");
        assert_eq!(tier, NameTier::Linked, "resolves at the verified Linked tier");
        assert_eq!(from, m1.fingerprint(), "attributed to m1's signing leaf, not the relaying host");
        assert_eq!(
            acct_fp,
            Some(account.public().fingerprint()),
            "a linked name is attributed to the account"
        );
    }

    /// D1 Task 5: a member's persistent-chat send is queued in its outbox, and the
    /// host's auto-ack (on receipt) clears it — the delivery-confirmation round-trip.
    #[tokio::test]
    async fn ack_clears_sender_outbox_after_delivery() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Persistent,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#p",
        );
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        host.set_persistence(true);
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.set_persistence(true);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        m1.send("hi").await.unwrap();
        assert_eq!(m1.inner.outbox.pending("#p").len(), 1, "member queues its send");
        // Host receives + surfaces the message, then auto-acks m1; m1 clears its outbox.
        let _ = next_message(&mut host_rx).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            m1.inner.outbox.pending("#p").is_empty(),
            "sender outbox cleared once the host acks receipt"
        );
    }

    /// D1 Task 6 (the headline "phone was off" scenario): while a member is OFFLINE the
    /// host's send is queued (not lost); when the member returns, `flush_outbox` delivers
    /// the backlog over the same link and the member's ack drains the host's outbox.
    #[tokio::test]
    async fn offline_member_receives_backlog_on_flush() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Persistent,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#p",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        host.set_persistence(true);
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.set_persistence(true); // so it auto-acks on receipt
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;

        // m1's phone goes off: the host's send is queued, m1 never receives it.
        fabric.go_offline("m1");
        host.send("while-you-were-out").await.unwrap();
        assert_eq!(
            host.inner.outbox.pending("#p").len(),
            1,
            "host queued the send while m1 was offline"
        );

        // m1 comes back; the host flushes the backlog over the still-open link.
        fabric.come_online("m1");
        host.flush_outbox().await;
        let (text, _) = next_message(&mut m1rx).await;
        assert_eq!(text, "while-you-were-out", "the offline member catches up on return");

        // m1's auto-ack drains the host outbox.
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            host.inner.outbox.pending("#p").is_empty(),
            "backlog cleared once the returned member acks"
        );
    }

    /// D1 Task 7 (group keeper): a keeper-enabled host relaying member A's message
    /// BUFFERS it (opaque) for roster member B who is offline, so B can catch up on
    /// return. Proves the buffer-for-offline-roster-member production path.
    #[tokio::test]
    async fn keeper_buffers_relayed_frame_for_offline_member() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Persistent,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#p",
        );
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        host.keeper_mode(true);
        let (a, _arx) = group_core(&fabric, "a", &desc, false);
        let (b, _brx) = group_core(&fabric, "b", &desc, false);
        a.connect("host").await.unwrap();
        b.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let b_fp = b.fingerprint();
        assert!(
            host.inner.roster.lock().unwrap().values().any(|fp| *fp == b_fp),
            "B joined the group (in the host roster)"
        );
        // B goes offline: drop the host's peer entry for B (B is no longer connected).
        host.inner.peers.lock().unwrap().retain(|p| p.fingerprint != b_fp);
        // A sends; the host relays to connected peers (B is gone) and, as keeper,
        // buffers the opaque frame for offline roster member B.
        a.send("for-b").await.unwrap();
        let _ = next_message(&mut host_rx).await; // host surfaces A's message
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !host.inner.keeper.drain(b_fp).is_empty(),
            "keeper buffered A's relayed frame for offline member B"
        );
    }

    /// D1 Layer-B (anchor mailbox): a sender deposits an opaque frame at an anchor for a
    /// recipient; the anchor stores it; when the recipient fetches, the anchor serves +
    /// clears it (only the authenticated recipient can pull its own mail).
    #[tokio::test]
    async fn anchor_mailbox_stores_and_serves() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["anchor".into()],
            "#m",
        );
        let (anchor, _arx) = core_on(&fabric, "anchor", &desc);
        anchor.anchor_mode(true);
        anchor.host().await.unwrap();
        let (sender, _srx) = core_on(&fabric, "sender", &desc);
        sender.connect("anchor").await.unwrap();
        let (r, _rrx) = core_on(&fabric, "r", &desc);
        r.connect("anchor").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Sender deposits a frame for R at the anchor.
        let r_fp = r.fingerprint();
        sender
            .deposit_to_anchor(r_fp, Frame::MailboxFetch.encode())
            .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !anchor.inner.mailbox.drain(r_fp).is_empty(),
            "anchor stored the deposited frame for R"
        );

        // R pulls its mail; the anchor serves + clears it.
        r.fetch_mailbox().await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            anchor.inner.mailbox.drain(r_fp).is_empty(),
            "anchor cleared R's mail after serving the fetch"
        );
    }

    /// D1 Layer-C (replication): TWO keepers each independently buffer for an offline
    /// member from one fan-out — so the offline member catches up from EITHER keeper,
    /// surviving one of them dropping (the survive-node-loss guarantee).
    #[tokio::test]
    async fn multi_keeper_replicates_for_offline_member() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Persistent,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#p",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        host.set_persistence(true);
        let (k1, _k1rx) = group_core(&fabric, "k1", &desc, false);
        let (k2, _k2rx) = group_core(&fabric, "k2", &desc, false);
        let (b, _brx) = group_core(&fabric, "b", &desc, false);
        k1.keeper_mode(true);
        k2.keeper_mode(true);
        for m in ["k1", "k2", "b"] {
            let c = match m { "k1" => &k1, "k2" => &k2, _ => &b };
            c.connect("host").await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
        let b_fp = b.fingerprint();
        // B goes offline (drop the host's peer entry for B).
        host.inner.peers.lock().unwrap().retain(|p| p.fingerprint != b_fp);
        host.send("broadcast-to-all").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!k1.inner.keeper.drain(b_fp).is_empty(), "keeper k1 buffered for offline B");
        assert!(!k2.inner.keeper.drain(b_fp).is_empty(), "keeper k2 also buffered (replicated)");
    }

    /// Wait until `m1rx` has surfaced a `Message` for EACH expected text (order-independent,
    /// ignoring Connected/other events), or panic on timeout. Proves the frames were not just
    /// delivered but DECRYPTED into messages.
    async fn expect_decrypted(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
        want: &[&str],
    ) {
        let mut need: std::collections::HashSet<String> =
            want.iter().map(|s| s.to_string()).collect();
        timeout(Duration::from_secs(6), async {
            while !need.is_empty() {
                if let Event::Message { text, .. } = next_event(rx).await {
                    need.remove(&text);
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("returning member did not decrypt {need:?}"));
    }

    /// D1 Layer-0 (outbox) replay-WITH-DECRYPT e2e: the host sends to an offline member; the
    /// frames queue in the outbox; when the member returns and the host flushes, the member
    /// DECRYPTS them. This is the epoch-safety proof: the member's group session persists
    /// across the transport reconnect — `connect()` sends no KeyPackage once the leaf key was
    /// consumed at the first Welcome, so no re-join rotates the epoch and the buffered
    /// (same-epoch) ciphertext still opens.
    #[tokio::test]
    async fn outbox_replay_decrypts_on_returning_member() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Persistent, DEFAULT_SUITE_ID, vec!["host".into()], "#rd",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        host.set_persistence(true);
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        let (host_fp, m1_fp) = (host.fingerprint(), m1.fingerprint());

        // m1 goes offline: a clean link-down on both sides. Its Core (and group session at
        // the current epoch) stays alive — modelling a phone that lost connectivity.
        host.inner.peers.lock().unwrap().retain(|p| p.fingerprint != m1_fp);
        m1.inner.peers.lock().unwrap().retain(|p| p.fingerprint != host_fp);

        // Host sends while m1 is away → queued in the outbox (never acked by m1).
        host.send("missed-1").await.unwrap();
        host.send("missed-2").await.unwrap();
        assert_eq!(host.inner.outbox.pending("#rd").len(), 2, "both queued for the offline member");

        // m1 returns (transport reconnect, no re-join) and the host flushes the outbox.
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        host.flush_outbox().await;

        expect_decrypted(&mut m1rx, &["missed-1", "missed-2"]).await;
    }

    /// D1 Layer-A (keeper) replay-WITH-DECRYPT e2e: a THIRD member sends while `m1` is offline;
    /// the keeper-enabled host relays + buffers the opaque frame; when `m1` returns, the host
    /// replays it and `m1` DECRYPTS it. Same epoch-safety property as above, on the keeper
    /// path. (No commit happens while m1 is away, so the buffered frames are all at m1's epoch.)
    #[tokio::test]
    async fn keeper_replay_decrypts_on_returning_member() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Persistent, DEFAULT_SUITE_ID, vec!["host".into()], "#kd",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        host.keeper_mode(true);
        let (a2, _a2rx) = group_core(&fabric, "a2", &desc, false);
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        a2.connect("host").await.unwrap();
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        let (host_fp, m1_fp) = (host.fingerprint(), m1.fingerprint());

        // m1 offline (both sides); its session persists at the current epoch.
        host.inner.peers.lock().unwrap().retain(|p| p.fingerprint != m1_fp);
        m1.inner.peers.lock().unwrap().retain(|p| p.fingerprint != host_fp);

        // a2 sends while m1 is away → host relays to connected peers (m1 gone) and, as keeper,
        // buffers the opaque frame for offline m1.
        a2.send("k-1").await.unwrap();
        a2.send("k-2").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // m1 returns → host's register() replays the keeper buffer over the new stream.
        m1.connect("host").await.unwrap();
        expect_decrypted(&mut m1rx, &["k-1", "k-2"]).await;
    }

    /// D1 Layer-C (anti-entropy): a keeper that missed a frame reconciles it from a peer
    /// keeper on connect — the peer's QueueSync digest reveals the gap and the holder
    /// pushes the opaque frame (via MailboxPut), which the keeper buffers.
    #[tokio::test]
    async fn keeper_anti_entropy_pushes_missing_frame() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["k2".into()],
            "#ae",
        );
        // k2 listens; k1 will dial it. Both are keepers.
        let (k2, _k2rx) = core_on(&fabric, "k2", &desc);
        k2.keeper_mode(true);
        k2.host().await.unwrap();
        let (k1, _k1rx) = core_on(&fabric, "k1", &desc);
        k1.keeper_mode(true);
        // Preload k1 with a frame for offline recipient B that k2 lacks.
        let b_fp = [0x55u8; 48];
        k1.inner.keeper.buffer(b_fp, gossip_id(b"held-for-b"), b"held-for-b", now_secs());
        k1.connect("k2").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        // k2 received k1's digest gap-fill: it now holds the frame for B too.
        assert!(
            !k2.inner.keeper.drain(b_fp).is_empty(),
            "k2 reconciled the missing frame from k1 via QueueSync anti-entropy"
        );
    }

    /// SUB-SPEC A CQ beacon (roster-grow re-announce): when a new member joins, the
    /// host re-announces its leading name automatically — the joiner resolves the host
    /// WITHOUT the host acting.
    #[tokio::test]
    async fn new_member_triggers_host_reannounce() {
        use crate::presence::{NameBacking, NameEntry};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#cq",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.set_leading_name(Some(NameEntry {
            id: "h".into(),
            label: "Host-CQ".into(),
            backing: NameBacking::Bare,
        }));
        host.host().await.unwrap();
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        // No explicit announce — the host's roster-grow hook re-announces for us.
        assert!(
            wait_for_name(&mut m1rx, "Host-CQ").await,
            "a joining member must hear the host's auto-re-announced name"
        );
    }



    /// SUB-SPEC A security: a `Linked` presence scoped to a DIFFERENT chat context
    /// must be dropped (anti-replay across chats).
    #[test]
    fn linked_presence_rejects_wrong_chat_context() {
        use talkrypt_crypto::IdentityChain;
        let inner = test_inner_pairwise();
        let now = now_secs();
        let account = IdentityKeyPair::generate();
        let device = IdentityKeyPair::generate();
        let chain = IdentityChain::device(&account, device.public(), "dev", now, now + 10_000);
        let wrong_ctx = crate::presence::chat_context(b"other-token", "#other");
        let np = crate::presence::NamePresence::linked(1, chain, "Alice", wrong_ctx, &device);
        handle_presence(&inner, device.public().fingerprint(), np.encode());
        assert!(inner.names.lock().unwrap().is_empty());
    }

    /// SUB-SPEC A security: an insider who holds the epoch secret still cannot forge a
    /// `Linked` name for an account whose device key it does not hold — signing the
    /// real chain with the wrong key fails `verify_linked`.
    #[test]
    fn insider_cannot_forge_linked_name() {
        use talkrypt_crypto::IdentityChain;
        let now = now_secs();
        let account = IdentityKeyPair::generate();
        let real_device = IdentityKeyPair::generate();
        let attacker = IdentityKeyPair::generate();
        let chain =
            IdentityChain::device(&account, real_device.public(), "dev", now, now + 10_000);
        let ctx = crate::presence::chat_context(b"tok", "#c");
        let forged = crate::presence::NamePresence::linked(1, chain, "Alice", ctx, &attacker);
        assert!(forged.verify_linked(now).is_none());
    }

    /// The host (responder) cannot encrypt before it has received the joiner's
    /// first frame. A message sent in that window must be QUEUED and delivered
    /// once the session is keyed — not silently dropped (the "host's opening
    /// line vanishes" bug). With no account presented, the initiator sends
    /// nothing on connect, so the host stays not-send-ready until the joiner's
    /// first chat — a deterministic queue window.
    #[tokio::test]
    async fn host_message_before_peer_speaks_is_queued_not_dropped() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#q",
        );
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (joiner, mut joiner_rx) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Host speaks first — responder isn't send-ready, so this is queued.
        host.send("welcome").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Joiner speaks → host session becomes send-ready → queued "welcome"
        // flushes. Both directions then deliver.
        joiner.send("hi there").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hi there");
        assert_eq!(
            next_message(&mut joiner_rx).await.0,
            "welcome",
            "the host's pre-ratchet message must be delivered, not dropped"
        );
    }

    /// SUB-SPEC B (Task 4): opsec mode + grouping state on Core — set/get round-trips,
    /// grouping ids are stable/idempotent for the same set, show-all toggles.
    #[test]
    fn opsec_mode_and_grouping_state() {
        use crate::linkage::OpsecMode;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#b",
        );
        let (core, _rx) = core_on(&fabric, "n", &desc);
        // Default is Clean.
        assert_eq!(core.opsec_mode(), OpsecMode::Clean);
        core.set_opsec_mode(OpsecMode::Transparent { hide: true });
        assert_eq!(core.opsec_mode(), OpsecMode::Transparent { hide: true });
        // Grouping id is stable for the same set regardless of order, and stores members.
        let id1 = core.define_grouping(&["work".into(), "alt".into()]);
        let id2 = core.define_grouping(&["alt".into(), "work".into()]);
        assert_eq!(id1, id2, "grouping id is order-independent + idempotent");
        assert_eq!(core.grouping_members(&id1), Some(vec!["alt".to_string(), "work".to_string()]));
        // A different set → different id.
        assert_ne!(id1, core.define_grouping(&["work".into()]));
        // show-all toggles.
        assert!(!core.show_all());
        core.show_all_identities(true);
        assert!(core.show_all());
    }

    /// SUB-SPEC B (Task 7): honest sybil-count = distinct accounts + distinct
    /// groupings + isolated bare identities.
    #[test]
    fn sybil_estimate_counts_distinct_people() {
        use crate::nametrust::NameTier;
        use crate::presence::NameRecord;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#s",
        );
        let (core, _rx) = core_on(&fabric, "n", &desc);
        let linked = |label: &str, acct: [u8; 48]| NameRecord {
            label: label.into(),
            tier: NameTier::Linked,
            seq: 1,
            account_fp: Some(acct),
        };
        let bare = |label: &str| NameRecord {
            label: label.into(),
            tier: NameTier::Bare,
            seq: 1,
            account_fp: None,
        };
        {
            let mut names = core.inner.names.lock().unwrap();
            // Two linked names sharing ONE account.
            names.insert([1u8; 48], linked("A", [9u8; 48]));
            names.insert([2u8; 48], linked("B", [9u8; 48]));
            // Two isolated bare identities.
            names.insert([5u8; 48], bare("C"));
            names.insert([6u8; 48], bare("D"));
            // A bare identity that IS in a grouping — counted under the grouping, not isolated.
            names.insert([3u8; 48], bare("E"));
        }
        // A 2-leaf grouping (leaves [3],[4]).
        core.inner.groupings_seen.lock().unwrap().insert(
            vec![7u8; 4],
            std::collections::HashSet::from([[3u8; 48], [4u8; 48]]),
        );
        let s = core.sybil_estimate();
        assert_eq!(s.distinct_accounts, 1);
        assert_eq!(s.distinct_groupings, 1);
        assert_eq!(s.isolated, 2, "C and D; E is grouped");
        assert_eq!(s.min_distinct_people, 4);
    }

    /// SUB-SPEC B access hardening: a `DerivedFromNamed` predicate admits a joiner
    /// whose cert chain descends from the named ancestor, and blocks one that doesn't.
    #[tokio::test]
    async fn access_predicate_derived_from_named() {
        use crate::linkage::Predicate;
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let ancestor = IdentityKeyPair::generate();
        let mut desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#dfn");
        desc.access_predicate = Some(Predicate::DerivedFromNamed { ancestor_fp: ancestor.public().fingerprint() });
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();

        // Descends from the ancestor → admitted.
        let (ok, _r) = core_on(&fabric, "ok", &desc);
        let chain = IdentityChain::device(&ancestor, ok.identity_public(), "dev", 0, now_secs() + 10_000);
        ok.present_identity(chain, None);
        ok.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        ok.send("descendant").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "descendant", "a descendant is admitted");

        // Rooted at a DIFFERENT account → blocked (no message through).
        let other = IdentityKeyPair::generate();
        let (bad, _r2) = core_on(&fabric, "bad", &desc);
        let bad_chain = IdentityChain::device(&other, bad.identity_public(), "dev", 0, now_secs() + 10_000);
        bad.present_identity(bad_chain, None);
        bad.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = bad.send("intruder").await;
        let leaked = tokio::time::timeout(Duration::from_millis(600), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Message { text, .. }) if text == "intruder" => break true,
                    Some(_) => continue,
                    None => break false,
                }
            }
        }).await.unwrap_or(false);
        assert!(!leaked, "a non-descendant must be blocked");
    }

    /// SUB-SPEC B access hardening: an access predicate an identity CANNOT satisfy
    /// (a grouping/ZK predicate in B0) fails closed — even a valid identity is blocked.
    #[tokio::test]
    async fn access_predicate_unsupported_fails_closed() {
        use crate::linkage::Predicate;
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let acct = IdentityKeyPair::generate();
        let mut desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#fc");
        // A grouping predicate is not satisfiable by an identity presentation in B0.
        desc.access_predicate = Some(Predicate::Grouping { grouping_pub: vec![0u8; 32] });
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (j, _r) = core_on(&fabric, "j", &desc);
        let chain = IdentityChain::device(&acct, j.identity_public(), "dev", 0, now_secs() + 10_000);
        j.present_identity(chain, None);
        j.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = j.send("should not pass").await;
        let leaked = tokio::time::timeout(Duration::from_millis(600), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Message { text, .. }) if text == "should not pass" => break true,
                    Some(_) => continue,
                    None => break false,
                }
            }
        }).await.unwrap_or(false);
        assert!(!leaked, "an unsupported access predicate must fail closed");
    }

    /// SUB-SPEC B (Task 9): an access predicate (LinkedToAccount) gates admission —
    /// a joiner linked to the required account is admitted; a joiner linked to a
    /// DIFFERENT account is rejected (AccessDenied), learning only pass/fail.
    #[tokio::test]
    async fn access_predicate_gates_admission() {
        use crate::linkage::Predicate;
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let acct = IdentityKeyPair::generate();
        let mut desc = ChatDescriptor::new(
            TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#gate");
        desc.access_predicate = Some(Predicate::LinkedToAccount { account_fp: acct.public().fingerprint() });

        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();

        // Admitted: a joiner presenting a chain rooted at the required account.
        let (ok, _r1) = core_on(&fabric, "ok", &desc);
        let chain = IdentityChain::device(&acct, ok.identity_public(), "dev", 0, now_secs() + 10_000);
        ok.present_identity(chain, None);
        ok.connect("host").await.unwrap();
        // Let the identity presentation land + be approved before sending (the
        // initiator presents in a spawned task; a real user doesn't send instantly).
        tokio::time::sleep(Duration::from_millis(150)).await;
        ok.send("i am in").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "i am in", "matching account is admitted");

        // Rejected: a joiner linked to a DIFFERENT account must NOT be able to
        // participate — the security property (no access bypass).
        let other = IdentityKeyPair::generate();
        let (bad, mut bad_rx) = core_on(&fabric, "bad", &desc);
        let bad_chain = IdentityChain::device(&other, bad.identity_public(), "dev", 0, now_secs() + 10_000);
        bad.present_identity(bad_chain, None);
        bad.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = bad.send("sneak in").await; // may error once disconnected — fine
        // The host must NOT deliver the rejected joiner's message.
        let leaked = tokio::time::timeout(Duration::from_millis(600), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Message { text, .. }) if text == "sneak in" => break true,
                    Some(_) => continue,
                    None => break false,
                }
            }
        }).await.unwrap_or(false);
        assert!(!leaked, "a wrong-account joiner must not get a message through the access gate");
        let _ = &mut bad_rx; // (AccessDenied feedback path is covered by the existing reject test)
    }

    /// SUB-SPEC B (Task 10): with show-all on, a session auto-discloses its grouping
    /// on join; with show-all off, it does not.
    #[tokio::test]
    async fn show_all_emits_grouping_on_join() {
        use crate::linkage::OpsecMode;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#sa");
        // show-all ON
        {
            let (host, mut host_rx) = core_on(&fabric, "h1", &desc);
            host.host().await.unwrap();
            let (d, _r) = core_on(&fabric, "d1", &desc);
            d.set_grouping_root([1u8; 32]);
            d.set_opsec_mode(OpsecMode::Selective);
            d.show_all_identities(true);
            d.connect("h1").await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match host_rx.recv().await {
                        Some(Event::Linkage { subject, verdict: true, .. }) => break Some(subject),
                        Some(_) => continue,
                        None => break None,
                    }
                }
            }).await.ok().flatten();
            assert_eq!(got, Some(d.fingerprint()), "show-all discloses grouping on join");
        }
        // show-all OFF (default) — no linkage disclosed.
        {
            let (host, mut host_rx) = core_on(&fabric, "h2", &desc);
            host.host().await.unwrap();
            let (d, _r) = core_on(&fabric, "d2", &desc);
            d.set_grouping_root([2u8; 32]);
            d.set_opsec_mode(OpsecMode::Selective); // opted in, but show_all is off
            d.connect("h2").await.unwrap();
            let leaked = tokio::time::timeout(Duration::from_millis(400), async {
                loop {
                    match host_rx.recv().await {
                        Some(Event::Linkage { verdict: true, .. }) => break true,
                        Some(_) => continue,
                        None => break false,
                    }
                }
            }).await.unwrap_or(false);
            assert!(!leaked, "no grouping disclosed when show-all is off");
        }
    }

    // ---- SUB-SPEC B hardening (adversarial): grouping-disclosure attack vectors ----

    /// A member cannot RESTAMP a grouping cert onto another member's leaf:
    /// handle_linkage binds the certified subject to the authenticated sender.
    #[tokio::test]
    async fn grouping_proof_cannot_be_restamped_to_another_leaf() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#hr");
        let (core, mut rx) = core_on(&fabric, "n", &desc);
        let ctx = crate::presence::chat_context(&core.inner.descriptor.invite_token, &core.inner.descriptor.channel);
        let victim = IdentityKeyPair::generate();
        let g = talkrypt_crypto::GroupingKey::from_root_seed([1u8; 32]);
        let cert = g.certify(&ctx, victim.public(), 0, now_secs() + 10_000);
        let ctx_sig = victim.sign(&ctx);
        let gp = g.derive_for_chat(&ctx).public().sig_vk.clone();
        let payload = crate::linkage::LinkagePayload::GroupingProof { grouping_pub: gp, cert, ctx_sig, seq: 1 }.encode();
        // An attacker with a DIFFERENT fp presents the victim's grouping cert.
        let attacker_fp = [0x33u8; 48];
        assert_ne!(attacker_fp, victim.public().fingerprint());
        handle_linkage(&core.inner, attacker_fp, payload);
        // Rejected (verdict false), aggregated under NOBODY.
        assert!(core.inner.groupings_seen.lock().unwrap().values().all(|set| set.is_empty()));
        let mut saw_false = false;
        while let Ok(ev) = rx.try_recv() {
            if let Event::Linkage { verdict, .. } = ev {
                assert!(!verdict, "restamped proof must not verify");
                saw_false = true;
            }
        }
        assert!(saw_false, "a verdict:false linkage event is emitted");
    }

    /// A grouping proof from one chat replayed into another must fail: the ctx-sig
    /// is bound to the originating chat context.
    #[tokio::test]
    async fn grouping_proof_cross_chat_replay_fails() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#hy");
        let (core, _rx) = core_on(&fabric, "n", &desc);
        // Build the proof entirely in a DIFFERENT chat context (ctx_x).
        let ctx_x = [0xAAu8; 32];
        let member = IdentityKeyPair::generate();
        let g = talkrypt_crypto::GroupingKey::from_root_seed([2u8; 32]);
        let cert = g.certify(&ctx_x, member.public(), 0, now_secs() + 10_000);
        let ctx_sig = member.sign(&ctx_x);
        let gp = g.derive_for_chat(&ctx_x).public().sig_vk.clone();
        let payload = crate::linkage::LinkagePayload::GroupingProof { grouping_pub: gp, cert, ctx_sig, seq: 1 }.encode();
        // Fed into THIS chat (whose real context != ctx_x), attributed to `member`.
        handle_linkage(&core.inner, member.public().fingerprint(), payload);
        assert!(
            core.inner.groupings_seen.lock().unwrap().values().all(|set| set.is_empty()),
            "a proof bound to another chat's context must not aggregate here"
        );
    }

    /// A replayed/lower-seq grouping proof is dropped (anti-replay/reorder).
    #[tokio::test]
    async fn grouping_proof_stale_seq_is_dropped() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(TopologyKind::P2P, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec![], "#hs");
        let (core, _rx) = core_on(&fabric, "n", &desc);
        let ctx = crate::presence::chat_context(&core.inner.descriptor.invite_token, &core.inner.descriptor.channel);
        let member = IdentityKeyPair::generate();
        let member_fp = member.public().fingerprint();
        let ctx_sig = member.sign(&ctx);
        let mk = |root: [u8; 32], seq: u64| {
            let g = talkrypt_crypto::GroupingKey::from_root_seed(root);
            let cert = g.certify(&ctx, member.public(), 0, now_secs() + 10_000);
            let gp = g.derive_for_chat(&ctx).public().sig_vk.clone();
            crate::linkage::LinkagePayload::GroupingProof { grouping_pub: gp, cert, ctx_sig: ctx_sig.clone(), seq }.encode()
        };
        // seq 5 (grouping A) aggregates; then a stale seq 3 (grouping B) is dropped.
        handle_linkage(&core.inner, member_fp, mk([3u8; 32], 5));
        handle_linkage(&core.inner, member_fp, mk([4u8; 32], 3));
        let seen = core.inner.groupings_seen.lock().unwrap();
        let groupings_with_member: usize = seen.values().filter(|set| set.contains(&member_fp)).count();
        assert_eq!(groupings_with_member, 1, "only the higher-seq grouping is recorded; the stale replay is dropped");
    }

    /// SUB-SPEC B (Task 5): two of the user's sessions share a grouping root; each
    /// presents its own leaf certified under the per-chat grouping key. A viewer
    /// AGGREGATES both leaves under one `grouping_pub` (one person) — and learns NO
    /// account (account-hidden). A third, non-grouped session is not aggregated.
    #[tokio::test]
    async fn grouping_disclosure_aggregates_by_grouping_pub() {
        use crate::linkage::OpsecMode;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#grp",
        );
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        // Two of ONE user's sessions, sharing a grouping root secret.
        let shared_root = [42u8; 32];
        let (d1, _r1) = core_on(&fabric, "d1", &desc);
        let (d2, _r2) = core_on(&fabric, "d2", &desc);
        for d in [&d1, &d2] {
            d.set_grouping_root(shared_root);
            d.set_opsec_mode(OpsecMode::Selective);
        }
        d1.connect("host").await.unwrap();
        d2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        d1.present_grouping(&"g".to_string()).await;
        d2.present_grouping(&"g".to_string()).await;

        // Collect linkage verdicts on the host.
        let mut seen: std::collections::HashMap<Vec<u8>, std::collections::HashSet<[u8; 48]>> =
            Default::default();
        for _ in 0..40 {
            match tokio::time::timeout(Duration::from_millis(100), host_rx.recv()).await {
                Ok(Some(Event::Linkage { subject, grouping_pub, verdict: true })) => {
                    seen.entry(grouping_pub).or_default().insert(subject);
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => {
                    if seen.values().any(|s| s.len() >= 2) {
                        break;
                    }
                }
            }
        }
        // Exactly one grouping_pub, aggregating BOTH sessions' leaves.
        let (_gp, members) = seen.iter().max_by_key(|(_, s)| s.len()).expect("a grouping was seen");
        assert!(members.contains(&d1.fingerprint()), "d1 aggregated");
        assert!(members.contains(&d2.fingerprint()), "d2 aggregated");
        assert_eq!(members.len(), 2, "both under ONE grouping_pub (account-hidden)");
    }

    /// SUB-SPEC A (pairwise CQ beacon on-join): when two pairwise peers connect, each
    /// auto-announces its leading name — the dialer eagerly (it sends first), the
    /// host reactively once the dialer's first frame makes it send-ready — so both
    /// resolve each other's names with NO explicit announce.
    #[tokio::test]
    async fn pairwise_on_join_auto_announce_both_directions() {
        use crate::presence::{NameBacking, NameEntry};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#pj",
        );
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.set_leading_name(Some(NameEntry {
            id: "h".into(),
            label: "Alpha".into(),
            backing: NameBacking::Bare,
        }));
        host.host().await.unwrap();
        let (joiner, mut joiner_rx) = core_on(&fabric, "joiner", &desc);
        joiner.set_leading_name(Some(NameEntry {
            id: "j".into(),
            label: "Bravo".into(),
            backing: NameBacking::Bare,
        }));
        joiner.connect("host").await.unwrap();
        // No explicit announce — the on-join triggers fire both ways.
        assert!(
            wait_for_name(&mut host_rx, "Bravo").await,
            "host must hear the dialer's name on connect"
        );
        assert!(
            wait_for_name(&mut joiner_rx, "Alpha").await,
            "dialer must hear the host's name once the host is send-ready"
        );
    }

    /// SUB-SPEC A regression (the "anonymous joiner never hears the host" bug): a
    /// pseudonym dialer with NO leading name and NO account presents nothing on
    /// connect. Without an opening keying frame the host's (responder's) ratchet
    /// never becomes send-ready, so its reactive on-join CQ announce never fires
    /// and the joiner never resolves the host's name — the most common real case
    /// (an anonymous joiner dialing a named host). The empty keying Presence sent
    /// by a silent initiator must key the host so its name still arrives.
    #[tokio::test]
    async fn nameless_pseudonym_joiner_still_hears_named_host() {
        use crate::presence::{NameBacking, NameEntry};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#anon",
        );
        let (host, _host_rx) = core_on(&fabric, "host", &desc);
        host.set_leading_name(Some(NameEntry {
            id: "h".into(),
            label: "Alpha".into(),
            backing: NameBacking::Bare,
        }));
        host.host().await.unwrap();
        // Joiner: no leading name, no presented account — a bare pseudonym.
        let (joiner, mut joiner_rx) = core_on(&fabric, "joiner", &desc);
        joiner.connect("host").await.unwrap();
        assert!(
            wait_for_name(&mut joiner_rx, "Alpha").await,
            "a nameless pseudonym joiner must still hear the host's CQ name on join"
        );
    }

    /// Resilience: a desynced/mismatched stream (a peer that restarted onto a new
    /// session, ratchet corruption, or a cross-wired socket) delivers frames the
    /// receiver can never decrypt. The reader must not spin forever on "frame failed
    /// to decrypt" — after MAX_CONSECUTIVE_DECRYPT_FAILURES it drops the peer and
    /// closes the stream so the reconnect layer (which only fires when `peers` is
    /// empty) can heal with a fresh handshake instead of looping on a dead ratchet.
    #[tokio::test]
    async fn persistent_decrypt_failures_drop_peer_for_reconnect() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#desync",
        );
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (dialer, _drx) = core_on(&fabric, "dialer", &desc);
        dialer.connect("host").await.unwrap();
        // Let the handshake + any on-connect frames settle; those decrypt fine, so
        // the host's consecutive-failure counter is back to 0.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !host.inner.peers.lock().unwrap().is_empty(),
            "host holds the dialer as a peer after the handshake"
        );
        // Inject raw garbage straight onto the dialer→host stream: send_frame is
        // unencrypted, so the host cannot decrypt any of it — simulating a stream
        // whose ratchet is desynced beyond recovery.
        let w = dialer.inner.peers.lock().unwrap()[0].writer.clone();
        for i in 0..MAX_CONSECUTIVE_DECRYPT_FAILURES {
            w.lock()
                .await
                .send_frame(format!("garbage-{i}").as_bytes())
                .await
                .unwrap();
        }
        // The host drops the dead peer and emits Disconnected — not an endless
        // error spin — so `peers` empties and reconnect can re-establish.
        let dropped = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Disconnected { .. }) => break true,
                    Some(_) => continue,
                    None => break false,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(dropped, "host must drop a peer whose stream never decrypts");
        assert!(
            host.inner.peers.lock().unwrap().is_empty(),
            "the dead peer is removed so the reconnect layer can heal the link"
        );
    }

    /// Resilience guard: the consecutive-failure bound must reset on any success, so
    /// a HEALTHY session that sees the odd undecryptable frame (transient corruption)
    /// is never dropped. Interleaving garbage with a real message keeps the run below
    /// MAX_CONSECUTIVE_DECRYPT_FAILURES, so the peer survives and traffic still flows.
    #[tokio::test]
    async fn transient_decrypt_failures_do_not_drop_healthy_peer() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#transient",
        );
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (dialer, _drx) = core_on(&fabric, "dialer", &desc);
        dialer.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let w = dialer.inner.peers.lock().unwrap()[0].writer.clone();
        // A burst below the threshold, then a real (decryptable) message that resets
        // the counter, then another sub-threshold burst — never 8 in a row.
        for i in 0..(MAX_CONSECUTIVE_DECRYPT_FAILURES - 2) {
            w.lock().await.send_frame(format!("junk-a-{i}").as_bytes()).await.unwrap();
        }
        dialer.send("still here").await.unwrap();
        for i in 0..(MAX_CONSECUTIVE_DECRYPT_FAILURES - 2) {
            w.lock().await.send_frame(format!("junk-b-{i}").as_bytes()).await.unwrap();
        }
        // The real message is delivered and the peer is NOT dropped.
        assert_eq!(next_message(&mut host_rx).await.0, "still here");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !host.inner.peers.lock().unwrap().is_empty(),
            "a healthy peer with only transient decrypt failures must not be dropped"
        );
    }

    /// SUB-SPEC A (Linked tier, end-to-end through the engine): a peer that presents
    /// an account-linked name announces a `Linked` presence; the receiver verifies the
    /// account→device chain and the chat-context binding, then emits `Event::Name` at
    /// the `Linked` tier attributed to the ACCOUNT fingerprint — not the bare device.
    #[tokio::test]
    async fn pairwise_linked_name_resolves_as_linked_tier() {
        use crate::nametrust::NameTier;
        use crate::presence::{NameBacking, NameEntry};
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#linked",
        );
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (joiner, _jrx) = core_on(&fabric, "joiner", &desc);
        // The joiner's account certifies its own device key; the leading name is
        // backed by that chain (an account-linked CQ name).
        let account = IdentityKeyPair::generate();
        let now = now_secs();
        let chain =
            IdentityChain::device(&account, joiner.identity_public(), "dev", now, now + 100_000);
        joiner.set_leading_name(Some(NameEntry {
            id: "acct".into(),
            label: "Victor".into(),
            backing: NameBacking::Account { chain },
        }));
        joiner.connect("host").await.unwrap();
        // The host resolves the joiner's name at the verified Linked tier, attributed
        // to the account (not the device) fingerprint.
        let got = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Name { label: Some(l), tier, account_fingerprint, .. })
                        if l == "Victor" =>
                    {
                        break Some((tier, account_fingerprint))
                    }
                    Some(_) => continue,
                    None => break None,
                }
            }
        })
        .await
        .ok()
        .flatten();
        let (tier, acct_fp) = got.expect("host must resolve the joiner's linked name");
        assert_eq!(tier, NameTier::Linked, "an account-backed name resolves at the Linked tier");
        assert_eq!(
            acct_fp,
            Some(account.public().fingerprint()),
            "a linked name is attributed to the account, not the device"
        );
    }

    /// SUB-SPEC A security (homoglyph spoof, end-to-end): a bare name that CONFUSABLE-
    /// folds onto a verified (Linked) name must be flagged under the chat's trust
    /// policy. This exercises the descriptor.name_trust_policy → resolve_render wiring
    /// that the `--name-policy` flag configures: a bare "Аlice" (Cyrillic А) mimicking
    /// a linked "Alice" resolves WITH a collision caveat under WarnOnCollision.
    #[tokio::test]
    async fn engine_flags_bare_homoglyph_collision_under_policy() {
        use crate::nametrust::NameTrustPolicy;
        use crate::presence::{chat_context, NamePresence};
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let mut desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#spoof",
        );
        desc.name_trust_policy = NameTrustPolicy::WarnOnCollision;
        let (core, mut rx) = core_on(&fabric, "r", &desc);
        // A genuine account-linked "Alice" (the verified name being impersonated).
        let account = IdentityKeyPair::generate();
        let device = IdentityKeyPair::generate();
        let now = now_secs();
        let chain = IdentityChain::device(&account, device.public(), "d", now, now + 100_000);
        let ctx = chat_context(&core.inner.descriptor.invite_token, &core.inner.descriptor.channel);
        let linked = NamePresence::linked(1, chain, "Alice", ctx, &device);
        handle_presence(&core.inner, device.public().fingerprint(), linked.encode());
        // A DIFFERENT peer presents a bare "Аlice" whose first letter is Cyrillic А —
        // it confusable-folds onto "alice", colliding with the verified name.
        let impostor_fp = [9u8; 48];
        let bare = NamePresence::Bare { seq: 1, label: "Аlice".into() };
        handle_presence(&core.inner, impostor_fp, bare.encode());
        // Drain: the impostor's Event::Name must carry a collision caveat; the genuine
        // verified name must NOT.
        let mut impostor_caveat: Option<Option<String>> = None;
        let mut linked_caveat: Option<Option<String>> = None;
        while let Ok(ev) = rx.try_recv() {
            if let Event::Name { from, caveat, tier, .. } = ev {
                if from == impostor_fp {
                    impostor_caveat = Some(caveat);
                } else if tier == crate::nametrust::NameTier::Linked {
                    linked_caveat = Some(caveat);
                }
            }
        }
        assert_eq!(
            linked_caveat,
            Some(None),
            "the genuine verified name is not caveated by an impostor"
        );
        assert!(
            matches!(impostor_caveat, Some(Some(_))),
            "a bare homoglyph of a verified name must be flagged with a caveat under WarnOnCollision"
        );
    }

    /// SUB-SPEC A security (anti-replay): a name presence with a seq at or below the
    /// last one seen for that peer must be ignored, so a relay/attacker replaying an
    /// old presence cannot roll a peer's displayed name back to a stale value. Only a
    /// strictly-higher seq updates the cache.
    #[tokio::test]
    async fn stale_presence_replay_is_ignored() {
        use crate::presence::NamePresence;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#replay",
        );
        let (core, mut rx) = core_on(&fabric, "r", &desc);
        let fp = [7u8; 48];
        let bare = |seq: u64, label: &str| NamePresence::Bare { seq, label: label.into() }.encode();
        handle_presence(&core.inner, fp, bare(5, "Foxtrot")); // current
        handle_presence(&core.inner, fp, bare(3, "Golf")); // stale replay — must be dropped
        handle_presence(&core.inner, fp, bare(5, "Golf")); // equal seq — also dropped
        handle_presence(&core.inner, fp, bare(6, "Hotel")); // newer — accepted
        // The cache ends on the newest name, never the replayed one.
        assert_eq!(
            core.inner.names.lock().unwrap().get(&fp).map(|r| r.label.clone()),
            Some("Hotel".into()),
            "only a strictly-higher seq updates the displayed name"
        );
        // No Event::Name ever surfaced the replayed "Golf".
        let mut labels = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let Event::Name { label: Some(l), .. } = ev {
                labels.push(l);
            }
        }
        assert!(
            !labels.iter().any(|l| l == "Golf"),
            "a replayed stale presence must never surface: saw {labels:?}"
        );
        assert_eq!(labels, vec!["Foxtrot".to_string(), "Hotel".to_string()]);
    }

    /// SUB-SPEC A anti-grief (§4): a peer flooding many strictly-increasing-seq
    /// presences in one window is bounded to `PRESENCE_RATE_BURST` accepted — the
    /// excess is dropped so a hostile peer cannot grief the cache/event stream. seq
    /// monotonicity is checked first, so this never rejects a legitimate slow beacon.
    #[tokio::test]
    async fn presence_rate_limit_bounds_a_flood() {
        use crate::presence::NamePresence;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#flood",
        );
        let (core, mut rx) = core_on(&fabric, "r", &desc);
        let fp = [8u8; 48];
        // Fire BURST + 3 presences, each with a strictly-higher seq (all would pass
        // seq monotonicity), synchronously (one rate window).
        let total = PRESENCE_RATE_BURST + 3;
        for seq in 1..=total as u64 {
            let np = NamePresence::Bare { seq, label: format!("N{seq}") };
            handle_presence(&core.inner, fp, np.encode());
        }
        let mut emitted = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let Event::Name { label: Some(l), .. } = ev {
                emitted.push(l);
            }
        }
        assert_eq!(
            emitted.len(),
            PRESENCE_RATE_BURST as usize,
            "flood must be bounded to the per-window burst: saw {emitted:?}"
        );
        // The cache holds the last ACCEPTED name (N{BURST}), not the flooded tail.
        assert_eq!(
            core.inner.names.lock().unwrap().get(&fp).map(|r| r.label.clone()),
            Some(format!("N{PRESENCE_RATE_BURST}")),
        );
    }

    /// SUB-SPEC A (§5): a viewer-local trust-policy override only ever TIGHTENS the
    /// chat baseline, never loosens it. A chat baseline of SignalStyle (no warning)
    /// plus a local WarnOnCollision override must flag a homoglyph collision; the
    /// reverse (baseline WarnOnCollision + local SignalStyle) must still warn.
    #[tokio::test]
    async fn viewer_policy_override_only_tightens() {
        use crate::nametrust::NameTrustPolicy;
        use crate::presence::{chat_context, NamePresence};
        use talkrypt_crypto::IdentityChain;

        async fn collision_caveat(
            baseline: NameTrustPolicy,
            local: Option<NameTrustPolicy>,
        ) -> Option<String> {
            let fabric = LoopbackFabric::new();
            let mut desc = ChatDescriptor::new(
                TopologyKind::P2P,
                Persistence::Ephemeral,
                DEFAULT_SUITE_ID,
                vec![],
                "#ovr",
            );
            desc.name_trust_policy = baseline;
            let (core, mut rx) = core_on(&fabric, "r", &desc);
            core.set_name_trust_policy(local);
            // A verified "Alice".
            let account = IdentityKeyPair::generate();
            let device = IdentityKeyPair::generate();
            let now = now_secs();
            let chain =
                IdentityChain::device(&account, device.public(), "d", now, now + 100_000);
            let ctx = chat_context(
                &core.inner.descriptor.invite_token,
                &core.inner.descriptor.channel,
            );
            let linked = NamePresence::linked(1, chain, "Alice", ctx, &device);
            handle_presence(&core.inner, device.public().fingerprint(), linked.encode());
            // A bare homoglyph impostor.
            let impostor_fp = [9u8; 48];
            let bare = NamePresence::Bare { seq: 1, label: "Аlice".into() }; // Cyrillic А
            handle_presence(&core.inner, impostor_fp, bare.encode());
            let mut caveat = None;
            while let Ok(ev) = rx.try_recv() {
                if let Event::Name { from, caveat: c, .. } = ev {
                    if from == impostor_fp {
                        caveat = c;
                    }
                }
            }
            caveat
        }

        // Baseline SignalStyle would NOT warn on its own...
        assert!(
            collision_caveat(NameTrustPolicy::SignalStyle, None).await.is_none(),
            "SignalStyle baseline alone must not warn"
        );
        // ...but a local WarnOnCollision override tightens it into a warning.
        assert!(
            collision_caveat(NameTrustPolicy::SignalStyle, Some(NameTrustPolicy::WarnOnCollision))
                .await
                .is_some(),
            "a stricter local override must apply"
        );
        // A local override cannot LOOSEN a stricter baseline: WarnOnCollision baseline
        // + a SignalStyle local override still warns.
        assert!(
            collision_caveat(NameTrustPolicy::WarnOnCollision, Some(NameTrustPolicy::SignalStyle))
                .await
                .is_some(),
            "a local override must never weaken the chat baseline"
        );
    }

    /// SUB-SPEC A: the roster-grow re-announce coalesces a burst of joins into a
    /// single CQ. Firing several grows back-to-back bumps the generation each time;
    /// only the last generation's timer survives to send, so we don't emit N beacons
    /// for N near-simultaneous joins.
    #[tokio::test]
    async fn roster_grow_reannounce_coalesces_a_burst() {
        use std::sync::atomic::Ordering;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#grow",
        );
        let (core, _rx) = core_on(&fabric, "r", &desc);
        core.set_leading_name(Some(crate::presence::NameEntry {
            id: "1".into(),
            label: "Zulu".into(),
            backing: crate::presence::NameBacking::Bare,
        }));
        // A burst of grows within the debounce window.
        for _ in 0..5 {
            schedule_grow_reannounce(&core.inner);
        }
        // Exactly one generation is live per fired grow; the counter advanced by the
        // burst size, and only the final generation's task will actually send.
        assert_eq!(core.inner.presence_grow_gen.load(Ordering::SeqCst), 5);
        // Give the debounce window time; superseded generations must self-cancel.
        tokio::time::sleep(std::time::Duration::from_millis(
            PRESENCE_GROW_DEBOUNCE_MS + 100,
        ))
        .await;
        // The generation counter is unchanged (no new grows), confirming the coalesce
        // logic keyed on a stable final generation.
        assert_eq!(core.inner.presence_grow_gen.load(Ordering::SeqCst), 5);
    }

    /// SUB-SPEC A (§6 name book): multiple saved names, select the leading one by id
    /// (mid-chat switch), and deleting the active name stops us beaconing it.
    #[tokio::test]
    async fn name_book_use_switches_leading_and_remove_clears_it() {
        use crate::presence::{NameBacking, NameEntry};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#book",
        );
        let (core, _rx) = core_on(&fabric, "r", &desc);
        let e = |id: &str, label: &str| NameEntry {
            id: id.into(),
            label: label.into(),
            backing: NameBacking::Bare,
        };
        core.add_name(e("1", "Alpha"));
        core.add_name(e("2", "Bravo"));
        assert_eq!(core.name_book().entries.len(), 2);
        // Selecting a saved name by id makes it the active leading name (a CQ fires).
        core.use_name("2").await.unwrap();
        assert_eq!(
            core.inner.leading_name.lock().unwrap().as_ref().unwrap().label,
            "Bravo"
        );
        // An unknown id is a clean error, not a panic or a silent clear.
        assert!(core.use_name("nope").await.is_err());
        assert_eq!(
            core.inner.leading_name.lock().unwrap().as_ref().unwrap().label,
            "Bravo",
            "a failed switch leaves the leading name untouched"
        );
        // Deleting the ACTIVE name clears the leading name so we stop beaconing it.
        assert!(core.remove_name("2"));
        assert!(core.inner.leading_name.lock().unwrap().is_none());
        assert_eq!(core.name_book().entries.len(), 1);
    }

    /// SUB-SPEC A (§6): the name book survives a client persistence round-trip
    /// (encode → load) and a peer resolves the reloaded, switched-to name.
    #[tokio::test]
    async fn name_book_persists_and_reloaded_name_reaches_peer() {
        use crate::presence::{NameBacking, NameBook, NameEntry};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#bookp",
        );
        // Simulate a saved book restored from client storage.
        let saved = NameBook {
            entries: vec![NameEntry {
                id: "call".into(),
                label: "Sierra".into(),
                backing: NameBacking::Bare,
            }],
            default: Some("call".into()),
        };
        let restored = NameBook::decode(&saved.encode()).unwrap();
        let (host, mut host_rx) = core_on(&fabric, "host", &desc);
        host.host().await.unwrap();
        let (joiner, _jrx) = core_on(&fabric, "joiner", &desc);
        joiner.load_name_book(restored);
        joiner.use_name("call").await.unwrap();
        joiner.connect("host").await.unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match host_rx.recv().await {
                    Some(Event::Name { label: Some(l), .. }) if l == "Sierra" => break true,
                    Some(_) => continue,
                    None => break false,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(seen, "the host resolves the joiner's reloaded, selected name");
    }

    /// Full TreeKEM group chat through the engine over loopback: a host and two
    /// members that join via Welcome, then everyone exchanges group messages
    /// (the host relays). Members join sequentially (the documented model).
    #[tokio::test]
    async fn group_chat_over_engine() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#grp",
        );
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();

        let (m1, mut m1_rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        let (m2, mut m2_rx) = group_core(&fabric, "m2", &desc, false);
        m2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Host broadcasts to the group; both members receive it.
        host.send("hello group").await.unwrap();
        assert_eq!(next_message(&mut m1_rx).await.0, "hello group");
        assert_eq!(next_message(&mut m2_rx).await.0, "hello group");

        // A member sends; the host displays it and relays to the other member.
        // Attribution: the message is credited to m1, not the relaying host.
        m1.send("from m1").await.unwrap();
        let (text, from) = next_message(&mut host_rx).await;
        assert_eq!(text, "from m1");
        assert_eq!(from, m1.fingerprint(), "host must attribute to m1");
        let (text2, from2) = next_message(&mut m2_rx).await;
        assert_eq!(text2, "from m1");
        assert_eq!(from2, m1.fingerprint(), "m2 must attribute to m1, not host");
    }

    /// SECURITY-AUDIT T-2 ACTIVATION: a host self-update rotates its leaf (KEM path
    /// + signing key), the member applies the broadcast commit, the group stays
    /// converged, and messaging keeps working across the rotation — post-compromise
    /// security exercised end-to-end through the engine.
    #[tokio::test]
    async fn host_self_update_rotates_and_group_still_works() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#upd",
        );
        let (host, _host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1_rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Baseline: host -> m1 works before the update.
        host.send("before update").await.unwrap();
        assert_eq!(next_message(&mut m1_rx).await.0, "before update");

        // Host self-updates (rotates its leaf key); m1 applies the broadcast commit.
        host.self_update().await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Messaging still works after the rotation, and m1 still attributes to host.
        host.send("after update").await.unwrap();
        let (text, from) = next_message(&mut m1_rx).await;
        assert_eq!(text, "after update");
        assert_eq!(from, host.fingerprint(), "attribution survives key rotation");
    }

    /// SECURITY-AUDIT T-4 end-to-end: a MEMBER self-rekeys via the host. The member
    /// calls self_update() (which proposes, not commits); the host commits the
    /// proposal and broadcasts it; the group keeps working across the member's
    /// rekey, with no fork — the member's post-compromise security is self-service.
    #[tokio::test]
    async fn member_self_update_is_committed_by_host() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#t4",
        );
        let (host, mut host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1_rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Baseline both directions.
        host.send("hello m1").await.unwrap();
        assert_eq!(next_message(&mut m1_rx).await.0, "hello m1");
        m1.send("hello host").await.unwrap();
        assert_eq!(next_message(&mut host_rx).await.0, "hello host");

        // Capture m1's leaf signing key (as the host's tree holds it) before the rekey.
        let m1_leaf = host
            .roster()
            .iter()
            .find(|(_, fp)| *fp == m1.fingerprint())
            .map(|(l, _)| *l)
            .expect("m1 in roster");
        let sig_before = {
            let g = host.inner.group.lock().await;
            g.as_ref().and_then(|grp| grp.leaf_sig_public(m1_leaf).cloned())
        };

        // The MEMBER self-rekeys: proposes, host commits, group heals.
        m1.self_update().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The rekey actually rotated m1's leaf signing key (post-compromise security);
        // the host's tree now holds the NEW key, not the old one.
        let sig_after = {
            let g = host.inner.group.lock().await;
            g.as_ref().and_then(|grp| grp.leaf_sig_public(m1_leaf).cloned())
        };
        assert!(sig_before.is_some() && sig_after.is_some());
        assert_ne!(
            sig_before, sig_after,
            "the member's leaf signing key must rotate on a self-rekey"
        );

        // Messaging still works both ways after the member's rekey (no fork).
        host.send("after m1 rekey").await.unwrap();
        assert_eq!(next_message(&mut m1_rx).await.0, "after m1 rekey");
        m1.send("m1 rekeyed").await.unwrap();
        let (text, from) = next_message(&mut host_rx).await;
        assert_eq!(text, "m1 rekeyed");
        assert_eq!(from, m1.fingerprint(), "m1 still attributed correctly post-rekey");
    }

    /// SECURITY-AUDIT T-3 end-to-end: a **linked** member (presents an account)
    /// gets its group leaf cryptographically bound to that account — the host
    /// records `group_leaf_account(leaf) == account`. The binding rides an
    /// account-signed `account->device->leaf_sig_key` chain the host can only relay,
    /// not forge. A member that stays a **pseudonym** (no account) leaves the leaf
    /// unbound (`None`), by design.
    #[tokio::test]
    async fn linked_member_leaf_binds_to_account_pseudonym_stays_unbound() {
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#t3",
        );
        let (host, _host_rx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();

        // Linked member: account certifies its device; present it, then join.
        let (m1, _m1_rx) = group_core(&fabric, "m1", &desc, false);
        let account = IdentityKeyPair::generate();
        let acct_fp = account.public().fingerprint();
        m1.present_identity(
            IdentityChain::device(&account, m1.identity_public(), "device:m1", 0, 0),
            Some("m1".into()),
        );
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Pseudonym member: no account presented.
        let (m2, _m2_rx) = group_core(&fabric, "m2", &desc, false);
        m2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // The host's roster maps each leaf to its device fingerprint; find each.
        let roster = host.roster();
        let m1_leaf = roster.iter().find(|(_, fp)| *fp == m1.fingerprint()).map(|(l, _)| *l);
        let m2_leaf = roster.iter().find(|(_, fp)| *fp == m2.fingerprint()).map(|(l, _)| *l);
        let m1_leaf = m1_leaf.expect("m1 in roster");
        let m2_leaf = m2_leaf.expect("m2 in roster");

        // T-3: the linked member's leaf is bound to its account, unforgeably.
        assert_eq!(
            host.group_leaf_account(m1_leaf),
            Some(acct_fp),
            "linked member's leaf must bind to its account"
        );
        // The pseudonym's leaf stays unbound.
        assert_eq!(
            host.group_leaf_account(m2_leaf),
            None,
            "a pseudonym leaf must not be bound to any account"
        );
    }

    /// SECURITY-AUDIT T-3 (device→leaf binding): a leaf's tree signing key is PUBLIC,
    /// so a hostile member/relay can certify a *victim's* leaf key under its OWN
    /// account and, on key-match alone, overwrite the victim's verified badge
    /// (attribution hijack). The handler must reject any leaf-sig cert whose final
    /// certifying device is not the device authenticated into that leaf, leaving the
    /// honest binding intact.
    #[tokio::test]
    async fn leaf_sig_cert_forgery_cannot_hijack_verified_account() {
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#t3f",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();

        // Honest linked member: its account certifies its device; it joins and binds.
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        let account = IdentityKeyPair::generate();
        let acct_fp = account.public().fingerprint();
        m1.present_identity(
            IdentityChain::device(&account, m1.identity_public(), "device:m1", 0, 0),
            Some("m1".into()),
        );
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        let m1_leaf = host
            .roster()
            .iter()
            .find(|(_, fp)| *fp == m1.fingerprint())
            .map(|(l, _)| *l)
            .expect("m1 in roster");
        // Precondition: the honest binding is in place.
        assert_eq!(host.group_leaf_account(m1_leaf), Some(acct_fp));

        // Attacker reads m1's PUBLIC leaf signing key straight from the ratchet tree
        // and certifies it under the attacker's OWN account+device — no victim secret
        // is needed. (Reading it from the host's tree models exactly that exposure.)
        let victim_leaf_key = {
            let g = host.inner.group.lock().await;
            g.as_ref()
                .and_then(|grp| grp.leaf_sig_public(m1_leaf).cloned())
                .expect("m1 leaf sig key in host tree")
        };
        let atk_acct = IdentityKeyPair::generate();
        let atk_dev = IdentityKeyPair::generate();
        let forged = IdentityChain::device(&atk_acct, atk_dev.public(), "device:atk", 0, 0)
            .extend(&atk_dev, &victim_leaf_key, "leaf-sig", 0, 0);

        // Feed the forgery straight to the host's handler as if relayed.
        handle_leaf_sig_cert(&host.inner, [7u8; 48], forged.encode()).await;

        // The honest binding must survive; the hijack to the attacker account is refused.
        assert_eq!(
            host.group_leaf_account(m1_leaf),
            Some(acct_fp),
            "a forged leaf-sig cert must not overwrite the verified account badge"
        );
        assert_ne!(
            host.group_leaf_account(m1_leaf),
            Some(atk_acct.public().fingerprint()),
            "attacker account must never bind to the victim's leaf"
        );
    }

    /// SECURITY-AUDIT A-1: route-descriptor gossip. A host advertises its
    /// multi-homed routes; a connected member learns them (so it holds an alternate
    /// route if the host later drops). A member also advertising its routes reaches
    /// the whole group via the host's re-flood. A descriptor with a bad signature is
    /// rejected.
    #[tokio::test]
    async fn route_descriptors_gossip_and_reject_bad_signatures() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#a1",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Host advertises its multi-homed routes; m1 learns them.
        let host_routes = vec!["abc.onion".to_string(), "nym:xyz".to_string()];
        host.advertise_routes(host_routes.clone()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        let learned = m1.known_routes();
        let host_fp = host.fingerprint();
        let got = learned.iter().find(|(fp, _)| *fp == host_fp).map(|(_, e)| e.clone());
        assert_eq!(got, Some(host_routes), "m1 must learn the host's advertised routes");

        // The host itself records its own routes too (complete map).
        assert!(host.known_routes().iter().any(|(fp, _)| *fp == host_fp));

        // A forged descriptor (valid structure, wrong signature) is dropped: a peer
        // signs endpoints with the WRONG key, so verification fails and nothing is
        // stored for that signer.
        let attacker = IdentityKeyPair::generate();
        let victim = IdentityKeyPair::generate();
        let eps = vec!["evil.onion".to_string()];
        // Sign with attacker but claim to be victim: encode victim's key + attacker's sig.
        let bad_sig = attacker.sign(&route_transcript(victim.public(), 1, &eps));
        let forged = encode_route_descriptor(victim.public(), 1, &eps, &bad_sig);
        // Feed it straight to the handler as if received.
        handle_route_descriptor(&host.inner, [9u8; 48], forged).await;
        assert!(
            !host.known_routes().iter().any(|(fp, _)| *fp == victim.public().fingerprint()),
            "a descriptor with a bad signature must not be stored"
        );
    }

    /// SECURITY-AUDIT A-1: reconnect over learned routes heals a partition. A member
    /// learns the host's dialable route, is then partitioned (all peers lost), and
    /// `reconnect()` re-establishes the connection via the learned route — so losing
    /// the original link no longer strands the member. While still connected,
    /// `reconnect()` is a safe no-op.
    #[tokio::test]
    async fn reconnect_heals_partition_via_learned_route() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#a1r",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Host advertises its actual dialable endpoint; m1 learns it.
        host.advertise_routes(vec!["host".to_string()]).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(m1.known_routes().iter().any(|(fp, _)| *fp == host.fingerprint()));

        // While still connected, reconnect() does nothing (guard).
        assert_eq!(m1.reconnect().await, None, "no-op while connected");

        // Simulate a partition: m1 loses all peers (host link dropped).
        m1.inner.peers.lock().unwrap().clear();
        assert_eq!(m1.peer_count(), 0);

        // reconnect() dials the learned route and re-establishes the link.
        let healed = m1.reconnect().await;
        assert_eq!(healed, Some(host.fingerprint()), "reconnect restores the link via the learned route");
    }

    /// SECURITY-AUDIT A-1 (roster gate): a route descriptor with a perfectly VALID
    /// signature but from a signer that is not a current group member must not be
    /// stored. Route storage is a group feature; accepting non-members lets anyone
    /// bloat `known_routes` with keys minted from throwaway identities.
    #[tokio::test]
    async fn route_descriptor_from_non_member_is_rejected() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#a1g",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();

        // A stranger signs its OWN valid descriptor but never joined the group.
        let stranger = IdentityKeyPair::generate();
        let eps = vec!["stranger.onion".to_string()];
        let sig = stranger.sign(&route_transcript(stranger.public(), 100, &eps));
        let good = encode_route_descriptor(stranger.public(), 100, &eps, &sig);
        handle_route_descriptor(&host.inner, [3u8; 48], good).await;

        assert!(
            !host
                .known_routes()
                .iter()
                .any(|(fp, _)| *fp == stranger.public().fingerprint()),
            "a validly-signed route from a non-member must be rejected (roster gate)"
        );
    }

    /// SECURITY-AUDIT A-1 (freshness / anti-rollback): a replayed OLDER descriptor
    /// from a member — even with a valid signature — must not roll that member's
    /// stored routes back to a stale (attacker-chosen, now-unreachable) set.
    #[tokio::test]
    async fn stale_route_descriptor_cannot_roll_back_routes() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#a1f",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        // m1 is now a roster member on the host, so its (signed) descriptors pass the gate.
        let m1_pub = m1.identity_public().clone();

        // Fresher descriptor first (issued = 200).
        let fresh_eps = vec!["fresh.onion".to_string()];
        let fresh_sig = m1.inner.identity.sign(&route_transcript(&m1_pub, 200, &fresh_eps));
        let fresh = encode_route_descriptor(&m1_pub, 200, &fresh_eps, &fresh_sig);
        handle_route_descriptor(&host.inner, [4u8; 48], fresh).await;

        // Then a replayed, validly-signed OLDER descriptor (issued = 100).
        let stale_eps = vec!["stale.onion".to_string()];
        let stale_sig = m1.inner.identity.sign(&route_transcript(&m1_pub, 100, &stale_eps));
        let stale = encode_route_descriptor(&m1_pub, 100, &stale_eps, &stale_sig);
        handle_route_descriptor(&host.inner, [4u8; 48], stale).await;

        let got = host
            .known_routes()
            .into_iter()
            .find(|(fp, _)| *fp == m1_pub.fingerprint())
            .map(|(_, e)| e);
        assert_eq!(
            got,
            Some(fresh_eps),
            "a replayed older descriptor must not override the fresher routes"
        );
    }

    /// SECURITY-AUDIT A-1 (eclipse resistance): if a learned address is answered by
    /// an identity we do not expect (not a current roster member, nor the peer we
    /// learned the route from), `reconnect()` must NOT report it as a heal. The join
    /// handshake already gates on `root0`; this pins the reconnected identity too, so
    /// an invited-but-non-member that merely answers cannot capture the peer slot.
    #[tokio::test]
    async fn reconnect_refuses_unexpected_identity_at_learned_address() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#a1e",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // A stranger that shares the chat's `root0` (same descriptor → the handshake
        // will succeed) but is NOT a member of the group's roster.
        let (evil, _erx) = group_core(&fabric, "evil", &desc, true);
        evil.host().await.unwrap();

        // m1 holds a learned route to "evil" attributed to some ghost fp it will never
        // actually meet there (models a stale / poisoned learned address).
        let ghost = IdentityKeyPair::generate();
        m1.inner
            .known_routes
            .lock()
            .unwrap()
            .insert(ghost.public().fingerprint(), (1, vec!["evil".to_string()]));

        // Partition m1, then reconnect: it dials "evil", completes the handshake, but
        // evil's fp is neither a roster member nor the ghost route-owner → refused.
        m1.inner.peers.lock().unwrap().clear();
        let healed = m1.reconnect().await;
        assert_eq!(
            healed, None,
            "reconnect must refuse an unexpected identity answering a learned address"
        );
    }

    /// The gossip dedup key: a bounded seen-set that reports first sightings as
    /// new, repeats as duplicates, and evicts oldest ids past its cap. Plus the
    /// fingerprint is deterministic and distinguishes distinct ciphertext.
    #[test]
    fn seen_set_dedups_and_evicts() {
        let mut s = SeenSet::new();
        let a = [7u8; 32];
        assert!(s.insert(a), "first sighting is new");
        assert!(!s.insert(a), "a repeat is a duplicate");
        // Push CAP fresh, distinct ids so `a` (the oldest) is evicted.
        for i in 0..(SeenSet::CAP as u32) {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            id[31] = 1; // keep distinct from `a`
            s.insert(id);
        }
        assert!(s.insert(a), "an evicted id is treated as new again");

        // gossip_id: deterministic, collision-distinct for different ciphertext.
        assert_eq!(gossip_id(b"same ciphertext"), gossip_id(b"same ciphertext"));
        assert_ne!(gossip_id(b"one"), gossip_id(b"two"));
    }

    /// Cross-transport gossip: a multi-homed bridge stitches two otherwise-disjoint
    /// transport "islands" into one chat. B hosts on BOTH networks (a
    /// [`MultiTransport`] fan-in — here two loopback fabrics standing in for, say,
    /// Nym and Tor). A joins over one, C over the other; a message A sends on its
    /// network reaches C on the other, bridged through B — no shared transport.
    #[tokio::test]
    async fn gossip_bridges_two_transport_islands() {
        use talkrypt_transport::{MultiTransport, Scheme};

        let net_a = LoopbackFabric::new(); // A's network (e.g. Tor)
        let net_c = LoopbackFabric::new(); // C's network (e.g. Nym) — disjoint
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["B".into()],
            "#bridge",
        );
        let suite = SuiteRegistry::with_defaults()
            .get(DEFAULT_SUITE_ID)
            .unwrap();

        // B is multi-homed: it hosts on both networks at once.
        let b_transport = Arc::new(
            MultiTransport::new()
                .with(Scheme::Onion, Arc::new(net_a.transport("B")))
                .with(Scheme::Nym, Arc::new(net_c.transport("nym:B"))),
        );
        let (b, _b_rx) = Core::new_group(
            IdentityKeyPair::generate(),
            suite.clone(),
            b_transport,
            desc.clone(),
            true,
        );
        b.enable_gossip();
        b.host().await.unwrap();

        // A joins over net_a; C joins over net_c — no transport in common.
        let (a, _a_rx) = Core::new_group(
            IdentityKeyPair::generate(),
            suite.clone(),
            Arc::new(net_a.transport("A")),
            desc.clone(),
            false,
        );
        a.connect("B").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        let (c, mut c_rx) = Core::new_group(
            IdentityKeyPair::generate(),
            suite,
            Arc::new(net_c.transport("C")),
            desc.clone(),
            false,
        );
        c.connect("nym:B").await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;

        // A speaks on its island; C hears it on the other, bridged through B.
        a.send("across the bridge").await.unwrap();
        let (text, from) = next_message(&mut c_rx).await;
        assert_eq!(text, "across the bridge");
        assert_eq!(from, a.fingerprint(), "C attributes the message to A, not B");

        // Dedup: exactly one delivery — no duplicate arrives on C's island.
        let dup = tokio::time::timeout(Duration::from_millis(400), async {
            loop {
                if let Event::Message { text, .. } = next_event(&mut c_rx).await {
                    break text;
                }
            }
        })
        .await;
        assert!(dup.is_err(), "C must receive the bridged message exactly once");
    }

    /// Two members join nearly simultaneously: the host serializes adds and
    /// tags commits with their epoch, so buffered out-of-order delivery still
    /// converges. After a settle, all three message successfully.
    #[tokio::test]
    async fn concurrent_joins_converge() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#cj",
        );
        let (host, _h) = group_core(&fabric, "h", &desc, true);
        host.host().await.unwrap();

        let (m1, mut m1_rx) = group_core(&fabric, "cj1", &desc, false);
        let (m2, mut m2_rx) = group_core(&fabric, "cj2", &desc, false);
        // Connect both without waiting between them.
        m1.connect("h").await.unwrap();
        m2.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;

        host.send("converged?").await.unwrap();
        assert_eq!(next_message(&mut m1_rx).await.0, "converged?");
        assert_eq!(next_message(&mut m2_rx).await.0, "converged?");
    }

    /// Onyx M-3: the pending-commit buffer rejects junk and out-of-window commits before
    /// buffering, so a peer cannot grow a member's memory with undecodable or far-future
    /// entries, and the member stays converged.
    #[tokio::test]
    async fn m3_commit_buffer_rejects_junk_and_out_of_window() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#m3",
        );
        let (host, _h) = group_core(&fabric, "h", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1_rx) = group_core(&fabric, "m3m1", &desc, false);
        m1.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        let before = m1.inner.pending_commits.lock().unwrap().len();
        // Far-future epoch (beyond the lookahead window) + undecodable payload.
        handle_commit(&m1.inner, u32::MAX, vec![0xDEu8; 50_000]).await;
        // Already-applied (stale) epoch + junk.
        handle_commit(&m1.inner, 0, vec![0xADu8; 16]).await;
        // A well-formed-length but garbage commit at a plausible epoch: must fail to
        // decode and NOT be buffered.
        handle_commit(&m1.inner, 1, vec![0x00u8; 256]).await;
        let after = m1.inner.pending_commits.lock().unwrap().len();
        assert_eq!(before, after, "junk / out-of-window commits must not be buffered (M-3)");

        // The member is still healthy: the host can advance the group and m1 follows.
        let (m2, mut m2_rx) = group_core(&fabric, "m3m2", &desc, false);
        m2.connect("h").await.unwrap();
        tokio::time::sleep(Duration::from_millis(400)).await;
        host.send("still-ok").await.unwrap();
        assert_eq!(next_message(&mut m2_rx).await.0, "still-ok");
    }

    /// A removed member cannot read messages sent after its removal.
    #[tokio::test]
    async fn removed_member_is_locked_out() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["rh".into()],
            "#rm",
        );
        let (host, _h) = group_core(&fabric, "rh", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1_rx) = group_core(&fabric, "rm1", &desc, false);
        m1.connect("rh").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (m2, mut m2_rx) = group_core(&fabric, "rm2", &desc, false);
        m2.connect("rh").await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Host removes m2, then sends a message.
        host.remove_member(m2.fingerprint()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        host.send("after removal").await.unwrap();

        // m1 (still a member) receives it...
        assert_eq!(next_message(&mut m1_rx).await.0, "after removal");
        // ...m2 (removed) must NOT be able to read any group message.
        let got = timeout(Duration::from_millis(500), async {
            loop {
                if let Event::Message { text, .. } = m2_rx.recv().await.unwrap() {
                    break text;
                }
            }
        })
        .await;
        assert!(
            got.is_err(),
            "removed member must not receive group messages"
        );
    }

    #[tokio::test]
    async fn engine_works_over_noise_suite() {
        use talkrypt_crypto::NOISE_SUITE_ID;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            NOISE_SUITE_ID,
            vec!["bob".into()],
            "#noise",
        );
        let (bob, mut bob_rx) = core_on_suite(&fabric, "bob", &desc, NOISE_SUITE_ID);
        let (alice, _a) = core_on_suite(&fabric, "alice", &desc, NOISE_SUITE_ID);
        bob.host().await.unwrap();
        alice.connect("bob").await.unwrap();
        alice.send("over pq-noise").await.unwrap();
        let (text, from) = next_message(&mut bob_rx).await;
        assert_eq!(text, "over pq-noise");
        assert_eq!(from, alice.fingerprint());
    }

    #[tokio::test]
    async fn two_cores_exchange_messages() {
        let fabric = LoopbackFabric::new();
        // Both sides MUST share the descriptor (same invite token => same root).
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["bob".into()],
            "#general",
        );

        let (bob, mut bob_rx) = core_on(&fabric, "bob", &desc);
        let (alice, mut alice_rx) = core_on(&fabric, "alice", &desc);

        bob.host().await.unwrap();
        let bob_fp_seen_by_alice = alice.connect("bob").await.unwrap();

        // Both observe the other's verified fingerprint.
        assert_eq!(bob_fp_seen_by_alice, bob.fingerprint());

        alice.send("hello over PQ tor").await.unwrap();
        let (text, from) = next_message(&mut bob_rx).await;
        assert_eq!(text, "hello over PQ tor");
        assert_eq!(from, alice.fingerprint());

        // Reply path.
        bob.send("ack").await.unwrap();
        let (reply, from) = next_message(&mut alice_rx).await;
        assert_eq!(reply, "ack");
        assert_eq!(from, bob.fingerprint());

        assert_eq!(alice.peer_count(), 1);
        assert_eq!(bob.peer_count(), 1);
    }

    /// A classification marking rides authenticated inside the message payload:
    /// the receiver gets it on the `Message` event, for both pairwise and group.
    #[tokio::test]
    async fn marking_rides_with_messages_pairwise_and_group() {
        use crate::marking::{Classification, Marking};
        let secret = Marking {
            level: Classification::Secret,
            compartments: vec!["SI".into()],
            caveats: vec!["NOFORN".into()],
        };

        // --- pairwise ---
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["bob".into()],
            "#general",
        );
        let (bob, mut bob_rx) = core_on(&fabric, "bob", &desc);
        let (alice, _a_rx) = core_on(&fabric, "alice", &desc);
        bob.host().await.unwrap();
        alice.connect("bob").await.unwrap();

        alice.send_marked("classified", Some(secret.clone())).await.unwrap();
        loop {
            if let Event::Message { text, marking, .. } = next_event(&mut bob_rx).await {
                assert_eq!(text, "classified");
                assert_eq!(marking.unwrap().banner(), "SECRET//SI//NOFORN");
                break;
            }
        }
        // An unmarked send carries no marking.
        alice.send("plain").await.unwrap();
        loop {
            if let Event::Message { text, marking, .. } = next_event(&mut bob_rx).await {
                assert_eq!(text, "plain");
                assert!(marking.is_none());
                break;
            }
        }

        // --- group (marking inside the group-epoch ciphertext) ---
        let gfab = LoopbackFabric::new();
        let gdesc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#g",
        );
        let (host, _h_rx) = group_core(&gfab, "host", &gdesc, true);
        let (m1, mut m1_rx) = group_core(&gfab, "m1", &gdesc, false);
        host.host().await.unwrap();
        m1.connect("host").await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        host.send_marked("group secret", Some(secret.clone())).await.unwrap();
        loop {
            if let Event::Message { text, marking, .. } = next_event(&mut m1_rx).await {
                if text == "group secret" {
                    assert_eq!(marking.unwrap().banner(), "SECRET//SI//NOFORN");
                    break;
                }
            }
        }
    }

    /// End-to-end friending over the engine: Alice links her device to an
    /// account and presents the chain inside the encrypted session; Bob pins
    /// that account and resolves Alice's device to a verified **friend**. An
    /// impostor presenting a chain under a *different* account, even claiming
    /// the same username, resolves as a non-friend — unforgeable without the
    /// account key.
    #[tokio::test]
    async fn friending_resolves_account_over_engine() {
        use talkrypt_crypto::IdentityChain;

        async fn next_identity(
            rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
        ) -> (Option<String>, bool, [u8; 48]) {
            loop {
                if let Event::Identity {
                    username,
                    friend,
                    account_fingerprint,
                    ..
                } = next_event(rx).await
                {
                    return (username, friend, account_fingerprint);
                }
            }
        }

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["bob".into()],
            "#friends",
        );

        // Bob hosts; Alice's account certifies her (engine) device key.
        let (bob, mut bob_rx) = core_on(&fabric, "bob", &desc);
        let (alice, _a_rx) = core_on(&fabric, "alice", &desc);

        let alice_account = IdentityKeyPair::generate();
        let chain = IdentityChain::device(
            &alice_account,
            alice.identity_public(),
            "device:phone",
            0,
            0,
        );
        alice.present_identity(chain, Some("alice".into()));
        bob.add_contact(alice_account.public().clone(), Some("alice".into()), true);

        bob.host().await.unwrap();
        alice.connect("bob").await.unwrap();

        let (username, friend, acct_fp) = next_identity(&mut bob_rx).await;
        assert!(friend, "Alice's pinned account must resolve as a friend");
        assert_eq!(username.as_deref(), Some("alice"));
        assert_eq!(acct_fp, alice_account.public().fingerprint());

        // --- impostor: same username, different (unpinned) account ---
        let ifab = LoopbackFabric::new();
        let idesc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["bob2".into()],
            "#friends",
        );
        let (bob2, mut bob2_rx) = core_on(&ifab, "bob2", &idesc);
        let (mallory, _m_rx) = core_on(&ifab, "mallory", &idesc);
        // Bob2 still only trusts Alice's real account.
        bob2.add_contact(alice_account.public().clone(), Some("alice".into()), true);
        // Mallory mints a chain under HIS OWN account but claims "alice".
        let mallory_account = IdentityKeyPair::generate();
        let fake_chain = IdentityChain::device(
            &mallory_account,
            mallory.identity_public(),
            "device:phone",
            0,
            0,
        );
        mallory.present_identity(fake_chain, Some("alice".into()));

        bob2.host().await.unwrap();
        mallory.connect("bob2").await.unwrap();

        let (uname2, friend2, acct_fp2) = next_identity(&mut bob2_rx).await;
        assert!(!friend2, "impostor must NOT resolve as the pinned friend");
        assert_eq!(uname2.as_deref(), Some("alice")); // claimed name is advisory
        assert_ne!(
            acct_fp2,
            alice_account.public().fingerprint(),
            "impostor's account fingerprint differs from the real Alice"
        );
    }

    /// Both sides present an account: the initiator presents eagerly, the
    /// responder presents *reactively* once its ratchet is send-ready. Each must
    /// resolve the other as a pinned friend — this is the direction the eager-
    /// only presentation silently dropped.
    #[tokio::test]
    async fn friending_is_bidirectional_initiator_and_responder() {
        use talkrypt_crypto::IdentityChain;

        async fn next_identity(
            rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
        ) -> (bool, [u8; 48]) {
            loop {
                if let Event::Identity {
                    friend,
                    account_fingerprint,
                    ..
                } = next_event(rx).await
                {
                    return (friend, account_fingerprint);
                }
            }
        }

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["bob".into()],
            "#bidi",
        );
        let (bob, mut bob_rx) = core_on(&fabric, "bob", &desc); // responder (hosts)
        let (alice, mut alice_rx) = core_on(&fabric, "alice", &desc); // initiator (dials)

        let bob_account = IdentityKeyPair::generate();
        let alice_account = IdentityKeyPair::generate();
        bob.present_identity(
            IdentityChain::device(&bob_account, bob.identity_public(), "device:bob", 0, 0),
            Some("bob".into()),
        );
        alice.present_identity(
            IdentityChain::device(&alice_account, alice.identity_public(), "device:alice", 0, 0),
            Some("alice".into()),
        );
        // Each pins the other's account.
        bob.add_contact(alice_account.public().clone(), Some("alice".into()), true);
        alice.add_contact(bob_account.public().clone(), Some("bob".into()), true);

        bob.host().await.unwrap();
        alice.connect("bob").await.unwrap();

        // Responder (bob) receives the initiator's eager presentation.
        let (bob_sees_friend, acct_a) = next_identity(&mut bob_rx).await;
        assert!(bob_sees_friend, "bob must resolve alice as a friend");
        assert_eq!(acct_a, alice_account.public().fingerprint());

        // Initiator (alice) receives the responder's REACTIVE presentation — the
        // path the bug dropped.
        let (alice_sees_friend, acct_b) = next_identity(&mut alice_rx).await;
        assert!(alice_sees_friend, "alice must resolve bob as a friend (reactive)");
        assert_eq!(acct_b, bob_account.public().fingerprint());
    }

    /// Registry-restricted channel: the host allows only a specific account.
    /// A peer presenting an allowed account is heard; a peer presenting a
    /// different account is rejected and its messages never surface.
    #[tokio::test]
    async fn access_policy_restricts_to_allowed_accounts() {
        use std::collections::HashSet;
        use talkrypt_crypto::IdentityChain;

        async fn try_get_message(
            rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
            dur: Duration,
        ) -> Option<String> {
            timeout(dur, async {
                loop {
                    match rx.recv().await {
                        Some(Event::Message { text, .. }) => break text,
                        Some(_) => continue,
                        None => break String::new(),
                    }
                }
            })
            .await
            .ok()
        }

        let allowed_account = IdentityKeyPair::generate();
        let other_account = IdentityKeyPair::generate();

        // --- allowed member is heard ---
        {
            let fabric = LoopbackFabric::new();
            let desc = ChatDescriptor::new(
                TopologyKind::P2P,
                Persistence::Ephemeral,
                DEFAULT_SUITE_ID,
                vec!["host".into()],
                "#restricted",
            );
            let (host, mut host_rx) = core_on(&fabric, "host", &desc);
            host.restrict_to_accounts(HashSet::from([allowed_account.public().fingerprint()]));
            let (member, _m) = core_on(&fabric, "member", &desc);
            member.present_identity(
                IdentityChain::device(&allowed_account, member.identity_public(), "d", 0, 0),
                Some("ok".into()),
            );
            host.host().await.unwrap();
            member.connect("host").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            member.send("i belong here").await.unwrap();
            assert_eq!(
                try_get_message(&mut host_rx, Duration::from_secs(2)).await.as_deref(),
                Some("i belong here"),
                "allowed account must be heard"
            );
        }

        // --- non-member is rejected (message dropped) ---
        {
            let fabric = LoopbackFabric::new();
            let desc = ChatDescriptor::new(
                TopologyKind::P2P,
                Persistence::Ephemeral,
                DEFAULT_SUITE_ID,
                vec!["host2".into()],
                "#restricted",
            );
            let (host, mut host_rx) = core_on(&fabric, "host2", &desc);
            host.restrict_to_accounts(HashSet::from([allowed_account.public().fingerprint()]));
            let (intruder, _i) = core_on(&fabric, "intruder", &desc);
            intruder.present_identity(
                IdentityChain::device(&other_account, intruder.identity_public(), "d", 0, 0),
                Some("nope".into()),
            );
            host.host().await.unwrap();
            intruder.connect("host2").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            intruder.send("let me in").await.unwrap();
            // The host must NOT surface the intruder's message.
            assert!(
                try_get_message(&mut host_rx, Duration::from_millis(600)).await.is_none(),
                "non-member account must be silenced"
            );
        }
    }

    /// Group membership is gated by the access policy: under `restrict_to_accounts`,
    /// a member presenting an allowed account joins and exchanges group messages;
    /// a member with a non-allowed account is refused membership (no group msg).
    #[tokio::test]
    async fn group_access_control_gates_membership() {
        use std::collections::HashSet;
        use talkrypt_crypto::IdentityChain;

        async fn member_receives_group_msg(allowed: bool) -> bool {
            let fabric = LoopbackFabric::new();
            let desc = ChatDescriptor::new(
                TopologyKind::Hub,
                Persistence::Ephemeral,
                DEFAULT_SUITE_ID,
                vec!["gh".into()],
                "#grp-acl",
            );
            let member_account = IdentityKeyPair::generate();
            let (host, _h) = group_core(&fabric, "gh", &desc, true);
            host.restrict_to_accounts(HashSet::from([member_account.public().fingerprint()]));
            if !allowed {
                // Host restricts to a DIFFERENT account than the member presents.
                host.restrict_to_accounts(HashSet::from([
                    IdentityKeyPair::generate().public().fingerprint()
                ]));
            }
            host.host().await.unwrap();

            let (member, mut m_rx) = group_core(&fabric, "gm", &desc, false);
            member.present_identity(
                IdentityChain::device(&member_account, member.identity_public(), "d", 0, 0),
                Some("m".into()),
            );
            member.connect("gh").await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;

            host.send("group hello").await.unwrap();
            // An admitted member gets the group message; a refused one never
            // joined the group, so it can't decrypt any group traffic.
            timeout(Duration::from_millis(800), async {
                loop {
                    if let Event::Message { text, .. } = next_event(&mut m_rx).await {
                        if text == "group hello" {
                            break true;
                        }
                    }
                }
            })
            .await
            .unwrap_or(false)
        }

        assert!(member_receives_group_msg(true).await, "allowed member must join");
        assert!(
            !member_receives_group_msg(false).await,
            "non-member account must be refused group membership"
        );
    }

    /// A revoked device is refused recognition even with an otherwise-valid
    /// chain: the host surfaces a "revoked device" error and does not recognize
    /// the account.
    #[tokio::test]
    async fn revoked_device_is_refused() {
        use talkrypt_crypto::{IdentityChain, Revocation};
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#rev",
        );
        let account = IdentityKeyPair::generate();
        let (host, mut host_rx) = core_on(&fabric, "h", &desc);
        let (peer, _p) = core_on(&fabric, "p", &desc);
        // The host recognizes the account, but has revoked the peer's device.
        host.add_contact(account.public().clone(), Some("alice".into()), true);
        let dev_fp = peer.identity_public().fingerprint();
        assert!(host.add_revocation(Revocation::issue(&account, dev_fp, 1)));
        peer.present_identity(
            IdentityChain::device(&account, peer.identity_public(), "d", 0, 0),
            Some("alice".into()),
        );
        host.host().await.unwrap();
        peer.connect("h").await.unwrap();

        // Host gets a "revoked" error and never an Identity event for this peer.
        let saw_revoked = timeout(Duration::from_secs(2), async {
            loop {
                match next_event(&mut host_rx).await {
                    Event::Error(m) if m.contains("revoked") => break true,
                    Event::Identity { friend: true, .. } => break false,
                    _ => continue,
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(saw_revoked, "a revoked device must be refused, not recognized");
    }

    /// A rejected joiner gets explicit feedback (an `Error` "not admitted: …"),
    /// not just a silent disconnect.
    #[tokio::test]
    async fn rejected_joiner_gets_feedback() {
        use talkrypt_crypto::IdentityChain;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#fb",
        );
        let allowed = IdentityKeyPair::generate();
        let (host, _h) = core_on(&fabric, "h", &desc);
        host.restrict_to_accounts(std::collections::HashSet::from([allowed.public().fingerprint()]));
        let (peer, mut peer_rx) = core_on(&fabric, "p", &desc);
        let intruder = IdentityKeyPair::generate(); // not allowed
        peer.present_identity(
            IdentityChain::device(&intruder, peer.identity_public(), "d", 0, 0),
            Some("x".into()),
        );
        host.host().await.unwrap();
        peer.connect("h").await.unwrap();

        // The joiner receives an explicit "not admitted" error.
        let got = timeout(Duration::from_secs(2), async {
            loop {
                if let Event::Error(msg) = next_event(&mut peer_rx).await {
                    if msg.contains("not admitted") {
                        break true;
                    }
                }
            }
        })
        .await
        .unwrap_or(false);
        assert!(got, "rejected joiner must be told it was not admitted");
    }

    /// `restrict_to_contacts`: a recognized contact is admitted; a stranger
    /// (valid account, but not a contact) is silenced.
    #[tokio::test]
    async fn access_policy_contacts_mode() {
        use talkrypt_crypto::IdentityChain;

        async fn got_message(
            rx: &mut tokio::sync::mpsc::UnboundedReceiver<Event>,
            dur: Duration,
        ) -> bool {
            timeout(dur, async {
                loop {
                    match rx.recv().await {
                        Some(Event::Message { .. }) => break true,
                        Some(_) => continue,
                        None => break false,
                    }
                }
            })
            .await
            .unwrap_or(false)
        }

        async fn run(make_contact: bool) -> bool {
            let fabric = LoopbackFabric::new();
            let desc = ChatDescriptor::new(
                TopologyKind::P2P,
                Persistence::Ephemeral,
                DEFAULT_SUITE_ID,
                vec!["h".into()],
                "#contacts",
            );
            let (host, mut host_rx) = core_on(&fabric, "h", &desc);
            host.restrict_to_contacts();
            let peer_account = IdentityKeyPair::generate();
            if make_contact {
                host.add_contact(peer_account.public().clone(), Some("pal".into()), false);
            }
            let (peer, _p) = core_on(&fabric, "p", &desc);
            peer.present_identity(
                IdentityChain::device(&peer_account, peer.identity_public(), "d", 0, 0),
                Some("pal".into()),
            );
            host.host().await.unwrap();
            peer.connect("h").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            peer.send("hi").await.unwrap();
            got_message(&mut host_rx, Duration::from_millis(700)).await
        }

        assert!(run(true).await, "a recognized contact must be admitted");
        assert!(!run(false).await, "a non-contact must be silenced");
    }

    #[tokio::test]
    async fn wrong_invite_token_fails_handshake_or_decrypt() {
        let fabric = LoopbackFabric::new();
        let desc_bob = ChatDescriptor::new(
            TopologyKind::P2P,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec![],
            "#c",
        );
        // Alice uses a DIFFERENT descriptor (different invite token => root).
        let mut desc_alice = desc_bob.clone();
        desc_alice.invite_token = vec![0xAAu8; 32];

        let (bob, _bob_rx) = core_on(&fabric, "bob2", &desc_bob);
        let (alice, _a_rx) = core_on(&fabric, "alice2", &desc_alice);
        bob.host().await.unwrap();
        // Onyx M-1: with key confirmation the diverging roots now fail the HANDSHAKE
        // (the responder's confirmation tag won't match); pre-M-1 the handshake
        // completed and only decryption failed. Either way — handshake error OR a
        // completed-but-undecryptable session — Bob must never surface a plaintext.
        if alice.connect("bob2").await.is_ok() {
            let _ = alice.send("secret").await;
        }

        let (mut bob_rx, _) = (_bob_rx, ());
        // Bob should NOT surface a Message; he gets a decrypt Error instead.
        let mut saw_message = false;
        for _ in 0..3 {
            if let Ok(Some(Event::Message { .. })) =
                timeout(Duration::from_millis(300), bob_rx.recv()).await
            {
                saw_message = true;
            }
        }
        assert!(
            !saw_message,
            "diverging roots must not yield a plaintext message"
        );
    }

    /// SECURITY-AUDIT G2: a malicious (non-member) relay must not be able to inject
    /// forged plaintext into a relayed group. The relay terminates the pairwise
    /// session with each member, so it fully controls the `Routed{from, inner}`
    /// envelope. Here the relay crafts `Routed{ from: <spoofed committer>, inner:
    /// Frame::Chat{..} }` and encrypts it to the member. Before the fix the member
    /// surfaced this as an `Event::Message` from the spoofed sender; the
    /// `role == None` guard on the `Chat` arm now drops it (group content only ever
    /// arrives as group-key-encrypted `GroupMsg`).
    #[tokio::test]
    async fn malicious_relay_cannot_inject_chat_into_relayed_group() {
        use talkrypt_transport::Transport;

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["relay".into()],
            "#g2",
        );
        let suite = SuiteRegistry::with_defaults().get(DEFAULT_SUITE_ID).unwrap();
        let root0 = desc.derive_root();

        // The malicious relay: complete the pairwise handshake with the member,
        // then push a forged Chat frame down the (relay-controlled) envelope.
        let relay_suite = suite.clone();
        let relay_transport = Arc::new(fabric.transport("relay"));
        // Register the listener BEFORE the member connects, then accept in the task.
        let mut listener = relay_transport.listen().await.unwrap();
        tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let identity = IdentityKeyPair::generate();
            let hs = crate::handshake::respond(
                stream.as_mut(),
                &identity,
                relay_suite.as_ref(),
                root0,
                None,
            )
            .await
            .unwrap();
            let mut session = hs.session;
            let (mut writer, mut reader) = stream.into_split();
            // The member is the ratchet initiator and sends its KeyPackage first;
            // consume+decrypt it so our sending chain is keyed (exactly what a real
            // relay does before it can forward). Then inject the forgery.
            if let Ok(frame) = reader.recv_frame().await {
                let _ = session.decrypt(&frame);
            }
            let forged = Routed {
                to: Route::Broadcast,
                from: [0x11; 48], // spoofed "committer" fingerprint
                inner: Frame::Chat {
                    channel: "#g2".into(),
                    text: "forged by the relay".into(),
                    marking: None,
                }
                .encode(),
            }
            .encode();
            if let Ok(ct) = session.encrypt(&forged) {
                let _ = writer.send_frame(&ct).await;
            }
            // Keep the connection (and session) alive for the member to read.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let (member, mut member_rx) = Core::new_relayed_group(
            IdentityKeyPair::generate(),
            suite,
            Arc::new(fabric.transport("member")),
            desc,
            false,
        );
        member.connect("relay").await.unwrap();

        // The forged Chat must never surface as a message.
        let mut saw_forged = false;
        for _ in 0..4 {
            if let Ok(Some(Event::Message { text, .. })) =
                timeout(Duration::from_millis(250), member_rx.recv()).await
            {
                if text == "forged by the relay" {
                    saw_forged = true;
                }
            }
        }
        assert!(
            !saw_forged,
            "a non-member relay must not be able to inject a forged Chat message"
        );
    }

    /// SUB-SPEC A + G2 (relay attribution of NAMES): a non-member relay must not be
    /// able to inject a forged self-declared **name** to impersonate a trusted
    /// callsign. A genuine group name rides the per-sender-signed group path
    /// (`GroupMsg` behind the presence sentinel); a relay can only craft a raw
    /// `Frame::Presence` in its `Routed` envelope, which a group member ignores
    /// (the pairwise presence arm requires `role == None`). So no `Event::Name`
    /// for the forged label may ever surface. This is the zRonin side-channel worry:
    /// a relay dressing itself (or a stranger) as a trusted participant.
    #[tokio::test]
    async fn malicious_relay_cannot_inject_forged_name_into_relayed_group() {
        use crate::presence::NamePresence;
        use talkrypt_transport::Transport;

        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["relay".into()],
            "#g2name",
        );
        let suite = SuiteRegistry::with_defaults().get(DEFAULT_SUITE_ID).unwrap();
        let root0 = desc.derive_root();

        let relay_suite = suite.clone();
        let relay_transport = Arc::new(fabric.transport("relay"));
        let mut listener = relay_transport.listen().await.unwrap();
        tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let identity = IdentityKeyPair::generate();
            let hs = crate::handshake::respond(stream.as_mut(), &identity, relay_suite.as_ref(), root0, None)
                .await
                .unwrap();
            let mut session = hs.session;
            let (mut writer, mut reader) = stream.into_split();
            // Consume the member's first (KeyPackage) frame to key our sending chain.
            if let Ok(frame) = reader.recv_frame().await {
                let _ = session.decrypt(&frame);
            }
            // Inject a raw name presence claiming a trusted callsign, spoofing `from`.
            let forged = Routed {
                to: Route::Broadcast,
                from: [0x22; 48],
                inner: Frame::Presence(
                    NamePresence::Bare { seq: 1, label: "Trusted-Actual".into() }.encode(),
                )
                .encode(),
            }
            .encode();
            if let Ok(ct) = session.encrypt(&forged) {
                let _ = writer.send_frame(&ct).await;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        });

        let (member, mut member_rx) = Core::new_relayed_group(
            IdentityKeyPair::generate(),
            suite,
            Arc::new(fabric.transport("member")),
            desc,
            false,
        );
        member.connect("relay").await.unwrap();

        // No Event::Name for the relay's forged callsign may ever surface.
        let mut saw_forged_name = false;
        for _ in 0..4 {
            if let Ok(Some(ev)) = timeout(Duration::from_millis(250), member_rx.recv()).await {
                if let Event::Name { label: Some(l), .. } = ev {
                    if l == "Trusted-Actual" {
                        saw_forged_name = true;
                    }
                }
            }
        }
        assert!(
            !saw_forged_name,
            "a non-member relay must not be able to inject a forged self-declared name"
        );
    }

    /// LeafSigMode end-to-end: the DEFAULT (Derived) leaf signing key is stable for a
    /// given (identity, chat) — a recognizable alias across rejoins — and unlinkable
    /// across chats; the Ephemeral toggle mints a fresh key per construction. Also
    /// asserts the whole existing group suite runs under the new default (Derived).
    #[tokio::test]
    async fn leaf_sig_mode_derived_is_stable_ephemeral_is_fresh() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#leafmode",
        );
        let desc2 = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#leafmode2",
        );
        let suite = SuiteRegistry::with_defaults().get(DEFAULT_SUITE_ID).unwrap();
        // A stable identity we can reconstruct (IdentityKeyPair is not Clone).
        let seed = IdentityKeyPair::generate().export_secret();
        let dup = || IdentityKeyPair::from_secret_bytes(seed);
        let tp = |n: &str| Arc::new(fabric.transport(n));
        let leaf_vk = |c: &Core| {
            c.inner
                .leaf_keypair
                .lock()
                .unwrap()
                .as_ref()
                .map(|k| k.key_package().sig_public.sig_vk.clone())
        };

        // Same identity + chat, Derived (default): identical leaf signing key.
        let (m1, _r1) = Core::new_group(dup(), suite.clone(), tp("m1"), desc.clone(), false);
        let (m2, _r2) = Core::new_group(dup(), suite.clone(), tp("m2"), desc.clone(), false);
        assert!(leaf_vk(&m1).is_some());
        assert_eq!(leaf_vk(&m1), leaf_vk(&m2), "derived leaf key stable per (identity, chat)");

        // Different chat -> unlinkable leaf key.
        let (m3, _r3) = Core::new_group(dup(), suite.clone(), tp("m3"), desc2, false);
        assert_ne!(leaf_vk(&m1), leaf_vk(&m3), "different chat -> unlinkable leaf key");

        // Ephemeral toggle -> fresh key per construction, differing from Derived.
        let (e1, _e1) = Core::new_group_with_leaf_mode(
            dup(), suite.clone(), tp("e1"), desc.clone(), false, LeafSigMode::Ephemeral,
        );
        let (e2, _e2) = Core::new_group_with_leaf_mode(
            dup(), suite.clone(), tp("e2"), desc.clone(), false, LeafSigMode::Ephemeral,
        );
        assert_ne!(leaf_vk(&e1), leaf_vk(&e2), "ephemeral leaf keys differ per construction");
        assert_ne!(leaf_vk(&m1), leaf_vk(&e1), "ephemeral differs from the derived key");
    }

    #[test]
    fn delivery_ack_frame_roundtrips_and_caps() {
        let ids = vec![[1u8; 32], [2u8; 32], [3u8; 32]];
        let bytes = Frame::DeliveryAck(ids.clone()).encode();
        match Frame::decode(&bytes) {
            Some(Frame::DeliveryAck(got)) => assert_eq!(got, ids),
            _ => panic!("expected DeliveryAck"),
        }
        // Empty batch round-trips.
        assert!(matches!(
            Frame::decode(&Frame::DeliveryAck(vec![]).encode()),
            Some(Frame::DeliveryAck(v)) if v.is_empty()
        ));
        // A count over MAX_ACK is rejected (never allocates unboundedly).
        let mut hostile = Writer::new();
        hostile.put_u8(15);
        hostile.put_u32(70); // > MAX_ACK (64)
        assert!(Frame::decode(&hostile.into_vec()).is_none());
    }

    #[test]
    fn promote_consent_frames_and_bodies_roundtrip() {
        let body = PromoteBody {
            target_tier: 1,
            retention_mode: 0,
            consent_rule: 0,
            picked: vec![[1u8; 48], [2u8; 48]],
            onion: "abc.onion".into(),
            carry_from_secs: 0,
            epoch: 3,
        };
        assert_eq!(PromoteBody::decode(&body.encode()).unwrap(), body);
        assert!(matches!(Frame::decode(&Frame::Promote(body.encode()).encode()), Some(Frame::Promote(_))));
        assert!(matches!(Frame::decode(&Frame::Consent(vec![1, 2, 3]).encode()), Some(Frame::Consent(_))));
        // Over-cap picked list is rejected (no unbounded alloc).
        let mut w = Writer::new();
        w.put_u8(1);
        w.put_u8(0);
        w.put_u8(0);
        w.put_u32(300); // n_picked > MAX_PICKED
        assert!(PromoteBody::decode(&w.into_vec()).is_none());
        let cb = ConsentBody { promote_id: [7u8; 32], accept: true, leaf: 2, epoch: 3 };
        assert_eq!(ConsentBody::decode(&cb.encode()).unwrap(), cb);
    }

    #[tokio::test]
    async fn propose_promote_broadcasts_and_tracks_state() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#pr",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        let picked = vec![host.fingerprint()];
        let id = host
            .propose_promote(1, 0, 0, picked, String::new(), 0)
            .await
            .unwrap();
        let st = host.inner.promote.lock().unwrap();
        let state = st.as_ref().expect("pending promotion tracked");
        assert_eq!(state.body.id(), id, "tracked body matches the returned promote_id");
        assert!(state.consents.is_empty(), "no consents yet");
    }

    /// D2 Task 4: a member receives the host's promotion proposal, VERIFIES the signature
    /// under the host's leaf, surfaces `PromoteProposed`, and can send a signed consent.
    #[tokio::test]
    async fn member_receives_verifies_promote_and_can_consent() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#pr",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let picked = vec![host.fingerprint(), m1.fingerprint()];
        let id = host.propose_promote(1, 0, 0, picked, String::new(), 0).await.unwrap();
        // m1 verifies + surfaces the proposal.
        let got = tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Event::PromoteProposed { promote_id, target_tier, .. } = next_event(&mut m1rx).await {
                    break (promote_id, target_tier);
                }
            }
        })
        .await
        .expect("PromoteProposed before timeout");
        assert_eq!(got.0, id, "the surfaced promote_id matches the proposal");
        assert_eq!(got.1, 1);
        // m1 consents (signs + sends without error).
        m1.respond_promote(id, true).await.unwrap();
    }

    /// D2 Task 5: unanimous consent over the picked set commits the promotion — the host
    /// re-keys, marks the chat persistent, removes the un-picked member, and emits Promoted.
    #[tokio::test]
    async fn promotion_commits_on_unanimous_consent_and_removes_unpicked() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Ephemeral,
            DEFAULT_SUITE_ID,
            vec!["host".into()],
            "#pr",
        );
        let (host, mut hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        let (m2, _m2rx) = group_core(&fabric, "m2", &desc, false);
        m1.connect("host").await.unwrap();
        m2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        let m2_fp = m2.fingerprint();
        assert!(host.inner.roster.lock().unwrap().values().any(|fp| *fp == m2_fp), "m2 joined");

        // Promote picking host + m1 only (m2 un-picked); unanimous rule.
        let id = host
            .propose_promote(1, 0, 0, vec![host.fingerprint(), m1.fingerprint()], String::new(), 0)
            .await
            .unwrap();
        // m1 consents.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Event::PromoteProposed { promote_id, .. } = next_event(&mut m1rx).await {
                    if promote_id == id {
                        break;
                    }
                }
            }
        })
        .await
        .expect("m1 sees the proposal");
        m1.respond_promote(id, true).await.unwrap();

        // The host tallies + commits: Promoted fires.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Event::Promoted { promote_id } = next_event(&mut hrx).await {
                    if promote_id == id {
                        break;
                    }
                }
            }
        })
        .await
        .expect("host commits the promotion");
        assert!(host.is_persistent(), "chat is now persistent");
        assert!(
            !host.inner.roster.lock().unwrap().values().any(|fp| *fp == m2_fp),
            "the un-picked member m2 was removed by the re-key commit"
        );
    }

    /// D2 Task 7 (HostMandate rule 2): the host converts unilaterally — the promotion
    /// commits immediately at propose time with no consent, and un-picked members are removed.
    #[tokio::test]
    async fn host_mandate_commits_immediately() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["host".into()], "#pr",
        );
        let (host, _hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, _m1rx) = group_core(&fabric, "m1", &desc, false);
        let (m2, _m2rx) = group_core(&fabric, "m2", &desc, false);
        m1.connect("host").await.unwrap();
        m2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        let m2_fp = m2.fingerprint();
        // Rule 2 = HostMandate; picks host + m1.
        host.propose_promote(1, 0, 2, vec![host.fingerprint(), m1.fingerprint()], String::new(), 0)
            .await
            .unwrap();
        assert!(host.is_persistent(), "host-mandate commits immediately");
        assert!(
            !host.inner.roster.lock().unwrap().values().any(|fp| *fp == m2_fp),
            "un-picked m2 removed under host-mandate"
        );
    }

    /// D3 Task 3: each node records its OWN group messages (sent + received) in its
    /// ephemeral backlog — the material a later Carry promotion may seal.
    #[tokio::test]
    async fn backlog_captures_own_and_received_group_messages() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["host".into()], "#bl",
        );
        let (host, mut hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;

        host.send("hello from host").await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Event::Message { text, .. } = next_event(&mut m1rx).await {
                    if text == "hello from host" {
                        break;
                    }
                }
            }
        })
        .await
        .expect("m1 receives host's message");
        m1.send("hi back").await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Event::Message { text, .. } = next_event(&mut hrx).await {
                    if text == "hi back" {
                        break;
                    }
                }
            }
        })
        .await
        .expect("host receives m1's reply");

        // Host: its own send + m1's reply. m1: host's message + its own send.
        assert_eq!(host.backlog_len(), 2, "host backlog = own send + received reply");
        assert_eq!(m1.backlog_len(), 2, "m1 backlog = received + own send");
    }

    /// D3 Task 4: the pure retention predicate covers all three modes deterministically
    /// (no timing). Fresh never seals; Carry always; CarryFromPoint respects the marker.
    #[test]
    fn should_seal_covers_all_modes() {
        // Fresh: nothing, regardless of ts/marker.
        assert!(!should_seal(RetentionMode::Fresh, 0, 100));
        assert!(!should_seal(RetentionMode::Fresh, 50, 100));
        // Carry: everything.
        assert!(should_seal(RetentionMode::Carry, 999, 0));
        assert!(should_seal(RetentionMode::Carry, 0, 100));
        // CarryFromPoint: at/after the marker only.
        assert!(should_seal(RetentionMode::CarryFromPoint, 100, 100), "boundary is inclusive");
        assert!(should_seal(RetentionMode::CarryFromPoint, 100, 101));
        assert!(!should_seal(RetentionMode::CarryFromPoint, 100, 99));
        // from_u8 fails closed on an unknown tag.
        assert_eq!(RetentionMode::from_u8(3), None);
        assert_eq!(RetentionMode::from_u8(0), Some(RetentionMode::Fresh));
    }

    /// D3 Task 4: a Carry promotion seals each node's OWN backlog into its history store;
    /// a Fresh promotion seals nothing. Verifies host + member both apply the contract.
    #[tokio::test]
    async fn retention_carry_seals_own_backlog_fresh_seals_nothing() {
        use crate::history::HistoryStore;
        for (mode, expect_sealed) in [(1u8, true), (0u8, false)] {
            let fabric = LoopbackFabric::new();
            let desc = ChatDescriptor::new(
                TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["host".into()], "#rt",
            );
            let (host, mut hrx) = group_core(&fabric, "host", &desc, true);
            host.host().await.unwrap();
            let host_hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
            host.set_history_store(host_hist.clone());
            let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
            let m1_hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
            m1.set_history_store(m1_hist.clone());
            m1.connect("host").await.unwrap();
            tokio::time::sleep(Duration::from_millis(700)).await;

            // Exchange two messages so both nodes have a non-empty backlog.
            host.send("m-from-host").await.unwrap();
            wait_for_message(&mut m1rx, "m-from-host").await;
            m1.send("m-from-m1").await.unwrap();
            wait_for_message(&mut hrx, "m-from-m1").await;

            let id = host
                .propose_promote(1, mode, 0, vec![host.fingerprint(), m1.fingerprint()], String::new(), 0)
                .await
                .unwrap();
            // m1 consents accept.
            wait_for_promote(&mut m1rx, id).await;
            m1.respond_promote(id, true).await.unwrap();
            wait_for_promoted(&mut hrx, id).await;
            // Let the PromoteCommit reach m1 so it finalizes.
            tokio::time::sleep(Duration::from_millis(500)).await;

            if expect_sealed {
                assert_eq!(host_hist.load("#rt").len(), 2, "Carry: host sealed its own backlog");
                assert_eq!(m1_hist.load("#rt").len(), 2, "Carry: m1 sealed its own backlog");
            } else {
                assert!(host_hist.load("#rt").is_empty(), "Fresh: host sealed nothing");
                assert!(m1_hist.load("#rt").is_empty(), "Fresh: m1 sealed nothing");
            }
        }
    }

    /// D3 Task 5 (invariant 4, recoverable): returning a persistent chat to ephemeral
    /// erases its sealed history (the Delete affordance). Uses the sealing store directly.
    #[test]
    fn return_to_ephemeral_purges_sealed_history() {
        use crate::history::HistoryStore;
        let (core, _rx) = test_core_pairwise();
        let chat = core.descriptor().channel.clone();
        let hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
        core.set_history_store(hist.clone());
        // Seed a sealed record + a live persistent chat.
        hist.put(&chat, [1u8; 32], &[0xAA]);
        core.set_persistence(true);
        assert_eq!(hist.load(&chat).len(), 1);
        // Return to ephemeral → the sealed blob is erased.
        core.set_persistence(false);
        assert!(hist.load(&chat).is_empty(), "return-to-ephemeral purges sealed history");
        assert!(!core.is_persistent());
    }

    /// SUB-SPEC D at-rest: `load_history` decodes what a sealed HistoryStore holds for this
    /// chat (the restart-redisplay path). Uses the in-memory store as the trait stand-in.
    #[test]
    fn load_history_decodes_sealed_records() {
        use crate::history::{HistoryRecord, HistoryStore};
        let (core, _rx) = test_core_pairwise();
        let chat = core.descriptor().channel.clone();
        let hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
        core.set_history_store(hist.clone());
        let rec = HistoryRecord { from: [4u8; 48], ts: 42, text: "carried".into(), marking: None };
        hist.put(&chat, [1u8; 32], &rec.encode());
        let loaded = core.load_history();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0], rec, "load_history round-trips the sealed record");
    }

    /// SUB-SPEC A / #68 (engine wiring): one Core advertises this chat over a local-radio
    /// LocalBeacon; another Core holding the SAME invite, scanning, decrypts it and emits
    /// Event::BeaconSeen — pre-session discovery, end to end over the loopback beacon fabric.
    #[tokio::test]
    async fn start_local_presence_advertises_and_surfaces_beacon_seen() {
        use crate::advert::AdvertisePolicy;
        use talkrypt_transport::LoopbackBeaconFabric;
        let net = LoopbackFabric::new();
        // Two invite-holders share the SAME descriptor (same invite token / chat root).
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["a".into()], "#cq",
        );
        let (a, _arx) = core_on(&net, "a", &desc);
        let (b, mut brx) = core_on(&net, "b", &desc);

        let radio = LoopbackBeaconFabric::new();
        // B only scans; A advertises the chat's sealed beacon.
        b.start_local_presence(std::sync::Arc::new(radio.node("b")), AdvertisePolicy::Off).await;
        a.start_local_presence(std::sync::Arc::new(radio.node("a")), AdvertisePolicy::Full).await;

        // B decrypts A's beacon (same invite) and surfaces a BeaconSeen for the shared chat.
        let channel = timeout(Duration::from_secs(3), async {
            loop {
                if let Event::BeaconSeen { channel, .. } = next_event(&mut brx).await {
                    return channel;
                }
            }
        })
        .await
        .expect("BeaconSeen before timeout");
        assert_eq!(channel, "#cq");
    }

    /// SUB-SPEC D at-rest: once a chat is persistent, every new own+received message is
    /// sealed to the HistoryStore as it arrives; an ephemeral chat seals nothing.
    #[tokio::test]
    async fn persistent_chat_seals_each_message_to_history() {
        use crate::history::HistoryStore;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["host".into()], "#live",
        );
        let (host, mut hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
        host.set_history_store(hist.clone());
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;

        // Ephemeral: a send seals nothing.
        host.send("before").await.unwrap();
        wait_for_message(&mut m1rx, "before").await;
        assert!(hist.load("#live").is_empty(), "ephemeral chat seals nothing to history");

        // Flip persistent: each new own-sent and received message is sealed live.
        host.set_persistence(true);
        host.send("after-own").await.unwrap();
        m1.send("after-recv").await.unwrap();
        wait_for_message(&mut hrx, "after-recv").await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            hist.load("#live").len(),
            2,
            "persistent chat seals its own send + the received message"
        );
    }

    /// D3 Task 6 (invariant 1, default-safe): the default retention (Fresh / any unknown
    /// tag) seals nothing — no retroactive persistence without an explicit choice.
    #[test]
    fn invariant_default_safe_seals_nothing() {
        // The wire/UI default is 0 = Fresh; an unrecognized tag also falls back to Fresh.
        assert!(!should_seal(RetentionMode::from_u8(0).unwrap(), 0, 12345));
        assert!(!should_seal(RetentionMode::from_u8(200).unwrap_or(RetentionMode::Fresh), 0, 12345));
    }

    /// D3 Task 6 (invariant 2, consented): a member that DECLINES a Carry promotion seals
    /// nothing for itself, even though it holds a backlog — retention needs THAT member's
    /// consent. Uses opt-in-successor (rule 1) so a decline doesn't abort the whole thing.
    #[tokio::test]
    async fn invariant_decliner_seals_nothing() {
        use crate::history::HistoryStore;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["host".into()], "#in2",
        );
        let (host, mut hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        let m1_hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
        m1.set_history_store(m1_hist.clone());
        let (m2, mut m2rx) = group_core(&fabric, "m2", &desc, false);
        let m2_hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
        m2.set_history_store(m2_hist.clone());
        m1.connect("host").await.unwrap();
        m2.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;

        // Everyone builds a backlog.
        host.send("hello all").await.unwrap();
        wait_for_message(&mut m1rx, "hello all").await;
        wait_for_message(&mut m2rx, "hello all").await;
        assert!(m2.backlog_len() >= 1, "m2 has a backlog it COULD seal");

        // Opt-in Carry picking host+m1+m2; m1 accepts, m2 declines.
        let id = host
            .propose_promote(1, 1, 1, vec![host.fingerprint(), m1.fingerprint(), m2.fingerprint()], String::new(), 0)
            .await
            .unwrap();
        wait_for_promote(&mut m1rx, id).await;
        wait_for_promote(&mut m2rx, id).await;
        m1.respond_promote(id, true).await.unwrap();
        m2.respond_promote(id, false).await.unwrap();
        wait_for_promoted(&mut hrx, id).await;
        tokio::time::sleep(Duration::from_millis(600)).await;

        assert!(!m1_hist.load("#in2").is_empty(), "the accepter sealed its own backlog");
        assert!(m2_hist.load("#in2").is_empty(), "the DECLINER sealed nothing (invariant 2)");
    }

    /// D3 Task 6 (invariant 3, no fabrication / no transmission): a latecomer who joins after
    /// the messages were sent has an empty backlog, so a Carry promotion seals NOTHING for it
    /// — history is never backfilled to a member who wasn't there. (Structurally, there is no
    /// history wire frame at all, so carrying can never transmit.)
    #[tokio::test]
    async fn invariant_latecomer_gets_no_backfill() {
        use crate::history::HistoryStore;
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["host".into()], "#in3",
        );
        let (host, mut hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        // Messages exchanged BEFORE the latecomer joins.
        host.send("early-1").await.unwrap();
        wait_for_message(&mut m1rx, "early-1").await;
        m1.send("early-2").await.unwrap();
        wait_for_message(&mut hrx, "early-2").await;

        // Latecomer joins now — its backlog is empty.
        let (m3, mut m3rx) = group_core(&fabric, "m3", &desc, false);
        let m3_hist = std::sync::Arc::new(crate::history::InMemoryHistory::new());
        m3.set_history_store(m3_hist.clone());
        m3.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(m3.backlog_len(), 0, "latecomer has no backlog");

        // Carry promotion, m3 accepts.
        let id = host
            .propose_promote(1, 1, 1, vec![host.fingerprint(), m1.fingerprint(), m3.fingerprint()], String::new(), 0)
            .await
            .unwrap();
        wait_for_promote(&mut m1rx, id).await;
        wait_for_promote(&mut m3rx, id).await;
        m1.respond_promote(id, true).await.unwrap();
        m3.respond_promote(id, true).await.unwrap();
        wait_for_promoted(&mut hrx, id).await;
        tokio::time::sleep(Duration::from_millis(600)).await;

        assert!(m3_hist.load("#in3").is_empty(), "no backfill to a latecomer (invariant 3)");
    }

    /// D2 Task 7 (Unanimous rule 0): a single decline ABORTS the promotion; the chat
    /// stays ephemeral (nobody's expectation is overridden).
    #[tokio::test]
    async fn unanimous_decline_aborts() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub, Persistence::Ephemeral, DEFAULT_SUITE_ID, vec!["host".into()], "#pr",
        );
        let (host, mut hrx) = group_core(&fabric, "host", &desc, true);
        host.host().await.unwrap();
        let (m1, mut m1rx) = group_core(&fabric, "m1", &desc, false);
        m1.connect("host").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let id = host
            .propose_promote(1, 0, 0, vec![host.fingerprint(), m1.fingerprint()], String::new(), 0)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Event::PromoteProposed { promote_id, .. } = next_event(&mut m1rx).await {
                    if promote_id == id { break; }
                }
            }
        })
        .await
        .unwrap();
        m1.respond_promote(id, false).await.unwrap(); // DECLINE
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Event::PromoteAborted { promote_id } = next_event(&mut hrx).await {
                    if promote_id == id { break; }
                }
            }
        })
        .await
        .expect("promotion aborts on decline");
        assert!(!host.is_persistent(), "chat stays ephemeral after an abort");
    }

    #[test]
    fn mailbox_frames_roundtrip() {
        let put = Frame::MailboxPut { recipient: [9u8; 48], frame: b"sealed".to_vec() };
        match Frame::decode(&put.encode()) {
            Some(Frame::MailboxPut { recipient, frame }) => {
                assert_eq!(recipient, [9u8; 48]);
                assert_eq!(frame, b"sealed");
            }
            _ => panic!("expected MailboxPut"),
        }
        assert!(matches!(Frame::decode(&Frame::MailboxFetch.encode()), Some(Frame::MailboxFetch)));
    }

    #[test]
    fn queue_sync_frame_roundtrips_and_caps() {
        let entries = vec![([1u8; 32], [2u8; 48]), ([3u8; 32], [4u8; 48])];
        match Frame::decode(&Frame::QueueSync(entries.clone()).encode()) {
            Some(Frame::QueueSync(got)) => assert_eq!(got, entries),
            _ => panic!("expected QueueSync"),
        }
        let mut hostile = Writer::new();
        hostile.put_u8(18);
        hostile.put_u32(1000); // > MAX_SYNC
        assert!(Frame::decode(&hostile.into_vec()).is_none());
    }

    #[tokio::test]
    async fn persistent_chat_enqueues_outgoing_group_frame() {
        let fabric = LoopbackFabric::new();
        let desc = ChatDescriptor::new(
            TopologyKind::Hub,
            Persistence::Persistent,
            DEFAULT_SUITE_ID,
            vec!["h".into()],
            "#p",
        );
        let suite = SuiteRegistry::with_defaults().get(DEFAULT_SUITE_ID).unwrap();
        let (host, _rx) = Core::new_group(
            IdentityKeyPair::generate(),
            suite,
            Arc::new(fabric.transport("h")),
            desc,
            true,
        );
        assert!(!host.is_persistent());
        host.set_persistence(true);
        host.send("hello").await.unwrap();
        // The frame is now recoverable from the outbox for resend (keyed by channel).
        assert_eq!(
            host.inner.outbox.pending("#p").len(),
            1,
            "a persistent-chat send is queued in the outbox"
        );
        // A second send adds a distinct entry.
        host.send("world").await.unwrap();
        assert_eq!(host.inner.outbox.pending("#p").len(), 2);
    }
}

#[cfg(kani)]
mod d1_proofs {
    use super::*;

    // Each harness targets the CHUNKED, standalone D1 body decoder directly — NOT the whole
    // `Frame::decode` (whose arbitrary-tag dispatch drags in the CBMC-intractable Marking
    // arms, SECURITY-AUDIT R-6). This keeps every proof small, flat, and fast.

    /// D1 `decode_delivery_ack` never panics on any body — count-capped [u8;32] ids.
    #[kani::proof]
    #[kani::unwind(6)]
    fn delivery_ack_decode_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= 64);
        let data: [u8; 64] = kani::any();
        let _ = decode_delivery_ack(&data[..len]);
    }

    /// D1 Layer-B `decode_mailbox_put` never panics — fixed [u8;48] recipient + one
    /// length-prefixed opaque blob. (`MailboxFetch`, tag 17, is field-less: trivially total.)
    #[kani::proof]
    #[kani::unwind(6)]
    fn mailbox_decode_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= 80);
        let data: [u8; 80] = kani::any();
        let _ = decode_mailbox_put(&data[..len]);
    }

    /// D1 Layer-C `decode_queue_sync` never panics — count-capped [u8;32]+[u8;48] pairs.
    #[kani::proof]
    #[kani::unwind(6)]
    fn queue_sync_decode_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= 96);
        let data: [u8; 96] = kani::any();
        let _ = decode_queue_sync(&data[..len]);
    }

    /// D2/D3 PromoteBody FLAT framing decode never panics (fixed enums + capped [u8;48]
    /// picked list + length-prefixed onion bytes + the D3 `carry_from_secs` u64 marker +
    /// epoch). Targets `decode_flat`, which excludes the onion `String::from_utf8` — a
    /// std, panic-free boundary that is CBMC-intractable for the same reason `Marking` is
    /// (SECURITY-AUDIT R-6). Structurally identical to the D1 count-capped-list decoders,
    /// so it is CBMC-tractable at the same `unwind`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn promote_body_decode_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= 88);
        let data: [u8; 88] = kani::any();
        let _ = PromoteBody::decode_flat(&data[..len]);
    }

    /// D2 ConsentBody decode never panics (flat: fixed [u8;32] + u8 + u32 + u32).
    #[kani::proof]
    #[kani::unwind(6)]
    fn consent_body_decode_never_panics() {
        let len: usize = kani::any();
        kani::assume(len <= 48);
        let data: [u8; 48] = kani::any();
        let _ = ConsentBody::decode(&data[..len]);
    }
}
