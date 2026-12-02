#![no_main]
//! Fuzz the engine `Frame` wire codec (tags 0-23) — the group/control-plane
//! decoder in `talkrypt-core`.
//!
//! Every `Frame` is parsed from untrusted wire bytes BEFORE any authentication:
//! `Frame::decode` runs pre-auth, and the device signature, invite-MAC, host
//! signature and BFT promotion quorum are all verified LATER, in the handlers
//! (`handle_join_request`, `handle_committer_handoff`, `handle_standby_designation`,
//! `handle_promotion_vote`). So a panic, over-read, or unbounded allocation in this
//! decoder is a remote DoS on every group member reachable over any bearer
//! (peer transport, gossip relay, or mesh carry).
//!
//! This closes AUD-FZ-1 from the pre-ship audit (plan 0006): the Oct-2026 pentest
//! and the existing fuzz targets predate the topology-resilience overhaul, which
//! added the four new attacker-reachable frames — tag 20 `JoinRequest`, 21
//! `CommitterHandoff`, 22 `StandbyDesignation`, 23 `PromotionVote`. CLAUDE.md:
//! every attacker-reachable decoder gets a fuzz target.
//!
//! Contract (asserted by the shim `talkrypt_core::engine::fuzz_decode_frame`):
//!   - arbitrary input never panics (decode returns `Option`, never unwraps), and
//!   - any frame that decodes round-trips: `decode(encode(decode(x))) == decode(x)`
//!     at the byte level (no wire ambiguity / silent truncation).
//!
//! Run: `cargo +nightly fuzz run engine_frame`

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // The shim decodes, and on success re-encodes and re-decodes, asserting the
    // byte-level round-trip. Returns whether the input decoded; we discard it —
    // the point is that neither branch may panic on hostile bytes.
    let _ = talkrypt_core::engine::fuzz_decode_frame(data);
});
