# External review — Onyx / Grok (2026-12-08)

Independent read-only defensive review by a third party ("Onyx", via Grok) of
`main` at the v1.0.0 prerelease tip. Reproduced findings register with talkrypt's
own verification and disposition. The reviewer explicitly asked us to **verify then
fix** H-1/M-1/L-1 (reasoned from code, not demonstrated).

Honest-scope invariant stands: NOT certified / accredited / audited. This register
tracks remediation; it is not an attestation.

## Verification status (talkrypt)

Verified against the actual code at this tip before remediation (not taken on faith):

| ID | Sev | Title | Verified? | Disposition |
|----|-----|-------|-----------|-------------|
| **H-1** | High | TreeKEM Welcome unauthenticated; `join_with_welcome` never checks `commit_sig`, host/leaf-0 key taken from the Welcome with no external anchor | ✅ CONFIRMED | ✅ **FIXED** — descriptor v8 carries `host_committer_key`; `join_with_welcome` now verifies the Welcome's `commit_sig` against that anchor (committer == host leaf, advertised key == anchor). Enforced when the invite carries the anchor (every v8+ invite, which the host now populates at group creation); legacy pre-v8 invites skip (soft migration, plan 0007). L-5 fixed in the same v8 bump. Test: `treekem::tests::h1_welcome_forged_by_non_host_is_rejected`. Follow-up: require the anchor for group invites once all clients emit v8; delegated-committer-to-new-joiner chain. |
| **M-1** | Med | Handshake identity sig not bound to session key; KEM contribution rides the unsigned first ratchet header; no key confirmation | ✅ CONFIRMED | ✅ **FIXED (Option A)** — handshake v3: (1) session root bound to the transcript hash (`bound_root`); (2) key-confirmation MAC in Resp/Confirm so a wrong token/password/anon fails the *handshake* (closes D-2); (3) the initiator signs a commitment to its first ratchet message's KEM contribution in `Confirm`, which the responder enforces on first receipt (`Session::prime_initiator`/`responder_bound`, suite `*_bound`) — so an on-path invite-holder cannot substitute the first message. Tests: `ratchet::tests::m1_responder_enforces_first_message_commitment`, `handshake::tests::tampered_root_fails_handshake`. fv-gap updated (D-3). |
| **M-2** | Med | Responder handshakes run inline in accept loops, no timeout → pre-auth head-of-line DoS (F-26 fixed only dial side) | ✅ CONFIRMED (engine.rs host accept loop) | ✅ **FIXED** (PR #161) — the host accept loop now spawns EACH inbound handshake in its own task (no head-of-line block), bounds it with `CONNECT_TIMEOUT` (mirrors F-26 on the host side), and caps concurrent pre-auth handshakes with a `Semaphore` (`MAX_INFLIGHT_HANDSHAKES = 64`) so an attacker can't force unbounded task/memory growth. Test: `engine::tests::m2_stalling_peer_does_not_block_accept_loop`. |
| **M-3** | Med | `pending_commits` inserted before validation, unbounded (far-future epochs), same-epoch overwrite | ✅ CONFIRMED (engine.rs:5176-5190) | FIX — verify/decode before buffering; bound window + bytes/count; never overwrite with unverified |
| **L-1** | Low | Channel password: no PAKE/key confirmation → offline guessing by an invite holder; Argon2 cost fixed below seal presets | ✅ | ⏳ **PARTIALLY MITIGATED; true fix in progress** — Argon2id raised 19 MiB/t2 → **64 MiB/t3** (`mobile` seal preset; safe on every target). **Correction:** M-1 does NOT remove the offline oracle for the password case — any password-derived value (root, hence the M-1 MAC) is offline-testable by an invite-holder, bounded only by the Argon2 cost. The real fix — a **PQ-PAKE (OQUAKE+)** — is now **implemented and wired** (experimental, feature `pq-pake`, off by default): `PasswordMode::OquakePlus` runs the OQUAKE+ exchange in the handshake (Kemeleon + ideal-cipher EKE + mutual key confirmation), mixing the PAKE key into the session root; an OquakePlus channel's root carries NO offline-testable password material. Default Argon2Fold is unchanged. See `docs/plans/0008-pq-pake.md`. Remaining: EasyCrypt proof (inc 5) + guidance/fuzz (inc 6); not externally audited. |
| **L-2** | Low | TreeKEM: no path-secret↔published-key check, no tree/parent hash, no confirmation tag, constant AEAD AAD | ✅ | ✅ **HARDENED (minimal, per plan 0007)** — `process_update_path` now (1) rejects `pub_updates` for off-path nodes and (2) re-derives each node's public from the decrypted path secret and requires it to equal the committer's published key (MLS §7.5), catching a malicious/buggy committer's inconsistent tree. Test: `treekem::tests::l2_rejects_inconsistent_published_node_key`. **Remaining (deferred to the OpenMLS migration, not closed):** per-epoch confirmation/tree hash and epoch-bound path-secret AAD (epoch-in-AAD would break the join path, which processes at a different epoch than apply). |
| **L-3** | Low | `apply_commit_with` mutates state before the fallible `process_update_path` | ✅ (treekem.rs:1394-1424) | FIX — run on a clone, commit on success (as `Session::decrypt`) |
| **L-4** | Low | 16 vendored `[patch.crates-io]` crates are invisible to RustSec | ✅ CONFIRMED (path/git lock source escapes `cargo audit`) | ✅ **FIXED** — `scripts/audit-vendored.sh` reads each `third-party/` crate's real `[package]` name+version, synthesizes a registry-sourced lockfile, and runs `cargo audit` over it, so an advisory against a forked version can no longer escape; it also asserts every vendored crate has a `TALKRYPT-PATCH.md`. Wired into the `audit` CI workflow (and chained into `audit-deps.sh`). On first run it caught two real escaping advisories: **snow 0.9.6 / RUSTSEC-2026-0626** (fixed — re-vendored to upstream 0.9.7's CipherState-rollback source, dalek bump preserved) and **rsa 0.9.10 / RUSTSEC-2023-0071** (already mitigated in-place by forced OS-CSPRNG blinding; documented-ignored with rationale), and a missing `sqlx-sqlite` TALKRYPT-PATCH.md (added). |
| **L-5** | Low | Descriptor: version `u32→u16` truncation; invite-token length unchecked | ✅ CONFIRMED | ✅ **FIXED** (with H-1's v8 bump) — version checked as `u32` before the cast; `invite_token.len() == 32` required |
| **L-6** | Low | Pre-auth 16 MiB alloc per inbound frame before bytes arrive | ✅ (framing.rs) | ✅ **FIXED** (PR #160) — `read_frame` reads the body incrementally in 16 KiB chunks, so peak memory tracks bytes actually received; `read_exact` still enforces exactly `len`. |
| **L-7** | Info | Hybrid combiner: no contributory DH check; IKM doesn't bind pubkeys/ct (not X-Wing-style) | ✅ (hybrid.rs) | ✅ **FIXED** (PR #160) — `combine_ikm` rejects a non-contributory (all-zero) X25519 shared secret from a low-order peer point (constant-time, R-4). Full X-Wing-style pubkey/ct binding in the combiner was NOT taken: it would change the key schedule and break the byte-reproducible stable state; the DR transcript already binds both publics + ct via the `kdf_rk` chain and the M-1 commitment. Test: `hybrid::tests::l7_rejects_non_contributory_x25519_point`. |
| **L-8** | Info | Ratchet trial-decrypt clones the whole ~1.6 KB-keyed skipped map each message | ✅ (ratchet.rs) | ✅ **FIXED** (PR #160) — the skipped-key map is keyed by a 32-byte `hash::fingerprint` of the ratchet public instead of its full ~1.6 KiB encoding (fixed-size key, constant-length comparisons, collision-resistant). Test: `ratchet::tests::l8_skipped_map_keyed_by_fingerprint_no_aliasing`. |
| **D-1** | Doc | "one-time invite token" is reused as chat-wide `root0` seed | ✅ | ✅ **DOCS FIXED** — DESIGN.md, onboarding.md, wiki (Messaging-and-Transport, index) now describe the invite token honestly as a pre-shared chat secret reused on every join/reconnect (the chat key), NOT a single-use/consumed token. Per-use consumption/rotation remains a possible future hardening (ties L-1/PAKE), not a doc claim. |
| **D-2** | Doc | "handshake fails closed" on root mismatch — actually succeeds, fails at first decrypt | ✅ | ✅ **MADE TRUE** by M-1's key-confirmation MAC — a root mismatch now fails the handshake. |
| **D-3** | Doc | `Handshake.fst` models PSK+KEM-bound root; Rust binds KEM later | ✅ | ✅ **fv-gap.md updated** — the Rust now binds the transcript into the root and commits the first-message KEM contribution in the signed Confirm; the F* model's own refresh to the v3 construction is tracked as remaining FV work. |
| **D-4** | Doc | README "not formally verified … a single Kani proof" vs `formal/README` "11 F* + 3 EasyCrypt" | ✅ | ✅ **RECONCILED** — README banner now says "NOT independently audited; only partially formally verified": the F*/EasyCrypt proofs + Kani harnesses verify hand-written models and the wire decoders, NOT the full Rust implementation, and are the authors' own (not an audit). Points to `formal/README.md`. |
| **D-5** | Doc | KDF "known-answer lock" asserts only output lengths | ✅ (kdf.rs) | ✅ **FIXED** — `kdf_known_answer_lock` now pins the FULL output bytes of `kdf_rk` + `kdf_mk` (cfg-gated per backend: KMAC256 default, HKDF-SHA384 under `cnsa-sha2`), so any silent change to the MAC primitive/labels/slicing is caught. Passes on both backends. |
| **D-6** | Doc | No `LICENSE` file at repo root despite Apache-2.0 claim | ✅ | ✅ **FIXED** — canonical Apache-2.0 `LICENSE` + a `NOTICE` (copyright, scope disclaimer, third-party/vendored-crate pointer) added at the repo root. |
| **D-7** | Doc | CLAUDE.md lists 3 vendored crates; `third-party/` has 16 | ✅ | ✅ **FIXED** — CLAUDE.md now says 16, characterizes the Arti/Tor + nym cosmos trees, and notes the path/git source escapes registry `cargo audit` (covered by `audit-vendored.sh`, L-4). |
| **D-8** | Doc | Tag `v1.0.0` vs release name "1.0.0rc.1a" | ✅ | ✅ **FIXED** — RELEASE-RUNBOOK mandates the SemVer prerelease tag `v1.0.0-rc.N` (bare `v1.0.0` reserved for the post-audit final); plan 0007 target corrected `rc.2a` → `rc.2`. |

## Remediation tracks

1. **Protocol (ship-blocking, needs TDD + formal-model updates):** H-1, M-1, L-1,
   L-2. These change the Welcome/handshake/TreeKEM authentication story and must
   update `Handshake.fst` / the EasyCrypt group-auth proofs and `fv-gap.md`.
2. **Bounded hardening (clearly-correct, low-regression-risk):** M-2, M-3, L-3,
   L-5, L-6, L-4, L-7, L-8.
3. **Docs / honest-scope integrity:** D-1…D-8 (D-6 LICENSE and D-4 reconciliation
   are integrity-critical given the binding honest-scope invariant).

## Confirmed-OK (reviewer; retained for the record)

Ratchet commits only on success + caps skips; per-message AEAD keys/nonces (no
reuse path); length-prefixed domain-separated handshake transcript; F-17 commit
signature + single-committer; tree-node decode bounds; S-2 seal AAD + KDF-cost
bounds look complete; central `require_anon`; wire `Reader` bounds every length;
descriptor rejects trailing bytes.
