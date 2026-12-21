# Plan 0007 — protocol authentication hardening (Onyx H-1 / M-1 / L-1 / L-2)

Status: ACTIVE (started 2026-12-08). Drives the **protocol track** of the Onyx
external review (`docs/audit/external-review-2026-12-onyx.md`). These are the
ship-blockers for promoting the `v1.0.0-rc.*` prerelease to `v1.0.0`; the current
prerelease tag target is **`v1.0.0-rc.2`** (SemVer prerelease; D-8).

Honest-scope invariant stands: NOT certified / accredited / audited. Every property
below is re-verified at each change (project rule); formal models are updated in
lockstep, and `docs/compliance/fv-gap.md` records any model/impl gap that remains.

## Root problem (unifies H-1, M-1, D-1, L-1)

The **invite token is a shared secret, not an authenticator.** It is folded into a
chat-wide `root0` known to every invite holder, and nothing a fresh joiner holds
**anchors the identity of the host/committer**. Consequences:

- **H-1:** `join_with_welcome` (treekem.rs:1428) builds the whole group — including
  the leaf-0/"host" signing key used later by `verify_host_sig` — from the Welcome
  itself, and never verifies `welcome.commit.commit_sig` (only `apply_commit_with`
  does). An invite-holding relay hop can seed a pending joiner into a self-consistent
  fake group. **CONFIRMED.**
- **M-1:** the signed handshake transcript (handshake.rs:41-57) covers identities,
  nonces, suite, prekey — but the initiator's real key contribution (first ratchet
  public + ML-KEM ct) arrives later in the *unsigned* ratchet header, accepted under
  `root0` alone. No key-confirmation step. So a signer of `Confirm` is not proven to
  be the producer of the session key; on a MITM-able leg an invite holder can key the
  responder with its own first ratchet message.
- **D-1 / L-1:** docs call the token "one-time"; it is reused for every join/reconnect
  and is offline-guessable (as a password) by an invite holder because the root is
  not confirmed.

The fix is a single anchor plus key confirmation, reused across all four.

## H-1 — anchored, signed Welcome

Design:

1. **Descriptor carries a committer anchor.** Add (new descriptor version) a
   required-for-groups field `host_committer_key: Vec<u8>` = the host's leaf-0
   `IdentityPublic` bytes. The host knows this at invite-creation time (it creates
   the group). The joiner already trusts the descriptor out of band, so this anchors
   the group identity independently of any Welcome. (Ties to L-5: add this in the same
   version bump that fixes the `u32→u16` truncation and the invite-token length check.)
2. **`join_with_welcome` verifies the commit against the anchor.** New signature:
   `join_with_welcome(keypair, welcome, anchor: &CommitterAnchor)`. Before building
   state:
   - resolve the committer leaf of `welcome.commit` and its advertised sig key from
     `welcome.sig_keys`; re-verify its PoP (already done);
   - verify `welcome.commit.commit_sig` via
     `commit_auth_transcript(from_epoch, committer_leaf, encode_body)` against that
     key (the check `apply_commit_with` already does, lifted onto the join path; the
     Welcome must carry/derive the commit's `from_epoch`);
   - **chain the committer to the anchor:** either the committer leaf key *equals* the
     anchored host key (normal case), **or** it is an Increment-4 delegated successor
     whose delegation (handoff/quorum cert) verifies up to the anchored host key
     (reuse the `committer_delegate` / handoff-cert machinery). Reject otherwise.
3. `engine::handle_welcome` passes `inner.descriptor.host_committer_key` as the anchor.

Result: an attacker without the host's leaf secret (or a host-signed delegation)
cannot produce a Welcome that both matches the descriptor anchor and carries a valid
`commit_sig`. Non-invite-holders were already excluded; this closes the invite-holder
relay-hop path.

TDD (crypto + engine):
- `welcome_forged_by_non_host_is_rejected`: build a Welcome with an attacker committer
  key + valid self-PoP + self-signed commit; assert `join_with_welcome` errs against
  the real anchor. (Failing first — demonstrates H-1.)
- `welcome_from_host_is_accepted`: genuine host Welcome verifies.
- `welcome_from_delegated_committer_is_accepted`: post-handoff successor with a valid
  host-signed delegation verifies; a successor without a valid delegation is rejected.
- engine: a relayed Welcome whose anchor mismatches the descriptor is dropped without
  burning the pending leaf key.

## M-1 — bind the session key into the signed handshake + key confirmation

Design:
1. **In-handshake KEM.** Perform the initiator's KEM encapsulation to the responder
   prekey *inside* the handshake and cover its ciphertext (and the initiator's first
   ratchet public) by the initiator's `Confirm` signature, so the party who signs is
   the party who contributes the session key.
2. **Transcript-bound root.** Mix the handshake transcript hash into `root0` (so a
   tampered posture/password/anon flag changes the root), making D-2 ("fails closed")
   actually true.
3. **Key confirmation MAC** in `Resp`/`Confirm` over the derived root (a KMAC/HMAC tag);
   a root mismatch fails the *handshake*, not a later decrypt. Replaces the current
   `tampered_root_breaks_session` late-failure behavior.
4. Update `formal/Handshake.fst` + `docs/compliance/fv-gap.md` (D-3) to match the real
   construction (KEM contribution now in-handshake and signature-covered).

TDD: wrong token/password/anon-flag fails at handshake; MITM first-ratchet swap fails
key confirmation; `tampered_root_breaks_session` replaced by `*_fails_handshake`.

## L-1 — channel password

With M-1's confirmed root, fold the password through a higher, parameterized Argon2id
(raise toward the seal presets) and document that the password resists *outsiders*;
note a PQ-PAKE is future work (PQ PAKEs still maturing). The offline-guess-by-invite-
holder path narrows once the root is confirmed (the first ratchet message is no longer
a free oracle to a passive invite holder).

## L-2 — TreeKEM consistency (hardening, may defer to OpenMLS)

Per-epoch confirmation tag over a transcript/tree hash; after deriving each path
secret, re-derive the node public and compare to the advertised key; restrict
`pub_updates` to the committer's path; bind `group_id | epoch | node` into the
path-secret AEAD AAD (replacing the constant `b"tk-treekem"`). Track against the
OpenMLS migration (`docs/openmls-pq-evaluation.md`) — if migration is near, do the
minimal derived-public check + AAD binding now and let the rest ride the migration.

## Sequencing

1. H-1 (descriptor anchor + welcome verification) — includes the L-5 descriptor
   version bump and invite-token length check (same wire change).
2. M-1 (handshake binding + key confirmation) + `Handshake.fst`/`fv-gap.md`.
3. L-1 (Argon2 raise + doc), L-2 (minimal checks or migration note).
4. Then the bounded track (M-2, M-3, L-3, L-4, L-6, L-7, L-8) and docs (D-1..D-8),
   per the register.

Each step: TDD red→green, re-verify security properties, update formal models and the
register row, land as its own PR with CI green.
