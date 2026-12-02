# Domain-separation register (AUD-DS-1)

Status: audit artifact for plan 0006, Workstream A (crypto/protocol). This is a
descriptive inventory of every cryptographic domain-separation label (KDF context
/ expand label, signature context, AEAD associated-data tag) in the shipped crates,
with the invariant they enforce and a uniqueness argument. It is **not** a
certification claim; see the honest-scope banner in `README.md`.

## Why this exists

Every keyed primitive in talkrypt is bound to a constant context string so that a
value produced for one purpose can never be reinterpreted as a value for another
(no cross-protocol replay, no signature confusion, no KDF-output aliasing). The
audit obligation is: **(1)** enumerate the labels, **(2)** show no two labels that
feed the *same primitive in the same key domain* collide, and **(3)** show the
labels are stable (versioned where the wire format they cover is versioned).

Uniqueness only has to hold *within a primitive+key domain*: a KDF `expand` label
and an ML-DSA signature context are different functions over different inputs, so
`talkrypt-treekem-commit` (a KDF expand label, deriving the commit secret) and
`talkrypt-treekem-commit-v1` (a signature context authenticating a whole Commit)
cannot be confused even though they share a stem — they are never arguments to the
same function. The table groups by primitive so each group can be checked by eye.

## 1. Pairwise session KDF (Double Ratchet) — `crates/crypto/src/kdf.rs`

| Label | Role | Invariant |
|-------|------|-----------|
| `talkrypt/v1/rk` | root-key chain step | root, chain and message keys are three disjoint KDF outputs of the same ratchet step; a chain key can never be mistaken for a root key |
| `talkrypt/v1/ck` | chain-key step | " |
| `talkrypt/v1/mk` | message-key derivation | " |

## 2. Handshake / Noise — `crates/crypto/src/noise.rs`, `crates/core/src/handshake.rs`

| Label | Role | Invariant |
|-------|------|-----------|
| `talkrypt-noise-i2r` | initiator→responder directional key | the two traffic directions get independent keys; a captured i2r frame cannot be replayed into the r2i direction |
| `talkrypt-noise-r2i` | responder→initiator directional key | " |
| `talkrypt-resp-v2` | responder transcript binding | handshake confirmation is bound to the role + version; a v1 transcript cannot satisfy a v2 check |
| `talkrypt-confirm-v2` | key-confirmation tag | " |

## 3. Group key schedule (TreeKEM) — `crates/crypto/src/treekem.rs`, `hybrid.rs`, `mls/hpke.rs`

| Label | Primitive | Role / invariant |
|-------|-----------|------------------|
| `talkrypt-treekem-parent` | KDF expand | derive a parent node secret from a child — tree-position-bound |
| `talkrypt-treekem-commit` | KDF expand | derive the per-commit secret (distinct from the signature context below) |
| `talkrypt-treekem-sender` | KDF expand | per-leaf sender chain, salted by the leaf index |
| `talkrypt-treekem-node` / `-node-pq` | HPKE label | classical vs PQ node-seal contexts never alias (hybrid half-binding) |
| `talkrypt-leaf-sig-derive-v1` | MAC-KDF | derive the stable per-membership leaf signing seed (unlinkable across groups) |
| `talkrypt-mls-hpke` | HPKE suite id | binds the HPKE seal to this suite |
| `tk-treekem` | AEAD AAD | associated data for the path-secret seal |
| `talkrypt-treekem-commit-v1` | ML-DSA sig context | whole-`Commit` authentication (F-17); cannot be replayed as PoP/update/message sig |
| `talkrypt-treekem-leaf-pop-v2` | ML-DSA sig context | leaf proof-of-possession |
| `talkrypt-treekem-leaf-update-v2` | ML-DSA sig context | leaf-update authentication |
| `talkrypt-treekem-msg-v2` | ML-DSA sig context | per-message sender authentication |
| `talkrypt-treekem-promote-v1` | ML-DSA sig context | store-and-forward promote |
| `talkrypt-treekem-promo-commit-v1` | ML-DSA sig context | promote-commit |
| `talkrypt-treekem-consent-v1` | ML-DSA sig context | consented-downgrade authorization |

The seven `*-v*` entries are all **signature contexts** and are pairwise distinct
strings → no commit signature can satisfy a PoP/update/message/promote/consent
verification and vice versa (the F-17 fix generalized to the whole frame set).

## 4. Topology-overhaul control plane (plan 0005 I1–I5) — `crates/core/src/engine.rs`

| Label | Primitive | Frame / role | Invariant |
|-------|-----------|--------------|-----------|
| `talkrypt-roster-v1` | ML-DSA sig context | signed roster | only the sole per-epoch committer can author a roster (I1) |
| `talkrypt-join-request-v1` | ML-DSA sig context | tag 20 `JoinRequest` device sig | join is attributed to the verified device identity, not the connection (G2) |
| `talkrypt-join-invite-mac-v1` | KMAC256 | tag 20 invite-admission MAC | only an invite-holder's join is admitted; the cheapest DoS gate, constant-time compared (I4) |
| `talkrypt-committer-handoff-v1` | ML-DSA sig context | tag 21 `CommitterHandoff` | only the host can delegate roster authority to a successor leaf (I1, no split-brain) |
| `talkrypt-standby-designation-v1` | ML-DSA sig context | tag 22 `StandbyDesignation` | only the host can pre-authorize a standby committer (I1) |
| `talkrypt-promotion-vote-v1` | ML-DSA sig context | tag 23 `PromotionVote` | each promotion vote is a per-leaf signature; a BFT >2/3 quorum is required to activate the standby (I1) |
| `talkrypt-grouping-id-v1` | KDF | group identifier | unlinkable group id |

The six control-plane signature/MAC contexts are new in the overhaul and were the
reason AUD-DS-1 was raised: they are pairwise distinct and distinct from the
TreeKEM set, so a handoff signature can never be replayed as a vote, a roster, or a
join. This is the wire-level complement to the F* `EngineAuth` single-authority
theorems (I1) and `RateBound` (I4).

## 5. Descriptor / beacon / seal / transport — misc crates

| Label | Primitive | Role |
|-------|-----------|------|
| `talkrypt-root-v1` / `talkrypt-pw-root-v1` / `talkrypt-anon-root-v1` | KDF | descriptor root derivation (plain / password-gated / anonymous) — `crates/core/src/descriptor.rs` |
| `talkrypt-route-descriptor-v2` | sig/KDF | route-descriptor binding — `engine.rs` |
| `talkrypt-grouping-key-v1` | KDF | linkage grouping key — `crates/crypto/src/grouping.rs` |
| `talkrypt-vouch-v1` | sig context | vouch authentication — `crates/core/src/vouch.rs` |
| `talkrypt/v1/beacon` / `talkrypt/v1/beacon-key` | KDF | presence-beacon body + key — `crates/crypto/src/beacon.rs` |
| `talkrypt-at-rest-seal` / `talkrypt-seal-kek-v1` / `talkrypt-pqse-kek-v1` | KDF | at-rest seal KEK derivation — `seal.rs`, `helper/src/pqse.rs` |
| `talkrypt-fragment-bytes` / `talkrypt-over-mqtt-fragment` / `talkrypt` | AAD/tag | mesh fragment / MQTT / Meshcore bearer binding — `crates/transport/src/mesh/` |

## Verification method

The inventory was produced by an exhaustive grep over `crates/*/src` for byte-string
literals matching the `talkrypt`/`tk-` naming convention (excluding `tests/` and
`#[cfg(test)]` fixtures, which use throwaway labels like `b"ctx"`/`b"opaque-frame"`).
Each label was then located and classified by the primitive it is passed to. No two
labels feeding the same primitive in the same key domain share a string. Re-run the
sweep with:

```sh
grep -rnoE 'b"(talkrypt|tk-)[a-zA-Z0-9_./:-]*"' crates --include="*.rs" | grep -vE "/tests/"
```

Finding: **no domain-separation collision.** Residual note: the stems
`treekem-commit` / `treekem-commit-v1` and `treekem-node` / `treekem-node-pq` are
intentionally close but are consumed by different primitives (KDF vs signature;
classical vs PQ HPKE), documented above so a future refactor does not "deduplicate"
them into a real collision.
