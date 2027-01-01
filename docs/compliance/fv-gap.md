# Formal-verification abstraction-gap register (AUD-FV-1)

Status: audit artifact for plan 0006, Workstream B (formal verification). This
register states, for each machine-checked proof, **what is proven** and — the point
of the document — **the gap between the formal model and the shipped Rust/wire
code**. A proof is only as strong as the fidelity of its model to the artifact; an
honest audit names where the model abstracts, so a reader never over-reads a green
checkmark. Nothing here is a certification claim (see `README.md` banner).

## How to read this

Each module proves a property over an *abstract model* written in F* (or EasyCrypt
for the game-based crypto proofs). The model is hand-written to mirror the Rust, not
extracted from it, so the **abstraction gap** column is where trust is still placed
in human review + tests rather than in the proof. "Closed by" names the control that
covers the gap (a differential test, a fuzz target, a KAT, or code review).

## F* modules (all 11 discharged under the pinned F* v2026.07.05)

| Module | Proves | Abstraction gap | Gap closed by |
|--------|--------|-----------------|---------------|
| `EngineAuth.fst` (18 thms) | single committer per epoch (I1); join-admission ordering & attribution (I4/G2); handoff/standby/vote authority; committing-takeover single-authority | models the authority state machine over abstract epochs/leaves/signatures; does not model the byte-level `Frame` decoder or ML-DSA internals (signatures are an abstract `valid(sig,msg,key)` predicate) | `Frame` round-trip fuzz (`engine_frame`, AUD-FZ-1); the ML-DSA/KMAC primitives are covered by KATs (R-5) and the EasyCrypt QROM proofs; the handler logic by the `committer_handoff_*`/`bft_quorum_*`/`relay_join_*` test battery |
| `GossipLiveness.fst` | control-plane relay is loop-free and delivers (Cor 7–8); relay cannot forge (I5) | models the gossip graph + seen-set abstractly; does not model real transport timing/loss | the LoopbackFabric + mesh bridging tests (`gossip_bridges_*`, `multi_hop_*`) |
| `PresumptiveKey.fst` (5 thms) | no premature ciphertext; key only via a valid Welcome; flush-in-order; no-encrypt-until-keyed (I2) | models the outbound-queue state; does not model the concrete `pending_outbound` Vec or tokio task scheduling | the `presumptive_queue_*` tests + the structural `enable`/`flush` code path |
| `ProvisionalTrust.fst` | provisional members carry zero trust; nonzero trust ⇒ confirmed (I3) | abstract trust lattice; does not model the roster data structure byte-for-byte | roster/vouch tests; `vouch_parser` fuzz |
| `RateBound.fst` | token-bucket burst ≤ capacity; ≤ tokens + r·t with refill (I4 quantitative) | models the bucket arithmetic; the Rust `TokenBucket` uses the same integer recurrence | the `TokenBucket` unit tests; arithmetic is 1:1 with the model |
| `GroupAuth.fst` | per-sender group-message authentication (G1) | abstract signatures | EasyCrypt `GroupAuthQROM.ec`; `treekem_parser` fuzz |
| `IdentityChain.fst` | identity-chain verification soundness (no forged cert accepted) | abstract cert/sig model; does not model the nested-heap chain decoder | `identity_chain` + `signed_claim` fuzz; `DecodeTotality.fst` for the decoder |
| `RatchetFS.fst` | Double Ratchet forward secrecy & post-compromise security | abstract KDF chain | EasyCrypt `ConfidentialityQROM.ec`; `ratchet_header` fuzz |
| `Handshake.fst` | handshake initiator/responder agreement | abstract Noise/KEM; **Onyx M-1 gap (below)** | KATs; `kdf` tests; `tampered_root_fails_handshake`, `m1_responder_enforces_first_message_commitment` |
| `TreeKemKS.fst` | TreeKEM key-schedule PCS/FS | abstract tree + KDF | `treekem_parser` fuzz; treekem tests |
| `DecodeTotality.fst` | the flat store-and-forward decoders are total (never panic/diverge) on arbitrary input | models the flat grammar, not the Rust byte reader directly | the proptest differential harness (`linkage_fv`) binds the F* grammar to the literal Rust decoders; Kani proves the Rust decoders in isolation |

## EasyCrypt modules (game-based, QROM)

| Module | Proves | Gap |
|--------|--------|-----|
| `GroupAuthQROM.ec` | group-auth EUF-CMA in the quantum random-oracle model | reduction to ML-DSA EUF-CMA, assumed |
| `ConfidentialityQROM.ec` | message confidentiality (IND-CCA) in QROM | reduction to ML-KEM IND-CCA, assumed |
| `LeafSigDeriveUnlink.ec` | derived leaf signing keys are unlinkable across groups | KDF modeled as a PRF |
| `OquakePakePQ.ec` | OQUAKE+ PQ-PAKE **password-hiding / no-offline-oracle** (the Onyx L-1 fix); experimental `pq-pake` | EKE modeled as a PRF over a uniform Kemeleon encoding; **O-a below** |
| `OquakeAuthPQ.ec` | OQUAKE+ PQ-PAKE **explicit authentication / online-only guessing** (a wrong-password peer is accepted only up to the MAC/PRF advantage — fail-closed) | confirmation MAC (`mac_kdf`) modeled as a PRF; session-key independence imported from `OquakePakePQ.ec`; **O-a below** |

## The three standing, documented gaps (not regressions — inherent)

1. **Signatures/KEMs are abstract predicates in F\*.** The F* proofs assume ML-DSA
   is EUF-CMA and ML-KEM is IND-CCA; those assumptions are discharged *separately*
   by the EasyCrypt QROM proofs (reduction-based) and by the NIST ACVP KATs in
   `crates/crypto/src/selftest.rs` (R-5). No single proof spans "wire bytes →
   quantum adversary"; this is standard and is stated so no reader over-reads it.

2. **The models are hand-written, not extracted.** A change to the Rust authority
   logic does not automatically invalidate `EngineAuth.fst`. Mitigation: the proof
   obligations are cited from the code (SECURITY-AUDIT item comments), the
   topology-overhaul invariants I1–I5 each name their module, and this register is
   checked in CI's `formal` job so drift is visible in review. **Proof↔code drift is
   the top residual FV risk and is tracked here, not closed.**

3. **The nested-heap chain-embedding decoders resist Kani** (documented in the
   formal-verification-status memory): they are proven total by `DecodeTotality.fst`
   over a flat grammar model, bound to the real decoders by a proptest differential
   harness, rather than by a direct Kani proof of the Rust. The Aeneas→F* route for a
   direct proof is wired (`formal/decoder-totality/`) but needs a VM build step.

## Confidentiality model gaps (L1-03, deep audit 2026-12)

`ConfidentialityQROM.ec` machine-checks a KEM-DEM *core* — under a fresh uniform
per-message key, the AES-256-GCM observable is message-independent. The SHIPPED
default confidentiality object is larger than what that game models, so these
specific gaps are named here so no reader over-reads the IND-CCA checkmark:

| # | Gap | Where | Standing on |
|---|-----|-------|-------------|
| C-a | The **KMAC256 KDF chain** between the KEM secret and the AEAD key is unmodeled — the proof keys the DEM directly by the KEM secret, but the real DEM key is `KEM_ss → kdf_rk → root/chain → kdf_ck → kdf_mk → aead_key` (`crypto/src/kdf.rs`). | `ConfidentialityQROM.ec` vs `kdf.rs` | KMAC256-as-PRF (standardized; the same idealization `LeafSigDeriveUnlink.ec` already uses). A PRF step reusing that idealization would close it. |
| C-b | The **hybrid combiner is not modeled**: the single-KEM game does not cover the `dh ‖ kem_ss` concatenation (`hybrid.rs`), so the headline "secure if either X25519 **or** ML-KEM is unbroken" property has no machine-checked support. | `ConfidentialityQROM.ec` vs `hybrid.rs` | a combiner lemma (dual-PRF / concatenation-KDF) is future FV work; today the property rests on the standard KEM-combiner argument. |
| C-c | The `IND_CCA` module **omits the decapsulation oracle** (elided in the game), so what is checked is CPA-shaped; full IND-CCA is asserted in prose. | `ConfidentialityQROM.ec` | ML-KEM-1024 IND-CCA-QROM (FIPS 203), assumed + ACVP KATs. |
| C-d | **Beacon broadcast mode** (static per-chat key + random 96-bit nonce, `beacon.rs`) is outside the proof's `aead_one_time` assumption (which requires a fresh per-message key). Mitigated in code: the nonce is health-gated and the SP 800-38D ~2³² bound is far beyond any beacon cadence (L1-02). | `beacon.rs` | not a model of the beacon mode; bounded by usage + documented. |
| O-a | **OQUAKE+ scope** (`OquakePakePQ.ec` + `OquakeAuthPQ.ec` + `OquakeUcPQ.ec`; full written proof `docs/formal/oquake-uc-proof.md`). **Classical ROM: UC-SECURE** — OQUAKE+ UC-realizes the standard PAKE functionality `F_pwKE` via a simulator that extracts the password by OBSERVING the adversary's RO queries; the hybrid reduces to IND-CCA + BUA-sKEM anonymity/public-key-uniformity (Kemeleon statistical distance **≤ 2⁻¹²⁸**) + MAC-PRF + D-MLWE. `OquakeUcPQ.ec` mechanizes the simulator-correctness hop; the others are mechanized in `OquakePakePQ.ec`/`OquakeAuthPQ.ec`/`ConfidentialityQROM.ec` and assembled as `uc_bound`. **QROM: GAME-BASED only, and UC is provably NOT achievable** — against quantum RO access no simulator can extract the password (draft-vos-cfrg-pqpake §11.2), so `F_pwKE` is not realized; the attainable PQ guarantee is the game-based QROM pair password-hiding (`OquakePakePQ.ec`) + authentication (`OquakeAuthPQ.ec`), matching [BJ26]. (Correction: the barrier is RO password-EXTRACTION for the Tempo/KDF-RO OQUAKE line talkrypt follows — NOT "programmable ideal cipher"; that was the CAKE/OCAKE line, eprint 2025/458.) STILL open/tracked: a relaxed-functionality QROM-UC path (e.g. bare-PAKE, whose OQUAKE extension is unpublished), in-file mechanization of the IND-CCA hops, and external audit. Experimental, off by default. | `oquake.rs`, `kemeleon.rs` | IND-CCA + anonymity/uniformity + mac-PRF, assumed; classical-ROM UC proved; QROM-UC provably blocked (extraction); see plan 0009. |

| O-b | **Hybrid PAKE combiner + X-Wing confirmation** (plan 0009 C–I): the sequential `CPace ∘ OQUAKE` combiner (`CpaceOquake`/`CpaceOquakePlus`, draft §7/§8.3) and the X-Wing (ML-KEM-768 ⊕ X25519) confirmation KEM for `CpaceOquakePlus` (draft §9.5.1) have **no new machine-checked model**; the "combiner is as secure as the strongest of its two halves" and "X-Wing IND-CCA if either component is unbroken" properties rest on a **written** argument (`docs/formal/hybrid-pake-combiner-security.md`) + the cited draft §11.2 / X-Wing analyses + the component assumptions (IND-CCA, CDH/DLog, KDF/MAC-PRF). The X-Wing combiner relates to C-b (hybrid-combiner-not-modeled). The *sub-protocols* are byte-exact to published KATs: OQUAKE App. E.2, OQUAKE+ App. E.3, CPace-X25519 IRTF §B.1.1/§B.1.6, CPace-Ristretto255 §B.3, X-Wing draft KAT. CPace is classical/non-load-bearing (zero PQ security; the PQ guarantee is the OQUAKE/ML-KEM half). NOTE: talkrypt's *combined* final-key KDF + confirmation-over-inner-key are a **talkrypt profile**, not the draft's §7 Extract/Expand combiner, so there is **no App. E.4/E.5 byte-interop** for the combined transcript (a structural rework with no security gain, deliberately not done). Experimental, off by default. | `cpace.rs`, `cpace_oquake*.rs`, `xwing.rs` | sequential-combiner + hybrid-KEM-combiner results, written + assumed; component KATs byte-exact; see plan 0009 + the hybrid-combiner formal companion. |

Authentication coverage is NOT subject to these: `GroupAuthQROM.ec` models the real
`decrypt_verified` acceptance function branch-for-branch and reduces tightly to
ML-DSA-87 EUF-CMA-QROM.

### Onyx M-1 — handshake v3 (impl ahead of the F* model)

The handshake was hardened (Onyx M-1, Option A) to **(1)** bind the session root to a
hash of the full transcript (`bound_root`), **(2)** add a key-confirmation MAC in
Resp/Confirm so a mismatched invite-derived root fails the handshake itself, and
**(3)** have the initiator sign a commitment to its first ratchet message's KEM
contribution in `Confirm`, which the responder enforces on first receipt
(`ratchet::Session::prime_initiator` / `responder_bound`; suite `*_bound` methods).
This closes the gap Onyx flagged — the session key is now bound to the signed
handshake and the first KEM contribution is authenticated, so an on-path invite
holder can no longer substitute the first message to key the "authenticated" session
with itself. `formal/Handshake.fst` still models the pre-v3 abstract agreement; a
refresh to assert the transcript-bound root + first-message commitment is tracked FV
work (the new properties are meanwhile covered by the Rust tests named above).

## Finding

All 11 F* modules + 3 EasyCrypt modules are discharged under the CI-pinned toolchain
(F* v2026.07.05). There are **no undischarged proof obligations**. The gaps above are
*modeling* gaps inherent to interactive FV, each with a named compensating control;
none is a ship-blocker, and each is surfaced rather than hidden. See
`AUD-001` in `docs/audit/results.md` for the one FV finding this audit raised (a
stale branch base, since fixed).
