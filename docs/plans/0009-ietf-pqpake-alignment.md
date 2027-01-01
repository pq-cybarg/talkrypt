# Plan 0009 — IETF PQ-PAKE alignment (draft-vos-cfrg-pqpake)

Status: **COMPLETE (A–H)**. A–D merged #166–#175; E merged #177/#181/#182; F merged #183;
G (X-Wing hybrid PC-KEM) + H (invite-carried aPAKE salt) stacked PRs. All six `PasswordMode`s are live, selectable, runtime-
supported options: `Argon2Fold`, `OquakePlus`, `Oquake`, `CpaceOquake`, `OquakePlusStd`
(augmented aPAKE, ML-KEM-1024 confirmation), and `CpaceOquakePlus` (hybrid augmented aPAKE,
**X-Wing** hybrid confirmation). Experimental track, feature `pq-pake`, off by default.
Follows plan 0008 and the formal work in `docs/formal/oquake-uc-proof.md`. NOT certified /
accredited / audited.

## Why this exists

talkrypt's `PasswordMode::OquakePlus` (plan 0008) was built as an **ideal-cipher EKE**
(OCAKE-family) construction over Kemeleon-encoded ML-KEM. The CFRG draft
`draft-vos-cfrg-pqpake` standardizes a **different, cleaner line** and three siblings we
do not yet implement. This plan records the gap and a recommendation, so a future
increment aligns talkrypt with the draft rather than drifting from it.

## What the draft specifies (verified against the I-D text)

| Construction | Kind | Built on | Notes |
|---|---|---|---|
| **OQUAKE** (§6) | balanced | ML-BUA-sKEM-1024/768 (a *splittable binary* KEM from ML-KEM via Kemeleon) + KDF; based on **Tempo** | Avoids an ideal cipher; Tempo replaces NoIC [ABJ25] to dodge ML-KEM rejection-sampling timing attacks |
| **OQUAKE+** (§8.2) | **augmented (aPAKE)** | OQUAKE + ML-KEM-768/1024 password confirmation | PAKE→aPAKE transform §8.1 ([LLH24]/[Gu24]) |
| **CPaceOQUAKE** (§7) | balanced, **hybrid** | sequential combiner [HR24] of CPace (X25519/P-384) ∘ OQUAKE | classical+PQ defense-in-depth |
| **CPaceOQUAKE+** (§8.3) | augmented, hybrid | CPaceOQUAKE + hybrid-KEM (X-Wing / MLKEM1024-P384) confirmation | the "belt and suspenders" option |

Security model (draft §11): **UC under the classical ROM** (realizes the standard UC
PAKE functionality); **QROM is game-based only** — the standard UC functionality is *not*
realized under quantum RO access ("a simulator cannot extract the password"), with [BJ26]
proving game-based QROM security for a closely related protocol. Assumptions: D-MLWE,
KEM IND-CCA, BUA-sKEM one-wayness/anonymity/public-key-uniformity, Kemeleon statistical
distance ≤ 2⁻¹²⁸, KDF-as-RO. **No ideal cipher.**

## Gap vs. talkrypt today

1. **Construction shape.** Ours is EKE/ideal-cipher-flavoured; the draft's OQUAKE is
   Tempo + splittable-KEM + KDF-RO. Same Kemeleon core, different masking/analysis. Ours
   is proven classical-ROM-UC + game-based-QROM in `docs/formal/oquake-uc-proof.md`; the
   draft's analysis is the citable external reference we should converge toward.
2. **aPAKE transform.** Our password confirmation (`pc_k`, fail-closed) matches OQUAKE+'s
   §8.1 augmentation in spirit; we should check it against the draft's exact transcript
   and the [LLH24]/[Gu24] transform before claiming parity.
3. **No hybrid PAKE.** We have no CPaceOQUAKE / CPaceOQUAKE+. talkrypt already runs a
   mandatory X25519+ML-KEM hybrid in the *ratchet* (non-load-bearing EC half), so a
   hybrid PAKE is philosophically consistent and low-marginal-cost.
4. **Tempo timing fix.** The draft uses Tempo specifically so SampleNTT input is not
   secret-dependent (rejection-sampling timing). Our implementation must be checked for
   the same property (AUD-CT timing harness) regardless of which construction we keep.

## Design decisions (locked)

- **PAKEs are OUT OF SCOPE for CNSA 2.0 and FIPS.** Neither specifies or approves any
  PAKE. So **no certification/compliance claim attaches to these PAKE constructions** —
  only their component primitives are CNSA-set (ML-KEM-1024, SHA-384 / SHA3-384,
  AES-256-GCM, KMAC256). Honest-scope wording must say exactly this; a PAKE mode is never
  described as "CNSA 2.0" or "FIPS" anything.
- **Hashing uses the project seam, never SHA-512.** All PAKE hashing goes through
  `talkrypt_crypto::hash::fingerprint` (SHA3-384 default / SHA-384 under `cnsa-sha2`) and
  `kdf::mac_kdf` (KMAC256 / HKDF-SHA384). SHA-384 is CNSA-2.0-allowable; the project uses
  one hash methodology everywhere and these modes follow it.
- **Consequence — talkrypt profiles, not draft-wire-interop.** Because we use the project
  hash rather than the drafts' SHA-512, our OQUAKE/CPace are **talkrypt profiles**: NOT
  byte-compatible with the IETF `*-SHA512` suites' published KATs and NOT interop-tested
  with other implementations (both talkrypt peers run the same code). The correctness gate
  is therefore (a) protocol self-consistency (both parties agree; wrong password /
  tampered transcript fails closed), (b) an **internal byte-KAT lock** pinning each
  construction's own outputs (as `kdf_known_answer_lock` does), and (c) a fuzz target on
  every attacker-reachable decoder.
- **Classical half = CPace over Ristretto255.** Implemented on the already-vetted
  `curve25519-dalek 5.1` group ops (`from_uniform_bytes` hash-to-group, `mul_base`,
  `from_bytes_mod_order_wide`) with the 64 uniform bytes produced by the hash — so NO
  hand-rolled Elligator2. Ristretto (not X25519) specifically to avoid hand-rolling the
  Montgomery map. CPace is CLASSICAL and NON-LOAD-BEARING: it contributes zero PQ security
  (like the ratchet's X25519 half); the PQ guarantee rests entirely on OQUAKE.
- **Two selectable HASH PROFILES (same group).** The construction is parameterized by a
  profile that fixes only the hash:
  - **`Talkrypt`** — the project seam (SHA3-384 / SHA-384, KMAC256 / HKDF-SHA384). The
    CNSA-set-primitive default; gated by self-consistency + an internal byte-KAT lock.
  - **`Draft`** — SHA-512, i.e. the EXACT `CPACE-RISTRETTO255-SHA512` suite. Byte-interop
    with other implementations AND verifiable against the draft's **published KATs**
    (Appendix B.3) — the strongest correctness gate. `sha2::Sha512` is already in-tree.
  Both are offered so an operator chooses CNSA-hash consistency vs. draft interoperability.
  The profile, like the mode, is runtime-only (never on the wire within a talkrypt chat;
  both peers agree out of band) and carries no certification claim.

## Decision (locked)

Build the **whole family as user-selectable modes**, **including** the augmented ("+")
variants via a host-stores-verifier mapping made **optional** on the descriptor. The
balanced modes are implemented first (they fit talkrypt's shared-password model directly);
the augmented modes are a follow-up that adds the optional verifier to the host/join path.

**Increment A (this PR) — the selection seam, fail-closed.** `PasswordMode` now exposes the
full family (`Oquake`, `OquakePlusStd`, `CpaceOquake`, `CpaceOquakePlus`) alongside the
existing `Argon2Fold`/`OquakePlus`, with `is_pake()`/`is_augmented()`/`runtime_supported()`/
`label()`. `derive_root` omits the Argon2 fold for *every* PAKE mode; `oquake_prk` derives a
prk for every PAKE mode. Crucially, the engine now **refuses any PAKE mode that is not wired
in this build** (feature off, or not yet implemented) *before* dialing/listening
(`CoreError::UnsupportedPasswordMode`) — closing a latent fail-open where a PAKE mode without
the `pq-pake` feature would have produced a password-unbound root. Only `Argon2Fold` and
`OquakePlus` report `runtime_supported` today; the rest land in B–F below.

## Design intent: support ALL four as user-selectable modes

Rather than converge on a single construction, talkrypt will **offer the whole
draft-vos-cfrg-pqpake family as selectable password modes**, so an operator chooses by
preference and threat model — the same philosophy as the suite registry and the
PQ-pure/hybrid ratchet posture (user choice, one seam, honest trade-off labels). All ride
the existing runtime-only `PasswordMode` seam (never encoded into the invite → no on-wire
downgrade vector; the v8 invite stays byte-identical), and every mode is a distinct enum
value behind the `pq-pake` feature:

| `PasswordMode` | Draft | Posture | When to prefer |
|---|---|---|---|
| `Argon2Fold` *(default today)* | — | fold only | stable, audited-path default vs outsiders |
| `OquakePlus` *(today)* | OQUAKE+ (EKE form) | PQ balanced→aug | current experimental PQ-PAKE |
| `Oquake` | OQUAKE §6 (Tempo/sKEM) | PQ balanced | the standardized balanced form, no ideal cipher |
| `OquakePlusStd` | OQUAKE+ §8.2 | PQ augmented | draft-exact aPAKE (port App. E vectors) |
| `CpaceOquake` | CPaceOQUAKE §7 | hybrid balanced | classical+PQ defense-in-depth |
| `CpaceOquakePlus` | CPaceOQUAKE+ §8.3 | hybrid augmented | highest-assurance, "belt and suspenders" |

Each mode is independently fail-closed and feature-gated; selecting one a build wasn't
compiled with refuses rather than falling through (as `OquakePlus` already does). A chosen
default for a given deployment is an operator setting, not a protocol constant.

## Increments (each gated, TDD + formal artifact first)

- **I1 — `Oquake` (draft §6, Tempo/splittable-KEM form).** Add the standardized balanced
  construction — BUA-sKEM + KDF-RO, no ideal cipher — as its own mode. Inherits the
  draft's external analysis; our `OquakePlus` (EKE) stays, byte-reproducible, as a
  separate choice.
- **I2 — `OquakePlusStd` (draft §8.2).** Draft-exact aPAKE confirmation per §8.1
  ([LLH24]/[Gu24]); port Appendix E test vectors as KATs. Validate our existing `pc_k`
  confirmation against it.
- **I3 — `CpaceOquake` / `CpaceOquakePlus` (draft §7/§8.3).** Sequential combiner [HR24]
  of CPace(X25519/P-384) ∘ OQUAKE, with X-Wing confirmation for the augmented variant;
  mirrors the ratchet's hybrid posture. The high-assurance options.
- **I4 — Timing.** Run the AUD-CT harness over every mode; adopt Tempo's SampleNTT fix
  wherever ML-KEM rejection-sampling sits on a secret-dependent path.
- **I5 — Formal + selection UX.** Extend `docs/formal/oquake-uc-proof.md` + the EasyCrypt
  artifacts to each added construction; pursue EasyPQC quantum-prover mechanization of the
  O2H step. Surface the mode choice in the descriptor builder / desktop + TUI settings
  with honest per-mode trade-off text (no certification claims).

## Increment E — aPAKE host-verifier (OquakePlusStd), design (draft §8.1/§8.2)

The augmented ("+") modes apply the §8.1 PAKE→aPAKE transform: the **host stores a
verifier**, not the password. This breaks talkrypt's symmetric descriptor and is the
"host-stores-verifier optionality" from the locked decision.

- **Registration (offline, host-side).** `GenVerifierMaterial(PRS, salt, U, S)`:
  `ksf_input = KDF.Extract(DST||"KSF", lv(PRS)||lv(U)||lv(S))`;
  `material = KSF.Stretch(ksf_input, salt, Nv + KEM.Nseed)` (KSF = argon2id);
  `v = material[..Nv]`, `seed = material[Nv..]`. `DeriveKEMSeed(seed, kem_blind)` →
  deterministic ML-KEM keypair. **Verifier = (v, pk, kem_blind, salt)** — the host stores
  this (runtime-only, host-side); it is NOT the password and NOT in the joiner's invite.
- **Session.** Both run the symmetric PAKE (OQUAKE for OquakePlusStd; CPaceOQUAKE for
  CpaceOquakePlus) keyed by **v** (not PRS) → SK, th. Then §8.1.2 password confirmation:
  the server uses SK, th, pk, kem_blind to challenge the client to prove knowledge of
  `seed` (client re-derives seed from its password + salt). Fail-closed on mismatch.
- **talkrypt mapping.** Host = server (stores the verifier); joiner = client (has the
  password + salt). The joiner's invite carries `salt` (+ U/S ids); the host keeps the
  verifier. Stage 1 reuses the merged Tempo-OQUAKE / CpaceOquake keyed by `v`.
- **Gate.** draft Appendix E.3 (OQUAKE+) / E.4 (CPaceOQUAKE+) KATs; self-consistency;
  fail-closed. A new attacker-reachable decoder (the confirmation challenge) ⇒ fuzz target.

**Resolved fork (locked decision):** the host verifier is a **sealed at-rest store**, offered
as an **optional layer** like the other custody backends. Built in three stages:

- **E1 — crypto core (DONE, PR pending).** `crates/crypto/src/oquake_plus.rs`: the full §8.1
  PAKE→aPAKE transform over the draft-conformant Tempo-OQUAKE — `GenVerifierMaterial`,
  `DeriveKEMSeed`, `GenVerifier`, and the §8.1.2 password confirmation (`PC.Challenge` /
  `PC.Respond` / `PC.Verify`) over **standard ML-KEM-1024**, composed as OQUAKE+
  `init`/`respond`/`finish`/`verify` (3 messages). Two verifier-KSF profiles:
  **`Draft`** = `scrypt(N=32768,r=8,p=1)` (draft §9.3.1 PC-KSF, byte-exact) and **`Talkrypt`**
  = argon2id (memory-hard, project default). **Byte-exact gate: draft Appendix E.3** KAT
  (`draft_e3_kat`) reproduces `v`, `seed`, `pk`, `msg1`, `msg2`, `msg3`, the inner-OQUAKE
  key/th, `client_key==server_key`, and the final transcript hash. Plus honest-run agreement
  (both profiles), wrong-password fail-closed, and `verify` rejecting a forged `msg3`. New
  attacker-reachable decoders (`respond`/`finish`/`verify` parse peer `msg1`/`msg2`/`msg3`
  pre-auth) ⇒ fuzz target `oquakeplus_decode`. `oquake_tempo` gained a DST-parameterized
  entry (`init_ctx_dst`/`respond_ctx_dst`, since §9 says the outer DST applies throughout the
  inner OQUAKE) and a transcript-hash output (`finish_th`, `TempoServer::th`); the balanced
  E.2 KAT stays byte-exact. `scrypt`/`argon2` added under `pq-pake`.
- **E2 — sealed at-rest `HostVerifier` store (DONE).** `crates/core/src/oquake_verifier.rs`:
  `HostVerifierRecord` (chat_fp, salt, U, S, profile, `Verifier`) sealed via the project
  `core::seal` primitive (same passphrase/hardware factors + QROM/L5 baseline as the identity
  seal) with `seal_record`/`open_record`, plus a file-backed `HostVerifierStore`
  (put/get/remove, atomic temp+rename, chat names hashed on disk). The chat fingerprint is
  sealed INTO the record and re-checked on load, so a sealed file copied to another chat's
  path fails to open (seal has no external-AAD hook). Off by default (feature `pq-pake`).
  Tests: seal/open round-trip, wrong-passphrase + tamper fail-closed, store put/get/remove,
  cross-chat-move rejected.
- **E3 — descriptor + engine wiring (DONE).** `OquakePlusStd` is now `runtime_supported`. The
  engine `mode_handshake` runs a 3-message OQUAKE+ pre-phase (`run_oquakeplus_prephase`:
  joiner=client init/finish, host=server respond/verify) and mixes the key into `root0`
  (`mix_oquakeplus_root`). The salt is derived deterministically from the invite token
  (`descriptor::oquakeplus_salt`), and `U`/`S` are fixed protocol ids, so the symmetric
  descriptor still works: the joiner holds the password; the host EITHER recomputes the
  verifier from a password it holds OR, for the true aPAKE property, serves from a sealed
  verifier injected via `Core::set_host_verifier` (the E2 store) with NO password. Missing
  credentials fail CLOSED (no fall-through to a password-unbound root). e2e tests: symmetric
  host-recomputes path, true-aPAKE host-verifier-no-password path, both with wrong-password
  fail-closed; the fail-closed "unwired mode" test moves to `CpaceOquakePlus`.
  **OquakePlusStd is now a live selectable mode.** (A full invite-format carry of `salt`/ids
  for cross-implementation registration is a later polish; the deterministic-salt mapping is
  self-consistent talkrypt-to-talkrypt.)

## Increment F — CpaceOquakePlus (hybrid augmented), DONE (draft §8.3)

`CpaceOQUAKE+ = CPace ∘ OQUAKE+` — the augmented counterpart of CpaceOquake, built by applying
the §8.1 aPAKE transform to the CpaceOquake combiner (equivalently: swap the combiner's PQ
stage-2 from plain Tempo-OQUAKE to the full OQUAKE+). The host stores a verifier; the client
proves password knowledge through the stage-2 confirmation; CPace adds the classical hybrid
half.

- **Crypto (`crates/crypto/src/cpace_oquake_plus.rs`).** CPace over Ristretto255 is stage 1;
  `oquake_plus` (OQUAKE+) is stage 2 with `public_context = th1`, `secret_context = key1` (§7
  chaining); the final key binds `key2 ‖ th2 ‖ key1`. 5-message flow (CPace `Ya`/`Yb` + OQUAKE+
  `msg1`/`msg2`/`msg3`). The client derives the verifier material once and keys BOTH the CPace
  stage and the inner OQUAKE+ over `v` (via the new `oquake_plus::init_with_material` seam), so
  client and host agree (draft §8.3 runs CPaceOQUAKE over `v`, not the raw PRS). Tests:
  agreement (both CPace profiles), wrong-password fail-closed, combiner-subderivation lock.
- **Profile honesty.** Sub-protocols are draft-conformant (CPace byte-exact to the IRTF
  Ristretto255 KATs; inner OQUAKE+ byte-exact to draft App. E.3). The COMBINED final-key KDF is
  a talkrypt profile, and the confirmation KEM is **ML-KEM-1024** (pure PQ), NOT the draft's
  hybrid **X-Wing** — so the combined output is not byte-identical to draft App. E.5. The hybrid
  password hiding comes from the CPace stage; an X-Wing `Draft` PC-KEM profile is possible
  future work. (Same talkrypt-profile stance the plain CpaceOquake took.)
- **Engine wiring.** `CpaceOquakePlus` is now `runtime_supported`; `run_cpaceoquakeplus_prephase`
  drives the 5-message flow and `mix_cpaceoquakeplus_root` folds the key into `root0`. Host
  recomputes the verifier from a held password OR serves an injected sealed verifier (E2) with
  NO password; missing credentials FAIL CLOSED. e2e: symmetric host-recomputes + true-aPAKE
  host-verifier-no-password, with wrong-password fail-closed.
- **Fuzzing.** The combiner introduces NO new byte decoder — it composes `cpace::decode`
  (fuzzed by `cpace_decode`) and `oquake_plus` `respond`/`finish`/`verify` (fuzzed by
  `oquakeplus_decode`); those targets cover its attacker-reachable parsing.
- The default-build fail-closed gate test (`unwired_pake_mode_is_refused_fail_closed`) is now
  gated to the no-`pq-pake` build (under `pq-pake` every PAKE mode is wired).

**Plan 0009 is complete: all four draft PAKEs (OQUAKE, OQUAKE+, CPaceOQUAKE, CPaceOQUAKE+) are
live selectable modes, plus the original EKE `OquakePlus`.**

## Increment G — X-Wing hybrid PC-KEM (draft §9.5.1), DONE

The augmented confirmation (§8.1.2) uses a KEM. The draft uses **ML-KEM-1024** for OQUAKE+ and
the **hybrid X-Wing** (ML-KEM-768 ⊕ X25519) for CPaceOQUAKE+ (§9.5.1), so the confirmation is
hidden against both a classical and a quantum attacker.

- **`crates/crypto/src/xwing.rs`** — X-Wing (draft-connolly-cfrg-xwing-kem) on the vetted
  `ml-kem` (ML-KEM-768) + `x25519-dalek` primitives with X-Wing's SHA3-256 combiner. Implements
  the **derandomized** key-gen/encaps (`GenerateKeyPairDerand`/`EncapsulateDerand`) the draft
  §4.1 requires (seed used directly, not the HPKE-style hashed DeriveKeyPair). **Byte-exact to
  the X-Wing draft KAT** (`draft_kat`): seed→pk, (pk,eseed)→(ct,ss), decaps→ss. Plus random
  round-trip + typed length errors.
- **PC-KEM parameterization.** `oquake_plus` gains `pub enum PcKem { MlKem1024, XWing }`; the
  registration (`GenVerifierMaterial`/`DeriveKEMSeed`/`GenVerifier`) and PC
  (`Challenge`/`Respond`) are generic over it (dynamic `Nseed`/`Nct`/`Npk`; `Verifier` carries
  its `kem`). ML-KEM-1024 stays the default so the **Appendix E.3 KAT remains byte-exact**.
  `oquake_plus::init`/`gen_verifier`/`gen_verifier_material`/`init_with_material` and the
  CpaceOquakePlus combiner thread the `PcKem`.
- **Engine defaults.** `OquakePlusStd` → ML-KEM-1024 (draft §9.3.1); `CpaceOquakePlus` →
  **X-Wing** (draft §9.5.1) — so the hybrid augmented mode now has a hybrid-classical+PQ
  confirmation end-to-end. The E2 sealed `HostVerifierRecord` codec gains a PC-KEM tag (magic
  bumped `TKVFY1`→`TKVFY2`) and stores the variable-length pk.
- **Tests / fuzzing.** OQUAKE+ and CpaceOquakePlus crypto agreement + wrong-password
  fail-closed run for BOTH PC-KEMs; the engine CpaceOquakePlus e2e now exercises X-Wing (incl.
  the host-verifier-no-password path); the E2 store has an X-Wing round-trip test; the
  `oquakeplus_decode` fuzz target exercises both PC-KEMs' decoders.
- **Scope honesty.** This delivers X-Wing as a *selectable, draft-conformant confirmation KEM*.
  Full byte-interop with draft Appendix **E.5** (the combined CPaceOQUAKE+ vector) additionally
  requires CPace-**X25519**+SHA-512 (we use Ristretto255), the draft's exact combiner KDF, and
  the §C.5 message encodings — out of scope here; the combined output stays a talkrypt profile.

## Increment H — invite-format salt carry for aPAKE registration (draft §8.1.1.2), DONE

The augmented modes need the registration `salt` before the client's first message. Until now
it was derived deterministically from the invite token; H lets a host carry an EXPLICIT salt in
the invite so a verifier can be registered under a random (draft-recommended) or
cross-implementation-chosen salt.

- **Descriptor v9.** New optional field `oquakeplus_salt_override: Option<[u8; 32]>`, carried
  in the invite (append-only wire bump v8→v9: `0` = absent, `1` = present + 32 bytes; the salt
  is public per §8.1.1.2). Builder `with_oquakeplus_salt`. `descriptor::oquakeplus_salt()` now
  returns the carried override when present, else the token-derived salt — so the engine
  (which already calls that accessor) needs no change. The salt is NOT folded into `root0`
  (it is public registration material), so `derive_root` is unchanged and a v8↔v9 difference
  with no override is byte-identical.
- **Tests.** Descriptor v9 salt round-trips through the invite + the accessor prefers the
  override + `derive_root` unaffected; the pre-v9 URI KAT still passes; an engine
  `OquakePlusStd` e2e with an explicit carried salt completes (both peers read it from the
  shared descriptor) with wrong-password still fail-closed.
- **Scope.** Carries the salt; the client/server identifiers `U`/`S` remain the fixed protocol
  constants (`OQP_U`/`OQP_S`) — carrying those too (for a registrar that chose different ids)
  is a trivial further v-bump if a concrete interop need arises.

## Increment I — CPace-X25519 (draft §9.5.1 / CPACE-X25519-SHA512), DONE

"Why Ristretto? it's not PQ" — correct that *neither* Ristretto255 nor X25519 is PQ; CPace is
the classical, non-load-bearing half (all PQ security is the ML-KEM/OQUAKE side). Increment B
chose Ristretto255 because `curve25519-dalek` ships a vetted hash-to-group only for it; raw
X25519 needs an Elligator2-to-Montgomery map dalek doesn't expose, and hand-rolling it is
forbidden. The pq-pake draft (§9.5.1) nonetheless specifies CPACE-X25519-SHA512, so increment I
moves the hybrid combiners onto X25519.

- **I-1 (vendor, PR #186):** vendored the Tor Project's `curve25519-elligator2` into
  `third-party/` (serial-only; **AVX/RUSTSEC-2026-0620 surface removed** by forcing the serial
  backend + deleting `src/backend/vector/`), optional under `pq-pake`, audit-scanned. See
  `third-party/curve25519-elligator2/TALKRYPT-PATCH.md`.
- **I-2 (this PR):** `crates/crypto/src/cpace.rs` gains a `Group { Ristretto255, X25519 }`
  dimension (alongside the `Profile` hash dimension). The X25519 generator is
  `map_to_curve_elligator2(decodeUCoordinate(SHA512(gen_str)[0:32], 255))` via the vendored
  crate; `scalar_mult`/`scalar_mult_vfy` is the X25519 ladder (`mul_clamped`, abort on the
  all-zero/low-order result). **Byte-exact to the IRTF CPace §B.1.1 generator and §B.1.6
  (symmetric) full ISK vectors** (generator, Ya, Yb, K, ISK). The B.3 Ristretto255 KAT still
  passes. Both hybrid combiners (`cpace_oquake`, `cpace_oquake_plus`) now key CPace over
  **X25519** — TK's PAKE combiners no longer use Ristretto255 (it stays available in `cpace.rs`
  for the standalone suite). CpaceOquakePlus's PC-KEM remains X-Wing (increment G), so it now
  matches draft §9.5.1 on both the CPace group and the confirmation KEM.
- **Still a talkrypt profile for the combined output:** the combiner's final-key KDF + message
  framing are house (not the draft's exact CPaceOQUAKE+ combiner/§C.5 encodings), so App. E.5
  byte-interop of the *combined* transcript is still out of scope; the CPace sub-protocol itself
  is now draft-byte-exact.

## Non-goals / guardrails

- Stays **experimental and off by default**; the stable Argon2-fold password mode and the
  v8 invite format remain byte-identical and the known-good rebuildable state.
- No certification/compliance claims; honest-scope wording preserved.
- Each increment is TDD + a formal artifact before code, per project convention.

## References

`draft-vos-cfrg-pqpake` (OQUAKE §6, CPaceOQUAKE §7, aPAKE §8, security §11, vectors
App. E); [BJ26] game-based QROM; [ABJ25] NoIC; [HR24]/[LL24] sequential PAKE combiner;
[LLH24]/[Gu24] PAKE→aPAKE; `draft-irtf-cfrg-cpace` (CPace, §7.2 groups, App. B KATs);
`draft-connolly-cfrg-xwing-kem` (X-Wing); Kemeleon encoding draft. See also
`docs/formal/oquake-uc-proof.md` (OQUAKE/OQUAKE+ UC),
`docs/formal/hybrid-pake-combiner-security.md` (the sequential combiner + X-Wing + CPace-group
written argument — the "+ formal" for the hybrid/augmented modes), and
`docs/compliance/fv-gap.md` (rows O-a, O-b).
