# Plan 0008 — PQ-PAKE for the channel password (Onyx L-1 true fix)

Status: DESIGN / DECISION PENDING (2026-12-11). Resolves the residual in Onyx L-1:
a password-gated channel currently folds the password into the session root via
Argon2id (64 MiB/t3 after L-1), which is **not a PAKE** — an invite-holder who
captures a password-gated handshake can mount an **offline** dictionary attack,
bounded only by the Argon2 cost. Any value deterministically derived from the
password (the root, and therefore the M-1 key-confirmation MAC) is offline-testable;
**M-1 does not fix this** (it arguably adds an oracle). Only a true PAKE removes the
offline surface: no password-derived value is offline-checkable; each guess costs one
online interaction.

Honest-scope invariant stands: NOT certified / accredited / audited. Standing project
rule: **never hand-roll crypto; use vetted primitives** — central to the options below.

## State of the art (researched 2026-12-11)

- **(O)CAKE** (Beguinet et al., ACNS 2023): a generic PAKE-from-KEM recipe,
  instantiable with ML-KEM. OCAKE is EKE-style: the initiator password-encrypts the
  KEM public key under an **ideal cipher**, so without the password the transcript is
  not offline-testable.
- **"CAKE requires programming"** (eprint 2025/458): gives a full PQ security proof
  for OCAKE **but** shows a meta-reduction impossibility — provable PQ security for
  ML-KEM-class KEMs requires a **programmable quantum ideal cipher** (QROM), a
  non-trivial assumption. Tight BPR-model proof for an OCAKE variant: eprint 2023/1368.
- **IETF draft-vos-cfrg-pqpake-04** (OQUAKE / OQUAKE+): the closest to standards-track.
  ML-KEM-768/1024, a 2-round Feistel to password-encrypt the public key, and
  **Kemeleon encoding** of ML-KEM keys/ciphertexts so the ideal-cipher step does not
  leak structure (ML-KEM keys are NOT uniform bytes — encrypting them naively lets an
  attacker test guesses by checking for a well-formed key). Still a **draft**.
- **Hybrid OKEM** (Günther, eprint 2025/408): hybrid DHKEM + ML-KEM, UC-secure against
  adaptive corruptions — strongest, most complex.
- **No vetted/stable Rust implementation exists** of OQUAKE/OCAKE as of this writing.

## Why this is hard here

A correct ML-KEM PAKE needs: (1) **Kemeleon-style uniform encoding** of ML-KEM public
keys AND ciphertexts; (2) an **ideal cipher** (EKE/Feistel) over those encodings; (3)
**key confirmation** both ways (talkrypt has this post-M-1); (4) a security argument
that rests on a programmable quantum ideal cipher. Items (1)–(2) are novel, unvetted
cryptographic code — squarely what the project's "never hand-roll" rule forbids
shipping as load-bearing without a vetted implementation or external review.

## Options

- **A — Implement OQUAKE+ ourselves** (ML-KEM-1024 + Kemeleon + Feistel-EKE, per the
  IETF draft), behind the existing optional password feature. Gives the real PQ-PAKE,
  but is bespoke, draft-stage, unvetted crypto → must carry explicit honest-scope
  caveats and ideally external review / FV; highest risk; conflicts with "never
  hand-roll" unless we treat it as experimental and gate it off by default.
- **B — Hybrid now (CPace ⊕ PQ handshake)**: use a vetted classical CFRG PAKE (CPace)
  for the PAKE property immediately, composed with the existing ML-KEM handshake for
  PQ confidentiality. Removes the **classical** offline oracle now; a **quantum**
  attacker could still break CPace's group and offline-guess the password. PQ-PAKE
  rides the draft's maturation (draft-vos hybrid / OKEM). Needs a vetted CPace crate.
- **C — Interim online-only hardening (no new PAKE)**: keep 64 MiB Argon2; add a
  per-peer/per-token **rate-limit / lockout** on password-gated handshake attempts so
  guessing is bounded ONLINE; strengthen guidance toward high-entropy passwords;
  adopt a PAKE when a vetted implementation lands. Respects "never hand-roll"; does not
  remove the offline surface (an invite-holder with a captured transcript still guesses
  offline at the Argon2 cost) — it bounds the online vector and buys time.
- **D — Decision-record now, implement later**: this document + the interim hardening
  from C, with A or B scheduled against a vetted-implementation gate.

## Decision (2026-12-11)

**Option A — implement OQUAKE+ now — ADDITIVELY, as a new opt-in password mode, with
formal proofs.** Operator's directive, with these constraints:

1. **Preserve existing functionality / known stable state.** The current Argon2id
   password-fold mode is NOT removed or changed in behavior. A build of the current
   `v1.0.0-rc.*` state remains byte-reproducible; OQUAKE+ is purely additive.
2. **Feature-gated, off by default.** OQUAKE+ ships behind a Cargo feature (e.g.
   `pq-pake`) and is selected per-channel via a new descriptor password-mode field
   (default = the existing Argon2 fold). A default build reproduces the known-good
   state with no OQUAKE+ code on the load-bearing path.
3. **Honest scope.** OQUAKE+ is an experimental, not-externally-audited construction
   resting on a programmable-quantum-ideal-cipher assumption (eprint 2025/458); the
   UI/docs say so. It is offered as the *stronger* password option (removes the
   offline oracle), not as a certified guarantee.
4. **Formal proofs required.** The construction gets EasyCrypt/F* coverage (PAKE
   security in the BPR/UC model against the stated assumptions) alongside the Rust,
   tracked in `fv-gap.md` like the rest of the formal suite — not a prose-only claim.

### Increments (each its own TDD + FV + PR)

1. **Kemeleon encoding** for ML-KEM-1024 public keys and ciphertexts (uniform-bytes
   encode/decode), with round-trip + statistical-uniformity tests and a fuzz target.
2. **Ideal-cipher EKE step** (Feistel over the Kemeleon encoding) — the password-
   encryption of the KEM public key / ciphertext.
3. [DONE] **OQUAKE+ flow** integrated as an optional handshake password mode (3-message,
   key-confirmation both ways — composes with the existing M-1 confirmation).
4. **Descriptor password-mode selector** (v9): `Argon2Fold` (default, legacy) vs
   `OquakePlus`; `pq-pake` feature gates the latter. Preserves v8 behavior.
5. **Formal proofs** (EasyCrypt): OQUAKE+ PAKE security reduction; update `fv-gap.md`.
6. **Guidance + honest-scope** docs; engagement note that this wants external review.

Until increment 4 lands, the default password mode stays Argon2id (64 MiB/t3) with the
honest L-1 documentation (offline-guessable by an invite-holder, bounded by the Argon2
cost). This plan file is the standing tracker.

## Kemeleon spec (locked from draft-irtf-cfrg-kemeleon + draft-vos-cfrg-pqpake)

Constants: `q = 3329`, `n = 256`, `k = 4` (ML-KEM-1024), `b = ceil(n·log2 q) = 2996`.
OQUAKE+ uses statistical-distance parameter **`t = 132`** (tighter than Kemeleon's own
t=76), so the per-polynomial target size is `2^(b+t) = 2^3128` → **391 bytes/poly**;
`Npk = k·391 + 32(ρ) = 1596`. Only the **encapsulation key** is Kemeleon-encoded;
**ciphertexts are NOT** (they stay the standard 1568 bytes for ML-KEM-1024).

`VectorEncode(a)`  (a = 256 coefficients in [0,q), a[1] least significant):
```
r = 0
for i in 1..=n:  r += q^(i-1) * a[i]          # mixed-radix, base q
m = uniform in [0, floor((2^(b+t) - r) / q^n)] # randomized, NON-rejection, secret m
r = r + m * q^n
return r as a (b+t)/8 = 391-byte little-endian string
```
`VectorDecode(r)`:  `r = r mod q^n; for i in 1..=n { a[i] = r mod q; r = r / q }`.

`EncodeEk((t,ρ))` = `VectorEncode(t[0]) ‖ … ‖ VectorEncode(t[k-1]) ‖ ρ`; `DecodeEk`
splits k fixed 391-byte blocks + 32-byte ρ and `VectorDecode`s each. The ML-KEM-1024
ek from `ml-kem`'s `as_bytes()` is `byteEncode_12(t)` (4×384 B) ‖ ρ (32 B); the 12-bit
little-endian coefficient (un)packing is the input to `VectorEncode`.

Implementation notes: big-integer arithmetic over ~3136-bit values uses **crypto-bigint**
(RustCrypto, constant-time, fixed-size `Uint`) — NOT num-bigint (variable-time). `m` is
drawn from the health-gated secure RNG over the computed range and MUST stay secret
(it is the encoding's hiding randomness). Appendix E of draft-vos provides KATs
(`kemeleon_m` per polynomial) to pin against once implemented.
