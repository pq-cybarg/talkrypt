# Hybrid PAKE combiner + X-Wing confirmation — written security argument

Companion to `docs/formal/oquake-uc-proof.md` (which covers the OQUAKE / OQUAKE+ core). This
document records the security rationale for the pieces plan 0009 increments C–I added on top of
that core:

1. the **sequential CPace ∘ OQUAKE combiner** (`CpaceOquake`, draft §7) and its augmented form
   (`CpaceOquakePlus`, draft §8.3);
2. the **X-Wing hybrid password-confirmation KEM** (`OquakePlusStd` uses ML-KEM-1024,
   `CpaceOquakePlus` uses X-Wing — draft §9.5.1);
3. the **CPace group** (Ristretto255 / X25519) as the classical half.

It is a **written** reduction argument citing the draft's §11 analysis and the component
assumptions; it is **not** a new machine-checked proof. Scope is honest throughout:
experimental, feature `pq-pake`, off by default; **NOT certified / accredited / audited**.

> TL;DR. The post-quantum guarantee rests entirely on the OQUAKE / ML-KEM half (covered in
> `oquake-uc-proof.md`). The CPace half is **classical, non-load-bearing defense-in-depth**;
> neither Ristretto255 nor X25519 is post-quantum. The sequential combiner is "secure as the
> strongest of its two halves", so adding CPace cannot weaken the PQ guarantee and adds a
> classical layer. The X-Wing confirmation KEM is IND-CCA-secure if **either** ML-KEM-768
> **or** X25519 is unbroken, so even the §8.1.2 confirmation is hybrid-hidden.

Primary sources: `draft-vos-cfrg-pqpake` (CPaceOQUAKE §7, CPaceOQUAKE+ §8.3, configs §9.4/§9.5,
security §11.2); `draft-irtf-cfrg-cpace` (CPace, §7.2 groups, App. B KATs); `draft-connolly-
cfrg-xwing-kem` (X-Wing); [HR24]/[LL24] (sequential PAKE combiners); [CONCRETE-HYBRID-KEMS].

---

## 1. The sequential combiner `CPace ∘ OQUAKE`

CPaceOQUAKE runs CPace first, then OQUAKE with CPace's session key `key1` fed as OQUAKE's
`secret_context` and CPace's transcript hash `th1` as its `public_context`; the combined key
binds `key2 ‖ th2 ‖ key1` (`th2` covers both stages). This is the "chaining" sequential
combiner of [HR24]/[LL24].

**Security claim (draft §11.2):** CPaceOQUAKE is *as secure as the strongest of its two
components*. Concretely, for the password-security game:

- If OQUAKE is secure (its PQ guarantee holds — ML-KEM IND-CCA + BUA-sKEM
  anonymity/uniformity, per `oquake-uc-proof.md`) then CPaceOQUAKE is secure **regardless of
  CPace**: `key1`/`th1` enter only as extra context to a second, independently-keyed PAKE whose
  own key `key2` already suffices. A total break of CPace's classical DLog hardness therefore
  does **not** break CPaceOQUAKE's PQ guarantee.
- Symmetrically, if CPace is secure then CPaceOQUAKE is secure even if OQUAKE is broken: the
  final key binds `key1`, so an adversary who cannot solve CPace's CDH cannot derive it.

Hence the combiner **cannot be weaker than the OQUAKE half** — adding CPace is pure
defense-in-depth. A concurrent/quantum adversary who breaks X25519 (Shor) is left facing the
full ML-KEM/OQUAKE PAKE; a (hypothetical) adversary who breaks OQUAKE is left facing classical
CPace.

**talkrypt-profile deviation (explicit).** talkrypt's combiner derives the *combined* final
key with the house `mac_kdf` (KMAC256 / HKDF-SHA384), not the draft's
`Extract(key2; DST‖"CPaceOQUAKE"‖th2‖key1)` Expand; and for the augmented mode the §8.1.2
confirmation runs over the inner OQUAKE key with a house combine of `th2 ‖ key1`, rather than
over the draft's §7-combined `SK`. These are **sound** — the final key still binds both halves'
keys and the confirmation transcript — but they are **not byte-identical** to the draft's
CPaceOQUAKE/CPaceOQUAKE+, so talkrypt makes **no App. E.4/E.5 byte-interop claim** for the
combined transcript. Achieving that would require swapping in the draft's exact §7 Extract/
Expand combiner and the §C.5 message encodings — a structural rework with no security gain,
deliberately out of scope. The *sub-protocols* are draft-byte-exact: OQUAKE to App. E.2,
OQUAKE+ to App. E.3, CPace-X25519 to the IRTF CPace §B.1 vectors, X-Wing to the X-Wing KAT.

## 2. The augmented transform over the combiner (`CpaceOquakePlus`)

CpaceOquakePlus applies the §8.1 PAKE→aPAKE transform to the combiner: the host stores a
verifier `(v, pk, kem_blind)` (never the password); the symmetric combiner runs keyed by `v`;
then a §8.1.2 password-confirmation exchange proves the client can derive the confirmation
KEM's decapsulation key from its `seed` + the host-supplied (encrypted) `kem_blind`. The
augmented security properties (offline-guessing resistance on a stolen verifier; online-only
guessing; explicit authentication / fail-closed) are exactly those argued for OQUAKE+ in
`oquake-uc-proof.md` §§2–5 — the combiner only changes *what symmetric PAKE key* feeds the
confirmation, not the confirmation's own argument. The classical-ROM UC result and the QROM
extraction barrier carry over unchanged (they are properties of the confirmation + the PQ PAKE
half, both present here).

## 3. The X-Wing hybrid confirmation KEM

The §8.1.2 confirmation encapsulates to the verifier's KEM public key. `OquakePlusStd` uses
**ML-KEM-1024** (pure PQ); `CpaceOquakePlus` uses **X-Wing** = ML-KEM-768 ⊕ X25519
(draft §9.5.1), combined by `ss = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ XWingLabel)`.

**Claim.** X-Wing is IND-CCA-secure if **either** ML-KEM-768 **or** X25519 is unbroken (the
standard hybrid-KEM combiner result; X-Wing's SHA3-256 combiner is a secure KEM combiner in the
ROM, and its analysis is given in the X-Wing draft). Therefore the confirmation challenge — a
one-time-pad of `ct ‖ kem_blind` under an HKDF stream keyed by the PAKE session key, plus a
KEM-ciphertext the client must decapsulate — hides `kem_blind`/the confirmation key against
**both** a classical and a quantum attacker. This is why the draft pairs the *hybrid* CPace
combiner with a *hybrid* confirmation KEM: the augmented guarantee is then hybrid end-to-end.

talkrypt's X-Wing is **byte-exact to the X-Wing draft KAT** (`xwing::tests::draft_kat`), built
on the vetted `ml-kem` (ML-KEM-768) + `x25519-dalek` primitives (the vendored
`curve25519-elligator2` is used only for the CPace generator map, not for X-Wing). DeriveKeyPair
uses the seed directly (`GenerateKeyPairDerand`), per draft §4.1.

## 4. The CPace group (Ristretto255 / X25519) — classical, non-load-bearing

CPace contributes **zero** post-quantum security; its role is (a) a classical password-hiding
PAKE layer and (b) defense-in-depth cover should OQUAKE have a flaw. Both groups are vetted:

- **Ristretto255** — CPace's spec-recommended primary suite; vetted hash-to-group via
  `curve25519-dalek`'s `from_uniform_bytes`. Byte-exact to the IRTF CPace §B.3 KAT.
- **X25519** (draft §9.5.1) — generator via Elligator2-to-Montgomery
  (`map_to_curve_elligator2(decodeUCoordinate(H(gen_str)[0:32], 255))`) from the vendored,
  serial-only, AVX-patched `curve25519-elligator2`; the ladder aborts on the all-zero /
  low-order result (`scalar_mult_vfy`). Byte-exact to the IRTF CPace §B.1.1 generator and
  §B.1.6 symmetric-ISK vectors. No hand-rolled Elligator2.

Neither is load-bearing for the PQ claim; a Shor-capable adversary voids CPace entirely and the
guarantee falls back to the OQUAKE/ML-KEM half (§1).

## 5. What is machine-checked vs written (honest scope)

| Property | Status |
|---|---|
| OQUAKE / OQUAKE+ classical-ROM UC; QROM game-based pair; QROM-UC barrier | machine-assisted + written — `oquake-uc-proof.md`, EC skeletons (O-a) |
| X-Wing correctness (the confirmation KEM primitive) | **byte-exact KAT** vs the X-Wing draft vector |
| CPace-X25519 / Ristretto255 generator + ISK | **byte-exact KATs** vs IRTF CPace §B.1/§B.3 |
| Sequential combiner "strongest-of-two" | **written** (this doc) + draft §11.2; no new EC model |
| X-Wing hybrid IND-CCA "either component" | **written** (this doc) + X-Wing draft; relates to fv-gap **C-b** (hybrid-combiner-not-modeled) |

## 6. Open / tracked

- No new machine-checked model for the sequential combiner or the X-Wing combiner; the
  properties rest on the cited written analyses + the component assumptions (IND-CCA, CDH/DLog,
  KDF/MAC-PRF). Tracked in `docs/compliance/fv-gap.md` (rows C-b, and the new
  CPaceOQUAKE/X-Wing/CPace-X25519 rows).
- **No App. E.4/E.5 byte-interop** for the combined transcript (§1, talkrypt-profile combiner);
  the sub-protocols are draft-byte-exact.
- External / independent review of this argument and the implementations.
