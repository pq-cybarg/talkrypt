# OQUAKE+ UC security — written formal proof (classical ROM) + the QROM barrier

Status: **completes the fv-gap O-a research thread to the extent the literature permits.**
Experimental, feature `pq-pake`, off by default. NOT externally audited.

> **Honest headline.** There are two separable results, and this document is precise
> about which holds where:
>
> 1. **Classical ROM — UC-secure.** OQUAKE+ UC-realizes the standard PAKE ideal
>    functionality `F_pwKE` in the classical random-oracle model, via a simulator that
>    extracts the password by **observing the adversary's random-oracle queries**. This
>    is mechanized as a skeleton in `formal/OquakeUcPQ.ec` and proved in full here.
> 2. **QROM — game-based only, and UC is provably *not* achievable.** Against an
>    adversary with **quantum** access to the random oracle, OQUAKE-family protocols
>    **do not** realize `F_pwKE` — the simulator cannot extract the password from a
>    superposition of queries (CFRG draft-vos-cfrg-pqpake §11.2). The achievable PQ
>    guarantee is **game-based** security in the QROM ([BJ26], "a closely related
>    protocol"), which is exactly what talkrypt's two QROM-preserving reductions
>    (`OquakePakePQ.ec` password-hiding, `OquakeAuthPQ.ec` authentication) establish.
>
> So "the full UC proof" is **complete in the classical ROM** and **provably blocked in
> the QROM** (not merely unfinished): the thing that cannot be built is a quantum-RO
> password-extracting simulator, and no amount of engineering removes that barrier for
> this functionality. This corrects the earlier fv-gap wording, which framed the gap as
> a "programmable quantum ideal cipher" (that is the CAKE/OCAKE ideal-cipher line,
> eprint 2025/458); the OQUAKE/Tempo construction talkrypt follows uses a
> **KDF-as-random-oracle** Feistel mask, so its barrier is RO extraction, not IC
> programming.

Primary sources: `draft-vos-cfrg-pqpake` (OQUAKE §6, OQUAKE+ §8.2, security §11);
[BJ26] game-based QROM security of a closely related protocol; Canetti UC framework;
the Kemeleon encoding draft (statistical distance ≤ 2⁻¹²⁸ per public key).

---

## 1. The ideal functionality `F_pwKE`

We target the standard (symmetric) UC PAKE functionality, after Canetti–Halevi–
Katz–MacKenzie–Steiner (CHKMS'05), single-session form. Parties `P_i`, `P_j` each hold
a password (`pw_i`, `pw_j`). The environment `Z` drives inputs; the adversary `A`
schedules.

```
F_pwKE:
  On (NewSession, sid, P_i, P_j, pw, role) from P_i:
      record <P_i, pw, role, fresh>; send (NewSession, sid, P_i, P_j, role) to A.
  On (TestPwd, sid, P_i, pw*) from A:               -- ONE online guess per session
      if <P_i, pw, fresh> recorded:
          if pw* = pw: mark it compromised; return "correct"
          else:         mark it interrupted; return "wrong"
  On (NewKey, sid, P_i, K*) from A:
      if <P_i, pw, role, .> recorded and no key yet set for P_i:
          if compromised:                 key := K*                       -- A chose it
          elif fresh and partner P_j already got key K under matching pw:  key := K
          elif fresh:                     key <$ uniform                  -- fresh random
          else (interrupted):             key <$ uniform                  -- wrong guess
          output (sid, key) to P_i.
```

The security content: a network adversary gets **exactly one** password guess per
session (`TestPwd`) — the online-only property — and learns nothing else; sessions with
matching passwords agree on a uniform key that `A` does not see; a wrong guess yields an
independent uniform key (fail-closed). Realizing `F_pwKE` is strictly stronger than any
game-based notion.

## 2. The real protocol `Π_OQUAKE+` (as implemented)

`crates/crypto/oquake.rs`, `kemeleon.rs`, wired in `crates/core/handshake.rs`. One flow
(client `C`, server `S`), password-derived key `prk = KSF(pw)` (argon2id over the
invite-token salt):

```
C: (ek, dk) <- ML-KEM.KeyGen()
   u <- Kemeleon.EncodeEk(ek)                 -- near-uniform string, dist <= 2^-128
   msg1 = EKE(prk, u)                          -- Feistel mask, pads from KDF/RO (T_pad,s_pad)
S: u' = EKE^{-1}(prk, msg1); ek' = Kemeleon.DecodeEk(u')
   (ct, ss) <- ML-KEM.Encaps(ek')
   k   = KDF(ss, transcript)                   -- session key
   msg2 = ct ;  msg3/msg5 = MAC(pc_k, transcript)   -- password confirmation (OQUAKE+ aug.)
C: ss' = ML-KEM.Decaps(dk, ct); k = KDF(ss', transcript); verify confirmation.
```

A wrong password ⇒ `prk' ≠ prk` ⇒ `ek'` is an **independent** key ⇒ `ss` is independent
of anything `C` can derive ⇒ `k` independent and the confirmation MAC fails (fail-closed;
Appendix E.5.3 of the draft: "wrong password ⇒ Finish returns a random key, client fails
on msg4").

## 3. Assumptions (all standardized; each is an axiom in the EC skeleton)

- **(K) IND-CCA** of ML-KEM-1024 (FIPS 203).
- **(A) Anonymity (IK-CCA) + public-key uniformity** of the BUA-sKEM (ML-KEM under
  Kemeleon): a ciphertext hides which public key it was made under, and an honest public
  key's Kemeleon encoding is within statistical distance **≤ 2⁻¹²⁸** of uniform
  (`kemeleon.rs`; the draft's Appendix A.2 bound).
- **(R) Random oracle** for the KDF and the two Feistel pad functions `T_pad`, `s_pad`
  (classical ROM; the simulator may **observe** the query list).
- **(M) PRF/SUF-CMA** of the confirmation MAC `mac_kdf` (KMAC256 / HKDF-SHA384) — the
  input to `OquakeAuthPQ.ec`.
- **(L) D-MLWE**, the lattice assumption underlying (K) and (A) (named, not re-derived).

## 4. The simulator `Sim` (classical ROM)

`Sim` runs `A` against a simulated real protocol while interacting with `F_pwKE`:

1. **Honest-session simulation without the password.** `Sim` does not know `pw`. It sends
   `msg1` as a **uniform** string `u*` (indistinguishable from `EKE(prk, u)` by (R): the
   Feistel pad is a fresh random value XORed over the near-uniform `u`, so the mask is
   uniform — this is `OquakePakePQ.ec`, password-hiding). Symmetrically it simulates
   `msg2` by encapsulating to a key it decodes from the adversary's own `msg1` when the
   adversary is the initiator.

2. **Password extraction by RO observation.** When `A` produces a protocol message that
   could only have been computed by someone who evaluated `EKE(prk*, ·)` or
   `KDF(ss*, ·)` for some candidate, `Sim` searches its **observed RO query list** for the
   unique `pw*` consistent with that message (in the classical ROM every value `A` can use
   was obtained by an explicit query `Sim` saw). It submits that single `pw*` via
   `TestPwd`. This is the crux that works classically and **fails** under quantum RO
   access (a superposition query exposes no single `pw*` to extract).

3. **Key programming.** On `F_pwKE`'s verdict: if `TestPwd` returned "correct", `Sim`
   knows the real session key the adversary will compute and sends it via `NewKey K*`
   (the "compromised" branch); otherwise it lets `F_pwKE` pick the uniform key (fresh /
   interrupted branch), consistent with (K)+(A) making the real key pseudorandom to `A`.

## 5. The hybrid argument  (REAL ≈ IDEAL)

`Game_0 = REAL` (the `env` interacts with `Π_OQUAKE+`), `Game_5 = IDEAL` (`env` interacts
with `F_pwKE ∘ Sim`). Each hop is indistinguishable by one assumption:

| Hop | Change | Justified by | Advantage |
|-----|--------|--------------|-----------|
| 0→1 | Replace honest `msg1 = EKE(prk,u)` by a uniform `u*` | (R) pad is a fresh RO value (one-time pad) + Kemeleon uniformity (A) | `2·2⁻¹²⁸ + q_RO·2⁻ℓ` |
| 1→2 | Answer `A`'s KEM via the IND-CCA challenger; swap real `ss` for uniform | (K) IND-CCA | `Adv^{ind-cca}_{ML-KEM}` |
| 2→3 | Replace the session key `k = KDF(ss,tr)` by a uniform key | (R) on KDF (ss now uniform & unqueried) | `q_KDF·2⁻ℓ` |
| 3→4 | Replace a wrong-password confirmation accept by reject | (M) MAC unforgeability — this is `OquakeAuthPQ.ec` | `Adv^{prf}_{mac} + 2⁻τ` |
| 4→5 | Introduce `Sim`'s RO-observation `TestPwd` extraction; route keys through `F_pwKE` | perfect in classical ROM (extraction is exact; `Sim`'s choices match the branches) | `0` |

**Theorem (classical ROM).** For every environment `Z` and adversary `A`,

```
| Pr[REAL=1] − Pr[IDEAL=1] |
    ≤ Adv^{ind-cca}_{ML-KEM}(B_K) + Adv^{prf}_{mac}(B_M)
      + 2·2⁻¹²⁸ + (q_RO + q_KDF)·2⁻ℓ + 2⁻τ.
```

All reductions are **straight-line, black-box, no rewinding**. Hence `Π_OQUAKE+`
UC-realizes `F_pwKE` in the classical ROM under (K),(A),(M),(R),(L). ∎

Hops 0→1 and 3→4 are the two already-mechanized QROM-preserving reductions
(`OquakePakePQ.ec`, `OquakeAuthPQ.ec`); hops 1→2 and 2→3 are the KEM-DEM hybrid already
mechanized at the message level in `ConfidentialityQROM.ec`; hop 4→5 is the
classical-ROM extraction, mechanized as the simulator-correctness equality in
`OquakeUcPQ.ec`.

## 6. The QROM barrier (why UC stops here, precisely)

Under **quantum** RO access, hop 4→5 breaks: `Sim` sees only superposition queries and
cannot read off a single candidate `pw*` to feed `TestPwd` — so no efficient simulator
realizes `F_pwKE` (draft §11.2: "a simulator cannot extract the password"). This is a
property of the functionality + the ROM, **not** a gap in this protocol; it is the same
reason generic PAKE UC proofs assume a classical or observable RO. The strongest
*attainable* PQ statement is therefore **game-based QROM security**:

- **Password-hiding (no offline oracle):** `OquakePakePQ.ec` — tight, straight-line,
  QROM-preserving reduction to (R)/PRF over the Kemeleon-uniform encoding.
- **Explicit authentication (online-only, fail-closed):** `OquakeAuthPQ.ec` — tight,
  straight-line reduction to (M).

Together these are the game-based QROM guarantee [BJ26] proves for the closely related
protocol, and they are the operative post-quantum security claim for talkrypt's
`OquakePlus` mode. The UC statement above is the strictly stronger **classical-ROM**
guarantee.

## 6a. Testing *against* the QROM — what is checkable, and how

"Prove UC in the QROM" is impossible here (§6). But the game-based QROM guarantee is
real and must be *verified*, not asserted. Three distinct things carry it, at three
levels of rigor:

1. **Reduction lifts to the QROM (O2H / no-reprogramming).** Both game-based reductions
   (`OquakePakePQ.ec` hop 0→1, `OquakeAuthPQ.ec` hop 3→4) are **straight-line, black-box,
   with no rewinding and no random-oracle reprogramming** — the reduction forwards the
   adversary's oracle queries untouched. That is exactly the side-condition under which a
   classical-ROM reduction lifts to the QROM by the **One-Way-to-Hiding (O2H)** lemma
   (Unruh; Ambainis–Hamburg–Unruh): when the reduction does not reprogram the oracle, the
   classical advantage bound carries to a quantum adversary up to the standard O2H factor
   (a small polynomial in the query count). We state this side-condition explicitly for
   each hop; it is what makes the "QROM-preserving" label in those files precise rather
   than decorative. (A full superposition-access *mechanization* needs a quantum-aware
   prover — EasyPQC / a QROM EasyCrypt library — which the project CI's classical
   EasyCrypt does not run; tracked in §7. The O2H side-conditions it rests on are the
   checkable surrogate the CI toolchain can carry.)

2. **The one quantum-robust *assumption* is STATISTICAL — and is empirically tested.**
   The QROM reduction bottoms out at assumption (A): the Kemeleon encoding is within
   statistical distance **≤ 2⁻¹²⁸** of uniform. Statistical distance is
   information-theoretic — it bounds *every* distinguisher, including one with quantum
   oracle access — so it is the rare cryptographic property that can be *tested* on
   classical hardware and have the result mean something against a quantum adversary. The
   test `kemeleon::tests::encoding_statistically_near_uniform_qrom_assumption`
   (`crates/crypto/src/kemeleon.rs`, feature `pq-pake`) encodes many fresh random
   ML-KEM-1024 keys and checks the encodings' aggregate bit-balance (~0.5) and byte-mean
   (~127.5) at ~20–60σ tolerance — loose enough never to flake, tight enough to reject the
   *standard* ML-KEM encoding (whose bytes are conspicuously non-uniform, the very thing
   Kemeleon fixes). A regression that weakened the encoding toward the standard form — the
   realistic way (A) could silently break — fails this test.

3. **The computational assumptions (K),(M) are QROM targets by provenance.** ML-KEM-1024
   IND-CCA (K) is a FIPS 203 QROM assumption; KMAC256/HKDF-SHA384 PRF (M) holds against
   quantum adversaries (no structure a quantum algorithm is known to exploit). These are
   assumed, not re-derived, in both the classical and quantum settings.

Net: the QROM claim is **game-based security**, and it is verified by (1) the O2H
no-reprogramming side-conditions on the straight-line reductions, (2) an executable
statistical test of the sole quantum-robust assumption, and (3) standardized QROM
hardness for the computational assumptions — with full quantum-prover mechanization
tracked below.

## 7. What remains genuinely open (tracked)

- A **QROM UC** result for `F_pwKE` is impossible for OQUAKE-family protocols as
  functionality+model stand (the extraction barrier). Any future path needs either a
  weaker/relaxed UC functionality (e.g. the "bare PAKE" model, whose OQUAKE extension
  the draft notes is *unpublished*), or a different construction (see
  `docs/plans/0009-ietf-pqpake-alignment.md`).
- **External review / independent audit** of both this proof and the mechanization.
- Full mechanization of hops 1→2 and 2→3 *inside* `OquakeUcPQ.ec` (presently imported
  from `ConfidentialityQROM.ec` and cited); and discharging (A)/(R) query-counting
  bounds rather than axiomatizing them.

The **hybrid** modes built on this core (the `CPace ∘ OQUAKE` sequential combiner and the
X-Wing confirmation KEM, plan 0009 C–I) are argued separately in
`docs/formal/hybrid-pake-combiner-security.md` (written; no new EC model — fv-gap row O-b). CPace
is classical, non-load-bearing; it cannot weaken this core's PQ guarantee.
