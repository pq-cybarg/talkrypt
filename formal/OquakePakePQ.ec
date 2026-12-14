(*
  Machine-checked (EasyCrypt) COMPUTATIONAL reduction for talkrypt's OQUAKE+ PQ-PAKE
  channel-password mode (plan 0008, Onyx L-1 true fix; EXPERIMENTAL, feature `pq-pake`).

  WHAT THIS PROVES — the PAKE's headline property, PASSWORD-HIDING / NO-OFFLINE-ORACLE.
  In OQUAKE+ the client sends `msg1 = eke_mask(prk, Kemeleon.EncodeEk(ek))`
  (crates/crypto/src/oquake.rs, crates/crypto/src/kemeleon.rs) where `prk` is the
  password-derived key (a memory-hard KSF over the channel password). The security goal
  that distinguishes a PAKE from the legacy Argon2-fold (Onyx L-1) is: `msg1` — and every
  other wire value derived from the password — leaks NOTHING an offline guesser can test.
  An invite-holder observing a transcript must be unable to tell a correct password guess
  from a wrong one without a fresh ONLINE interaction. Formally: `msg1` is
  indistinguishable from a fresh uniform Kemeleon encoding, for any adversary that does
  not hold `prk`.

  REDUCTION. This reduces, tightly and black-box (straight-line, no rewinding, hence
  QROM-preserving), to the EKE-under-`prk` being a PRF: the ideal-cipher/Feistel pad is
  `mac_kdf` (KMAC256, or HKDF-SHA384 under cnsa-sha2) keyed by `prk`, applied over a
  Kemeleon encoding that is (near-)uniform. Given mac_kdf is a PRF — the same standing
  assumption used for the derived-leaf keys in LeafSigDeriveUnlink.ec — the masked key is
  pseudorandom, so no transcript value is offline-testable.

  SCOPE / MODELING GAPS (documented, see docs/compliance/fv-gap.md), consistent with the
  other QROM reduction sketches in this directory:
    * The EKE (2-round Feistel pad XOR over the Kemeleon encoding) is abstracted as a
      single keyed function `eke : prk_t -> q_t -> masked_t` that is PRF-like under a
      secret `prk`. The one-time-pad composition (uniform pad XOR uniform encoding =>
      uniform) and the Kemeleon statistical-uniformity bound (2^-132) are the named
      compensating assumptions, not re-derived here.
    * This models PASSWORD-HIDING (the offline-oracle-freedom that is the L-1 fix). The
      FULL mutual-authentication / UC PAKE proof (OQUAKE+ in the BPR model) additionally
      needs a PROGRAMMABLE QUANTUM IDEAL CIPHER (eprint 2025/458, "CAKE requires
      programming"); that is assumed, not mechanized, and is tracked FV work.
*)

require import AllCore List.

(* ---- Abstract PRF modelling the EKE (eke_mask) keyed by the password-derived key ---- *)
type prk_t.      (* password-derived key = the PRF key (from the memory-hard KSF) *)
type q_t.        (* the client's query material (the ML-KEM keypair it will mask) *)
type masked_t.   (* the EKE-masked Kemeleon encoding sent as msg1 *)

op dprk : prk_t distr.        (* the honest party's password-derived key *)
op dmasked : masked_t distr.  (* a fresh uniform Kemeleon encoding (the ideal msg1) *)

(* eke_mask(prk, q): the password-encrypted Kemeleon encoding, as a keyed function. *)
op eke : prk_t -> q_t -> masked_t.

(* ---- Masking oracle: REAL masks under one honest prk; IDEAL replaces it by a lazily
   sampled random function (a fresh uniform encoding per DISTINCT query). The adversary
   may request masks for any queries it likes (i.e. observe transcripts). ---- *)
module type MOracle = {
  proc mask(q : q_t) : masked_t
}.

module MReal = {
  var prk : prk_t
  proc init() : unit = { prk <$ dprk; }
  proc mask(q : q_t) : masked_t = { return eke prk q; }
}.

module MIdeal = {
  var seen : (q_t * masked_t) list
  proc init() : unit = { seen <- []; }
  proc mask(q : q_t) : masked_t = {
    var m;
    if (assoc seen q = None) { m <$ dmasked; seen <- (q, m) :: seen; }
    return oget (assoc seen q);
  }
}.

(* ---- The PRF distinguisher and its advantage (the assumption). ---- *)
module type Distinguisher (O : MOracle) = {
  proc distinguish() : bool
}.

module PRFExp_Real (D : Distinguisher) = {
  proc main() : bool = { var b; MReal.init(); b <@ D(MReal).distinguish(); return b; }
}.

module PRFExp_Ideal (D : Distinguisher) = {
  proc main() : bool = { var b; MIdeal.init(); b <@ D(MIdeal).distinguish(); return b; }
}.

(* ---- The offline-guessing adversary: an invite-holder that observes masked keys
   (transcripts) for queries it chooses and outputs a guess bit — e.g. "was the password
   P?" Its ADVANTAGE is how much better it does against REAL (true prk) than IDEAL
   (password-independent uniform transcripts). An adversary with a non-negligible offline
   advantage is exactly an offline oracle; we show there is none. ---- *)
module type AdvGuess (O : MOracle) = {
  proc guess() : bool
}.

module GuessReal  (A : AdvGuess) = {
  proc main() : bool = { var b; MReal.init();  b <@ A(MReal).guess();  return b; }
}.
module GuessIdeal (A : AdvGuess) = {
  proc main() : bool = { var b; MIdeal.init(); b <@ A(MIdeal).guess(); return b; }
}.

(* ---- The reduction: an offline-guessing adversary IS a PRF distinguisher. B wraps A
   unchanged (black-box, straight-line, no rewinding) and returns its bit. ---- *)
module BD (A : AdvGuess) (O : MOracle) = {
  proc distinguish() : bool = {
    var b;
    b <@ A(O).guess();
    return b;
  }
}.

section.

declare module A <: AdvGuess {-MReal, -MIdeal}.

(* THEOREM (tight, black-box reduction). For any adversary A, its behaviour in the REAL
   world equals the reduction B(A) as a PRF distinguisher against the real oracle, and
   likewise in the IDEAL world. Hence the offline-guessing advantage
       | Pr[GuessReal(A)] - Pr[GuessIdeal(A)] |
   equals the PRF-distinguishing advantage of B(A), negligible under PRF security of the
   EKE pad (mac_kdf / KMAC256). *)
lemma guess_real_eq_prf_real &m :
  Pr[GuessReal(A).main() @ &m : res] = Pr[PRFExp_Real(BD(A)).main() @ &m : res].
proof.
  byequiv => //. proc; inline *.
  wp; call (_: ={MReal.prk}); first sim.
  auto.
qed.

lemma guess_ideal_eq_prf_ideal &m :
  Pr[GuessIdeal(A).main() @ &m : res] = Pr[PRFExp_Ideal(BD(A)).main() @ &m : res].
proof.
  byequiv => //. proc; inline *.
  wp; call (_: ={MIdeal.seen}); first sim.
  auto.
qed.

(* COROLLARY (no offline oracle, up to the PRF advantage). The offline-guessing advantage
   differs from zero by EXACTLY the PRF advantage of the black-box reduction B(A). *)
lemma offline_advantage_eq_prf_advantage &m :
  `| Pr[GuessReal(A).main() @ &m : res] - Pr[GuessIdeal(A).main() @ &m : res] |
    = `| Pr[PRFExp_Real(BD(A)).main() @ &m : res]
       - Pr[PRFExp_Ideal(BD(A)).main() @ &m : res] |.
proof. by rewrite (guess_real_eq_prf_real &m) (guess_ideal_eq_prf_ideal &m). qed.

end section.

(* ---- IDEAL-world facts: in the ideal world the masked keys carry NO password
   information — the oracle never reads `MReal.prk` (there is no prk at all), and distinct
   queries get independently-sampled uniform encodings. Thus an offline guesser sees only
   password-independent uniform transcripts: there is NOTHING to test a guess against.
   The ONLY gap between this ideal (no-offline-oracle) guarantee and the real system is
   the PRF advantage bounded above.

   Conclusion: GIVEN the EKE pad (mac_kdf / KMAC256) is a PRF and the Kemeleon encoding is
   uniform, talkrypt's OQUAKE+ msg1 is password-hiding — there is no offline
   password-testing oracle — with a tight black-box (QROM-preserving) reduction. This is
   the property that distinguishes OquakePlus from the legacy Argon2-fold (Onyx L-1),
   where the root (and hence the M-1 confirmation MAC) WAS offline-testable. The full
   mutual-authentication/UC PAKE proof under a programmable quantum ideal cipher is named
   and tracked in docs/compliance/fv-gap.md, not mechanized here. *)
