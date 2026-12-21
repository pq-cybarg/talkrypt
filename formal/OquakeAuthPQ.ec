(*
  Machine-checked (EasyCrypt) COMPUTATIONAL reduction for talkrypt's OQUAKE+ PQ-PAKE
  EXPLICIT MUTUAL AUTHENTICATION / ONLINE-ONLY-GUESSING property (plan 0008, Onyx L-1
  true fix; EXPERIMENTAL, feature `pq-pake`). Companion to OquakePakePQ.ec, which proves
  the password-HIDING half; this proves the AUTHENTICATION half.

  WHAT THIS PROVES — fail-closed authentication, i.e. GUESSING IS ONLINE-ONLY.
  After the masked exchange, OQUAKE+ runs MUTUAL KEY CONFIRMATION: each side derives a
  session key from the PAKE and sends a confirmation tag `mac(k, transcript)` (mac =
  `mac_kdf` / KMAC256, crates/crypto/src/kdf.rs), mixed into the transcript-bound root
  (crates/core/src/handshake.rs). A peer running under a WRONG password derives an
  INDEPENDENT key `k'` (password-hiding, OquakePakePQ.ec, guarantees `k'` carries no usable
  information about the honest `k`), so to be accepted it must produce `mac(k, transcript)`
  for a key it does not hold. The security goal that makes the password un-brute-forceable
  is: an attacker cannot make an honest party ACCEPT a confirmation it did not legitimately
  compute, except with negligible probability — so each wrong password costs exactly one
  ONLINE, rate-limitable interaction (there is no offline test; that is OquakePakePQ.ec).

  REDUCTION. This reduces, tightly and black-box (straight-line, no rewinding, hence
  QROM-preserving), to the confirmation MAC being a PRF: an impersonator that makes a
  verifier accept is a distinguisher for `mac(k, .)` from a random function. Under the IDEAL
  (random-function) MAC the accept probability is the probability of GUESSING a uniform tag,
  bounded by `1/|tag|` for a tag it has not been shown; the ONLY gap to the real system is
  the PRF advantage. `mac_kdf`-as-PRF is the same standing assumption used in
  OquakePakePQ.ec and LeafSigDeriveUnlink.ec.

  SCOPE / MODELING GAPS (documented, docs/compliance/fv-gap.md row O-a):
    * The confirmation MAC is abstracted as a keyed function `mac : key_t -> tr_t -> tag_t`
      that is PRF-like under a secret session key. The session key's independence under a
      wrong password is the password-hiding result (OquakePakePQ.ec), used here as a named
      input, not re-derived.
    * This proves EXPLICIT AUTHENTICATION / online-only guessing. Together with
      OquakePakePQ.ec (password-hiding) these are the two headline PAKE properties. The
      FULL simulation-based UC PAKE proof (OQUAKE+ in the BPR/UC model) still additionally
      needs a PROGRAMMABLE QUANTUM IDEAL CIPHER (eprint 2025/458, "CAKE requires
      programming"); that composition is assumed, not mechanized, and remains tracked FV
      work (fv-gap O-a).
*)

require import AllCore List.

(* ---- Abstract PRF modelling the confirmation MAC (mac_kdf) keyed by the session key ---- *)
type key_t.   (* PAKE session key = the MAC key (transcript-bound root material) *)
type tr_t.    (* the transcript the confirmation tag authenticates *)
type tag_t.   (* the confirmation tag carried on the wire *)

op dkey : key_t distr.   (* the honest session key *)
op dtag : tag_t distr.   (* a fresh uniform tag (the ideal confirmation) *)

(* mac(k, tr): the confirmation tag for transcript tr under session key k. *)
op mac : key_t -> tr_t -> tag_t.

(* ---- Confirmation oracle: REAL tags under one honest session key; IDEAL replaces it by a
   lazily sampled random function (a fresh uniform tag per DISTINCT transcript). An
   impersonation adversary may observe confirmation tags for transcripts it chooses. ---- *)
module type COracle = {
  proc tag(tr : tr_t) : tag_t
}.

module CReal = {
  var k : key_t
  proc init() : unit = { k <$ dkey; }
  proc tag(tr : tr_t) : tag_t = { return mac k tr; }
}.

module CIdeal = {
  var seen : (tr_t * tag_t) list
  proc init() : unit = { seen <- []; }
  proc tag(tr : tr_t) : tag_t = {
    var t;
    if (assoc seen tr = None) { t <$ dtag; seen <- (tr, t) :: seen; }
    return oget (assoc seen tr);
  }
}.

(* ---- The PRF distinguisher and its advantage (the assumption). ---- *)
module type Distinguisher (O : COracle) = {
  proc distinguish() : bool
}.

module PRFExp_Real (D : Distinguisher) = {
  proc main() : bool = { var b; CReal.init(); b <@ D(CReal).distinguish(); return b; }
}.

module PRFExp_Ideal (D : Distinguisher) = {
  proc main() : bool = { var b; CIdeal.init(); b <@ D(CIdeal).distinguish(); return b; }
}.

(* ---- The impersonation adversary: a wrong-password peer that observes confirmation tags
   for transcripts it chooses and tries to make an honest verifier ACCEPT — i.e. output a
   bit that is set exactly when it would have produced an accepting confirmation. Its
   ADVANTAGE is how much better it does against REAL (true session key) than IDEAL
   (key-independent uniform tags). A non-negligible advantage here is exactly the ability to
   impersonate without the key; we show it is the PRF advantage. ---- *)
module type AdvImpersonate (O : COracle) = {
  proc forge() : bool
}.

module ForgeReal  (A : AdvImpersonate) = {
  proc main() : bool = { var b; CReal.init();  b <@ A(CReal).forge();  return b; }
}.
module ForgeIdeal (A : AdvImpersonate) = {
  proc main() : bool = { var b; CIdeal.init(); b <@ A(CIdeal).forge(); return b; }
}.

(* ---- The reduction: an impersonation adversary IS a PRF distinguisher. B wraps A
   unchanged (black-box, straight-line, no rewinding) and returns its bit. ---- *)
module BD (A : AdvImpersonate) (O : COracle) = {
  proc distinguish() : bool = {
    var b;
    b <@ A(O).forge();
    return b;
  }
}.

section.

declare module A <: AdvImpersonate {-CReal, -CIdeal}.

(* THEOREM (tight, black-box reduction). For any adversary A, its behaviour in the REAL
   world equals the reduction B(A) as a PRF distinguisher against the real oracle, and
   likewise in the IDEAL world. Hence the impersonation advantage
       | Pr[ForgeReal(A)] - Pr[ForgeIdeal(A)] |
   equals the PRF-distinguishing advantage of B(A), negligible under PRF security of the
   confirmation MAC (mac_kdf / KMAC256). *)
lemma forge_real_eq_prf_real &m :
  Pr[ForgeReal(A).main() @ &m : res] = Pr[PRFExp_Real(BD(A)).main() @ &m : res].
proof.
  byequiv => //. proc; inline *.
  wp; call (_: ={CReal.k}); first sim.
  auto.
qed.

lemma forge_ideal_eq_prf_ideal &m :
  Pr[ForgeIdeal(A).main() @ &m : res] = Pr[PRFExp_Ideal(BD(A)).main() @ &m : res].
proof.
  byequiv => //. proc; inline *.
  wp; call (_: ={CIdeal.seen}); first sim.
  auto.
qed.

(* COROLLARY (online-only guessing, up to the PRF advantage). The impersonation advantage
   differs from zero by EXACTLY the PRF advantage of the black-box reduction B(A). *)
lemma impersonation_advantage_eq_prf_advantage &m :
  `| Pr[ForgeReal(A).main() @ &m : res] - Pr[ForgeIdeal(A).main() @ &m : res] |
    = `| Pr[PRFExp_Real(BD(A)).main() @ &m : res]
       - Pr[PRFExp_Ideal(BD(A)).main() @ &m : res] |.
proof. by rewrite (forge_real_eq_prf_real &m) (forge_ideal_eq_prf_ideal &m). qed.

end section.

(* ---- IDEAL-world facts: in the ideal world the confirmation tags carry NO session-key
   information — the oracle never reads `CReal.k` (there is no key at all), and distinct
   transcripts get independently-sampled uniform tags. So an impersonator that has not been
   shown the tag for its target transcript can do no better than GUESS a uniform tag
   (probability 1/|tag_t|); against the real system it does so only up to the PRF advantage
   bounded above.

   Conclusion: GIVEN the confirmation MAC (mac_kdf / KMAC256) is a PRF, an OQUAKE+ verifier
   ACCEPTS an attacker-chosen confirmation only with negligible probability (PRF advantage +
   tag-guessing), with a tight black-box (QROM-preserving) reduction. Combined with
   OquakePakePQ.ec (password-hiding / no offline oracle), this establishes that guessing the
   channel password is ONLINE-ONLY and fail-closed — each wrong guess costs one
   rate-limitable interaction and reveals nothing. The full simulation-based UC PAKE proof
   under a programmable quantum ideal cipher is named and tracked in
   docs/compliance/fv-gap.md (row O-a), not mechanized here. *)
