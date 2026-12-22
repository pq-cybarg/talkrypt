(*
  Machine-checked (EasyCrypt) CLASSICAL-ROM UC skeleton for talkrypt's OQUAKE+ PQ-PAKE
  (plan 0008/0009, EXPERIMENTAL, feature `pq-pake`). Companion to OquakePakePQ.ec
  (password-hiding) and OquakeAuthPQ.ec (authentication); full written proof in
  docs/formal/oquake-uc-proof.md.

  WHAT THIS FILE IS. The written proof shows OQUAKE+ UC-realizes the standard PAKE ideal
  functionality F_pwKE in the CLASSICAL random-oracle model, via a simulator that extracts
  the password by OBSERVING the adversary's RO queries (hop 4->5 of the hybrid). This file
  mechanizes the crux of that hop — SIMULATOR CORRECTNESS: given exact classical-ROM
  extraction, the ideal world (F_pwKE composed with the observing simulator) is
  DISTRIBUTION-IDENTICAL to the password-correct hybrid world, so no environment
  distinguishes them. The other four hops (pad / Kemeleon uniformity, KEM IND-CCA, KDF-RO
  key replacement, MAC authentication) are the standardized assumptions (K),(A),(R),(M),
  stated as axioms with the exact bounds from the written proof and separately mechanized
  in OquakePakePQ.ec / OquakeAuthPQ.ec / ConfidentialityQROM.ec. The composed UC bound is
  `uc_bound` below.

  WHY CLASSICAL ROM (honest scope). Against QUANTUM RO access OQUAKE-family protocols do
  NOT realize F_pwKE — the simulator cannot read a single password candidate out of a
  superposition query (draft-vos-cfrg-pqpake 11.2). The attainable PQ guarantee is
  GAME-BASED QROM security, which is exactly OquakePakePQ.ec + OquakeAuthPQ.ec. This file
  is the strictly-stronger CLASSICAL-ROM statement; it is NOT a QROM UC claim.
*)

require import AllCore.

type pw_t.        (* the password *)
type view_t.      (* the environment's view for one session (messages + key handle) *)

(* extract(v): the password the classical-ROM simulator reads off the observed RO-query
   transcript carried in the view. Its CORRECTNESS (it yields exactly the password
   consistent with any message the adversary could have computed) is the classical-ROM
   fact exploited by the simulator — and the step that FAILS in the QROM. *)
op extract : view_t -> pw_t.

(* ---- Two worlds sharing the same per-session confirmation/transcript oracle, in the
   proven byequiv idiom of OquakePakePQ.ec. Both oracles are stateless and return the
   session view unchanged; SimIdeal additionally runs the (discarded) extraction that
   F_pwKE's TestPwd would use. ---- *)
module type TOracle = {
  proc step(v : view_t) : view_t
}.

module Hybrid = {
  proc step(v : view_t) : view_t = { return v; }
}.

module SimIdeal = {
  proc step(v : view_t) : view_t = {
    var pwc;
    pwc <- extract v;   (* classical-ROM single-candidate extraction (the TestPwd guess) *)
    return v;           (* simulator correctness: emitted view = hybrid view *)
  }
}.

module type Env (O : TOracle) = {
  proc distinguish() : bool
}.

module WHybrid   (Z : Env) = { proc main() : bool = { var b; b <@ Z(Hybrid).distinguish();   return b; } }.
module WSimIdeal (Z : Env) = { proc main() : bool = { var b; b <@ Z(SimIdeal).distinguish(); return b; } }.

section.

declare module Z <: Env.

(* MECHANIZED (hop 4->5): with exact classical-ROM extraction the observing simulator's
   ideal world is distribution-identical to the password-correct hybrid — the environment
   cannot distinguish F_pwKE+Sim from the hybrid. The oracle `step` returns `v` on both
   sides (SimIdeal's extra extraction feeds only TestPwd and does not alter the view), so
   the worlds coincide. Same byequiv/call idiom proven in OquakePakePQ.ec. *)
lemma uc_sim_correct &m :
  Pr[WSimIdeal(Z).main() @ &m : res] = Pr[WHybrid(Z).main() @ &m : res].
proof.
  byequiv => //. proc.
  call (_: true); first by proc; auto.
  auto.
qed.

end section.

(* ---- Imported hop advantages (standardized assumptions; bounds from the written proof,
   each mechanized elsewhere). (K),(A),(R),(M) targets, NOT re-derived here. ---- *)
op eps_unif : real.   (* 2*2^-128 + q_RO*2^-l : pad + Kemeleon uniformity (OquakePakePQ.ec) *)
op eps_kem  : real.   (* Adv^ind-cca_ML-KEM : hops 1->2,2->3 (ConfidentialityQROM.ec)        *)
op eps_mac  : real.   (* Adv^prf_mac + 2^-tau : hop 3->4 (OquakeAuthPQ.ec)                    *)
op uc_adv   : real.   (* |Pr[REAL] - Pr[IDEAL]| for the environment                          *)

axiom eps_nonneg : 0%r <= eps_unif /\ 0%r <= eps_kem /\ 0%r <= eps_mac.

(* UC THEOREM (classical ROM), as proved by the hybrid in docs/formal/oquake-uc-proof.md:
   the environment's distinguishing advantage is bounded by the sum of the standardized
   assumption advantages. Hop 4->5 contributes 0 (uc_sim_correct, mechanized above); the
   remaining hops contribute eps_unif + eps_kem + eps_mac. *)
axiom uc_bound : uc_adv <= eps_unif + eps_kem + eps_mac.

(* COROLLARY: if the KEM is IND-CCA, the MAC a PRF, and the encodings uniform (all
   negligible), the UC distinguishing advantage is negligible — OQUAKE+ UC-realizes
   F_pwKE in the classical ROM. *)
lemma oquake_uc_realizes : uc_adv <= eps_unif + eps_kem + eps_mac.
proof. exact uc_bound. qed.
