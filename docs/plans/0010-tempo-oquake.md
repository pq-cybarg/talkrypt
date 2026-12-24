# Plan 0010 — draft-conformant Tempo-OQUAKE (plan 0009 increment D)

Status: **planning / design locked, implementation pending.** Experimental track, feature
`pq-pake`, off by default. Tracked as task #157. NOT certified / accredited / audited.

## Honest framing (the "hand-rolling" question)

Every PAKE in talkrypt — EKE-OQUAKE, CPace, the CpaceOquake combiner — is **bespoke
protocol code**. Implementing a standards-track PAKE is still assembling protocol glue by
hand; we cannot and do not claim otherwise. The project's real crypto rule is narrower and
holds here: **we do not reimplement vetted PRIMITIVES** — ML-KEM, AES-256-GCM, SHA-3 /
SHA-384 / KMAC256, and the Ristretto/X25519 group arithmetic all come from vetted crates
(`ml-kem`, `aes-gcm`, `tiny-keccak`/`sha2`/`sha3`, `curve25519-dalek`). The honest-scope
banner already states the whole thing is unaudited and not formally verified at the Rust
level. Tempo-OQUAKE is more of the same bespoke-glue-on-vetted-primitives work.

## Corrected feasibility (no ML-KEM fork needed)

An earlier assessment thought Tempo required a **timing-safe `SampleNTT`** inside ML-KEM
(which the `ml-kem` crate does not expose), implying a fork. That was Tempo's *first*,
rejected approach. **Tempo's actual recommended construction (approach 2)** avoids it:

> Tempo "transmits the seed in the clear, decoupling password-dependent computations from
> the seed expansion step. This means off-the-shelf implementations of ML-KEM can be used."
> — [Tempo, eprint 2025/1399](https://eprint.iacr.org/2025/1399) (Arriaga, Barbosa, Jarecki)

It builds on **CHIC** (Asiacrypt'24)'s idea of **splitting the ML-KEM public key** and
extends the **NoIC** protocol/proof (eprint 2025/231) to a UC simulation under ML-KEM
security with adversarially-chosen seeds.

**Consequence for talkrypt:** an ML-KEM public key is `ek = (t ‖ ρ)` where `ρ` is the
32-byte public seed and `t` the encoded polynomial vector. Tempo-OQUAKE sends `ρ` **in the
clear** and password-encrypts only the **split `t`-part** (Kemeleon-encoded to a uniform
string). Because `ρ` is public, `SampleNTT(ρ)` runs on non-secret input — no timing leak,
no sampler fork, **stock `ml-kem` 0.2 public API suffices** (KeyGen gives `ek`; we split
its bytes; Encaps/Decaps unchanged). This is protocol-level work on top of a vetted
primitive, not a reimplementation of one.

## Design (to implement)

1. **Split-key encoding.** Extend `kemeleon` with a `t`-only encode/decode: split
   `ek.as_bytes()` into `t = ek[..1536]` and `ρ = ek[1536..1568]` (ML-KEM-1024), Kemeleon-
   encode `t` to a uniform string, keep `ρ` in the clear. Reassemble `ek` from
   `(DecodeT(u) ‖ ρ)` on the far side. (Our existing `kemeleon::encode_ek` operates on the
   whole key; the `t`-only variant reuses the same mixed-radix `VectorEncode`.)
2. **OQUAKE §6 flow (balanced).** Client: `(dk, ek) = KeyGen`; split; `msg1 = (ρ ‖
   password_mask(prk, EncodeT(t)))`. Server: recover `t` by unmasking, reassemble `ek =
   t ‖ ρ`, `Encaps(ek) → (ct, ss)`; key schedule + confirmation exactly as the draft's
   OQUAKE (KDF-as-RO, no ideal cipher). Mutual key confirmation as today.
3. **Wire as the `Oquake` PasswordMode** (`runtime_supported`), via the same
   `mode_handshake` seam used by CpaceOquake (pre-phase or in-flight as fits the flow).
4. **Rewire CpaceOquake's PQ half** from EKE-OQUAKE to Tempo-OQUAKE so the *combined*
   construction becomes draft-conformant (closes the talkrypt-profile caveat in #168/#169).

## Correctness gate

- **Draft Appendix E OQUAKE KATs**: byte-exact match of `msg1`/`msg2`/`msg3`/session key
  against the published OQUAKE vectors (the strongest gate — same bar CPace cleared in B).
- Self-consistency (agreement, wrong-password fail-closed), a `t`-split round-trip test,
  and a fuzz target on the split-key decoder (attacker-reachable, pre-auth).
- A timing note: because `ρ` is public, no secret-dependent `SampleNTT` path exists; record
  this in the AUD-CT timing register rather than needing a constant-time sampler.

## Prerequisites before coding

Pull the exact **§4.2 (ML-BUA-sKEM)** + **§6 (OQUAKE)** construction and **Appendix E**
vectors from `draft-vos-cfrg-pqpake`, and the key-split details from CHIC / NoIC
(eprint 2025/231) + Tempo (eprint 2025/1399). Implement against the vectors, iterating
locally as with CPace B.3.

## References

- Tempo — [eprint 2025/1399](https://eprint.iacr.org/2025/1399) (ML-KEM→PAKE compiler,
  timing-attack resilient; approach 2 = public seed, off-the-shelf ML-KEM).
- NoIC — eprint 2025/231 (PAKE from KEM without ideal ciphers).
- NICE-PAKE / TEMPO instantiations — [eprint 2025/2175](https://eprint.iacr.org/2025/2175.pdf)
  (not yet formally analyzed).
- `draft-vos-cfrg-pqpake` §4.2, §6, §9.3, Appendix E.
- Vetted primitive deps: `ml-kem` 0.2, `curve25519-dalek` 5.1, `tiny-keccak`/`sha2`.
