# Plan 0010 — draft-conformant Tempo-OQUAKE (plan 0009 increment D)

Status: **construction DONE and draft-conformant** — `oquake_tempo` is byte-exact against
the draft Appendix E.2 balanced-OQUAKE vector (`draft_e2_kat`). Remaining: wire the
`Oquake` PasswordMode (D-wire) and rewire CpaceOquake's PQ half. Experimental, feature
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

## Construction, extracted from draft §4.2 + §6 (implement to this)

KDF = **HKDF-SHA-256** (recommended config, §9.2); `DST` = SHA3-256 of the config id
(e.g. `oquake-mlbuaskem1024` DST = `3517debdf9fd6dac46bba0ed2c44cd88ed54aa24f66da1d3dbd044108382279c`).
`TH(label, f1..fn) = HKDF.Extract(DST || "TH-" || label, lv(f1) || … || lv(fn))`.

**ML-BUA-sKEM (§4.2).** Uniform pk = Kemeleon-encoded ek (Npk = 1596 for ML-KEM-1024).
`Split`: `ut = pk[..Nt]` (Nt = Npk-32 = 1564, secret-dependent), `rho = pk[Nt..]` (32,
public). `Combine(ut,rho) = ut || rho`. `Encaps` = `Kemeleon.DecodeEk(pk)` then
`ML-KEM.Encaps`; `Decaps` unchanged. (Our `kemeleon::encode_ek` already yields
`VectorEncode(t) (1564) || rho (32)`, so Split is a byte split at 1564.)

**OQUAKE.Init (client → msg1), §6.1.**
- `prk_ePRS = HKDF.Extract(DST || "OQUAKE-context", lv(PRS) || lv(public_context) || lv(secret_context))`
  (balanced: `secret_context` empty; it is non-empty only for the CpaceOquake/aPAKE stage-2).
- `effective_PRS = HKDF.Expand(prk_ePRS, DST || "effective_PRS", Nkey)`.
- `(dk, ek) = BUA-sKEM.KeyGen()`; `(ut, rho) = Split(ek)`; `r = random(Nr)`.
- `prk_T_pad = HKDF.Extract(effective_PRS, DST || "OQUAKE" || rho || r)`;
  `T_pad = HKDF.Expand(prk_T_pad, DST || "T_pad", Nt)`; `T = XOR(ut, T_pad)`.
- `prk_s_pad = HKDF.Extract(effective_PRS, DST || "OQUAKE" || rho || T)`;
  `s_pad = HKDF.Expand(prk_s_pad, DST || "s_pad", Nr)`; `s = XOR(r, s_pad)`.
- `msg1 = (s, T, rho)`.

**OQUAKE.Respond (server → msg2), §6.2.** Recompute `s_pad` (from `rho||T`) → `r = XOR(s,
s_pad)`; recompute `T_pad` (from `rho||r`) → `ut = XOR(T, T_pad)`; `pk = Combine(ut, rho)`;
`(k, ct) = Encaps(pk)`.
- `prk_sk = HKDF.Extract(effective_PRS, DST || "OQUAKE" || s || T || rho || pk || ct || k)`.
- `h = HKDF.Expand(prk_sk, DST || "confirm", Nkc)`; `key = HKDF.Expand(prk_sk, DST || "key", Nkey)`.
- `msg2 = (ct, h)`; `th = TH("OQUAKE", public_context, s, T, rho, ct, h)`.

**OQUAKE.Finish (client), §6.3.** `th = TH(...)`; `k = BUA-sKEM.Decaps(ct, dk)` (on error →
return `random(Nkey)`, fail-closed, no raise); rebuild `prk_sk`; if `h != h_expected` →
`random(Nkey)`; else `key = HKDF.Expand(prk_sk, DST || "key", Nkey)`.

Note the Extract salt-vs-ikm orderings above are the natural reading; resolve any residual
ambiguity by **iterating against the Appendix E.3 vectors** (PRS `"password"`, keygen_seed
`8f303d58…628b760a`, oquake_key `eb971c49…4ea93b41`) exactly as CPace was matched to B.3.
New deps for the Draft profile: `hkdf` + `sha2` (SHA-256), `sha3` (SHA3-256 for DST),
enabled under `pq-pake`.

## References

- Tempo — [eprint 2025/1399](https://eprint.iacr.org/2025/1399) (ML-KEM→PAKE compiler,
  timing-attack resilient; approach 2 = public seed, off-the-shelf ML-KEM).
- NoIC — eprint 2025/231 (PAKE from KEM without ideal ciphers).
- NICE-PAKE / TEMPO instantiations — [eprint 2025/2175](https://eprint.iacr.org/2025/2175.pdf)
  (not yet formally analyzed).
- `draft-vos-cfrg-pqpake` §4.2, §6, §9.3, Appendix E.
- Vetted primitive deps: `ml-kem` 0.2, `curve25519-dalek` 5.1, `tiny-keccak`/`sha2`.
