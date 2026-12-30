# TALKRYPT-PATCH — `curve25519-elligator2` (vendored)

## Why this crate is vendored

talkrypt's hybrid augmented PAKE `CpaceOquakePlus` is, per draft-vos-cfrg-pqpake §9.5.1,
specified over the **CPACE-X25519-SHA512** suite — CPace on X25519. CPace's generator is
computed with an **Elligator2 map to the Montgomery curve** (`map_to_curve_elligator2`).

Our stable curve dependency, `curve25519-dalek` 5.1.0, exposes a vetted constant-time
hash-to-group **only for Ristretto255** (`RistrettoPoint::from_uniform_bytes`); it exposes **no
public Elligator2-to-Montgomery map** for raw X25519. Hand-rolling Elligator2 is forbidden by
project policy (never reimplement a vetted primitive). The only standalone vetted
implementation is the Tor Project's `curve25519-elligator2` (a `curve25519-dalek` fork used by
Lyrebird / obfs4), which on crates.io is **alpha-only** (`0.1.0-alpha.2`). Rather than take a
floating pre-release crypto dependency, we **vendor** a pinned, reviewed, patched copy here —
the same pattern talkrypt uses for `snow`, `rsa`, `sqlx-sqlite`, etc.

**Scope / honesty:** CPace is the **classical, non-load-bearing** half of the hybrid. Neither
X25519 nor Ristretto255 is post-quantum; all post-quantum security rests on the
ML-KEM/OQUAKE half. This crate adds **zero** PQ security — it only brings talkrypt's
CPaceOQUAKE+ CPace group in line with the draft's X25519 suite.

## Provenance

- Upstream: `curve25519-elligator2` `0.1.0-alpha.2`
  (https://github.com/jmwample/curve25519-dalek/tree/main/curve25519-elligator2), a fork of
  `curve25519-dalek` adding the `elligator2` module.
- Vendored verbatim EXCEPT for the patches below.

## Patches applied (the "vulns / incompleteness found")

1. **RUSTSEC-2026-0620 (AVX-512-IFMA / AVX2 scalar-mul) surface removed — serial backend
   forced.** Upstream `build.rs` **defaults to the `simd` backend on x86_64/64-bit**
   (`is_capable_simd`), which compiles the AVX2 / AVX-512-IFMA vector scalar-mul code — the
   same class of bug as RUSTSEC-2026-0620 that we patched out of `curve25519-dalek`. Since
   talkrypt uses this crate only for the classical CPace-X25519 generator map, we:
   - **Replaced `build.rs`** with a minimal script that unconditionally emits
     `curve25519_dalek_backend="serial"` (and the pointer-width `curve25519_dalek_bits`), never
     `simd`/`fiat`. This also drops the `rustc_version` build-dependency.
   - **Deleted `src/backend/vector/`** (the AVX code) and replaced the `#[cfg(simd)] pub mod
     vector;` declaration in `src/backend/mod.rs` with a `compile_error!` guard, so any
     accidental `--cfg curve25519_dalek_backend="simd"` fails loudly instead of silently
     compiling the removed/vulnerable path.
   - Removed the now-unused simd/fiat-only dependencies from `Cargo.toml`
     (`curve25519-dalek-derive`, `cpufeatures`, `fiat-crypto`).
2. **Surface reduction.** Deleted `benches/`; dropped the `group`/`group-bits`/`serde` optional
   features and their dependencies (talkrypt needs only the `elligator2` + Montgomery/x25519
   surface); `publish = false`.
3. **Lint hygiene.** Added `#![allow(unexpected_cfgs)]` to `src/lib.rs` (the simd/fiat/nightly
   cfg arms are now permanently false by construction — expected, not a bug).

## Review

Reviewed as a **diff against the upstream `curve25519-dalek` serial backend** (the bulk of the
tree is byte-identical to that well-reviewed crate) plus the crate's `elligator2` addition.
Correctness of the only surface talkrypt uses — `MontgomeryPoint::map_to_point` (the CPace
generator map) and `mul_clamped` / `mul_base_clamped` (the X25519 ladder) — is pinned
**empirically by the IRTF CPace X25519 KAT** in `crates/crypto/src/cpace.rs` and by a
round-trip smoke test. No network, no file, no attacker-controlled input reaches this crate
outside the CPace generator computation on locally-hashed material.

## Audit

Scanned by `scripts/audit-vendored.sh` (RustSec over a registry-synthesized lockfile), like the
other `third-party/` crates. Re-review on any re-vendor; drop entirely if a stable
`curve25519-elligator2` release (or a dalek with a public Montgomery Elligator2) lands and the
project moves to it.
