# Zero-trust chain & SBOM completeness (L5)

Status: audit artifact (deep audit 2026-12, lane L5). The project's directive is to
make **no assumptions up the dependency chain — including the language, compiler,
implementation backends, and hardware**. An SBOM that stops at crates does not meet
that bar. This document is the layered trust map: for each layer it states what is
**pinned/verified** vs **assumed/trusted-implicitly**, and the control that closes
(or tracks) the gap. Honest-scope invariant stands: talkrypt is NOT certified /
accredited / audited; this is a self-assessment of the trust surface, not an
attestation.

## Layered trust map

| Layer | Pinned / verified | Residual trust | Control |
|-------|-------------------|----------------|---------|
| **App crates** (`crates/*` 1.0.0) | `publish=false`, path-pinned, in SBOM | — | — |
| **Dependency crates** (873 default / 1219 tor,nym) | `Cargo.lock` exact pins; `deny.toml` sources = crates.io only; `cargo audit` exit 0, **zero vulnerability ignores**; SBOM filters to the real resolved graph | per-component **source hash** now emitted; patched crates marked | `gen-sbom.sh` (L5-01), `audit-deps.sh` |
| **Vendored patches** (`third-party/` ×16) | each has a `TALKRYPT-PATCH.md`; applied via `[patch.crates-io]`; minimal (spot-checked) | the patched source is what compiles, not the crates.io version | SBOM now flags `talkrypt:patched=true` + hashes the vendored tree (L5-01) |
| **Language / `std` / `core`** | toolchain pinned (below) ⇒ std/core version fixed | std/core source trusted (not re-audited) | recorded in `BUILD-PROVENANCE` (L5-03) |
| **Compiler / LLVM** | `rust-toolchain.toml` pins the exact rustc (⇒ LLVM) for rustup/CI builds | the compiler is trusted (no bootstrap-from-source / "trusting trust" defense) | pin + provenance; reproducible-build target is future work |
| **Implementation backends** | aws-lc-rs/aws-lc-sys (fips), ring/rustls (tor), RustCrypto (default, stable **serial** curve backend) all lock-pinned | asm/SIMD/AES-NI correctness is trusted | backend inventory below; hardware section |
| **Hardware / CPU / RNG** | — | RDRAND/getrandom entropy, AES-NI & SIMD correctness, DIT/constant-time-on-CPU, microarch side-channels | **documented as untrusted-by-assumption** below (L5-06) |
| **Release binding** | dual hash SHA-384 + SHA3-384; PQ co-sign ML-DSA-87 + SLH-DSA; `verify.sh` checks all | — | SBOM + BUILD-PROVENANCE now hashed into the signed manifest (L5-02) |

## Toolchain pin & provenance (L5-03)

`rust-toolchain.toml` pins the exact rustc channel for every rustup/CI build, so the
compiler and `std`/`core` are a fixed, reproducible input rather than "whatever
stable is installed." On release, `scripts/release-build-sign.sh` emits a
`BUILD-PROVENANCE` file recording the exact rustc + host + target + lock digest, and
hashes it into `SHA384SUMS` so it inherits the PQ co-signature. A consumer can thus
see — and the signature covers — *which compiler built the artifact they verified*.
Reproducible bit-for-bit rebuild is the remaining step (tracked), after which a third
party can rebuild and confirm the binary matches the signed SBOM + provenance.

## Content-crypto TCB register (L5-04)

The post-quantum content guarantee rests on a small, named, single-org trusted set on
the **default (load-bearing) build path**. These are **single points of supply-chain
trust** and are called out so they are consciously owned, not implicit:

| Crate | Version | Role | Note |
|-------|---------|------|------|
| `ml-kem` | 0.2.x | ML-KEM-1024 KEM (confidentiality) | **pre-1.0**, RustCrypto |
| `ml-dsa` | 0.1.x | ML-DSA-87 signatures (authentication) | **pre-1.0**, RustCrypto |
| `aes-gcm` | 0.10 | AEAD | RustCrypto |
| `sha3` | 0.10 | SHA3-384 fingerprints / KMAC256 | RustCrypto |
| `subtle` | 2.x | constant-time compare | RustCrypto |
| `zeroize` | 1.x | secret wiping | RustCrypto |
| `x25519-dalek` / `curve25519-dalek` | 3.0 / 5.1 | X25519 (non-load-bearing hybrid half only) | dalek-cryptography |

Mitigations in place: the ML-KEM path is cross-checked at startup against NIST ACVP
KATs (R-5 / `crypto/src/selftest.rs`); everything is exactly lock-pinned; `ml-kem`/
`ml-dsa` are watched for their 1.0 releases to cut churn risk. **Residual:** a latent
correctness bug in one RustCrypto release is a single point of failure for the PQ
guarantee; a second-source cross-implementation KAT is a candidate future control.

## Duplicate TCB versions (L5-05)

`deny.toml` currently sets `multiple-versions = "warn"`. The resolved graph carries
duplicate majors of some TCB-adjacent crates (`sha2`, `getrandom`, `rand_core`, and
others), each adding compiled surface in the trusted set. Tracked toward
`multiple-versions = "deny"` with a justified skip-list; at minimum the
`crates/crypto` content TCB should assert single versions. Not a live vulnerability.

## Hardware & microarchitecture trust (L5-06)

talkrypt makes the following **explicit assumptions** about hardware it runs on; these
are trusted, not verified, and are **out of scope** for the content-crypto guarantees:

- **RNG:** randomness comes from the OS CSPRNG via `getrandom` (per-OS source:
  `getrandom(2)`/`/dev/urandom` on Linux, `getentropy` on macOS/BSD, `BCryptGenRandom`
  on Windows, the Android framework CSPRNG). talkrypt does **not** read `RDRAND`
  directly and does not trust a bare CPU RNG; the health gate (`rng.rs`, SP 800-90B
  startup repetition/adaptive tests) is a *liveness/stuck-source* check over the OS
  source, **not** a FIPS entropy validation.
- **AES-NI / SIMD / asm backends:** AES-256-GCM, SHA-2/3, and (under features)
  ring/aws-lc asm paths rely on the CPU implementing these instructions **correctly**.
  RUSTSEC-2026-0620 (the curve25519 AVX-512 scalar-mult bug, fixed) is a concrete
  example that a hardware/asm backend can be a *correctness* input; talkrypt builds on
  stable with curve25519's default **serial** backend, so that specific path was never
  compiled. A full asm/SIMD-backend inventory per feature is tracked.
- **Constant-time on this CPU (DIT/DOIT):** `subtle` and the crypto crates are written
  constant-time, but talkrypt does **not** enable processor data-independent-timing
  mode (Arm DIT / Intel DOITM); timing invariance ultimately depends on the CPU not
  data-dependently optimizing. This is an assumption, not an enforced guarantee.
- **Out of scope (documented, not defended):** Spectre/Meltdown-class speculative
  side-channels, Rowhammer, cold-boot RAM remanence beyond the `LockedBox`/`harden_
  process` best-effort (mlock + no-core-dump + ptrace-disable, `crypto/src/mem.rs`),
  and a malicious/backdoored CPU or firmware. Secure elements cannot custody PQ keys
  (ML-DSA-87/ML-KEM-1024 exceed classical SE capability) — see
  `pqc-not-in-secure-elements` / SECURITY-AUDIT §3b; only at-rest sealing uses them.

## Net

The crate layer is near-zero-trust-complete (locked, advisory-clean, source-hashed,
patch-marked, SBOM bound to the signed release). The layers **above** crates —
language/std, compiler/LLVM, hardware/RNG — are now **pinned and documented** as
explicit trust anchors rather than implicit assumptions; the remaining true
zero-trust steps (bit-for-bit reproducible build; `multiple-versions = "deny"`;
second-source PQ KAT) are tracked here, not closed, and none is a live vulnerability.
