# snow 0.9.6 — talkrypt vendor patch

## Why

`snow 0.9.6` (the Noise Protocol implementation, pulled by `nym-noise` under the
`nym` feature) pins `curve25519-dalek = "4"`. That is the last crate in the resolved
graph holding **curve25519-dalek 4.1.3**, which is affected by **RUSTSEC-2026-0620**
("Scalar Multiplication Arithmetic Bug in AVX-512 Backend", patched in 5.1.0).

## The patch

One line: bump the optional `curve25519-dalek` dependency from `"4"` to `"5"`. snow's
entire curve25519 surface is two calls in `src/resolvers/default.rs`:
`MontgomeryPoint::mul_base_clamped(privkey)` and
`MontgomeryPoint(pubkey).mul_clamped(privkey).to_bytes()` — both present and
source-compatible in curve25519-dalek 5.1.0, so no code change is needed. Verified by
compiling snow under the `nym` feature (its `test_curve25519` X25519 round-trip test
still passes). Wired via `[patch.crates-io]`.

## Scope

talkrypt builds on stable Rust with curve25519-dalek's default serial backend, so the
vulnerable AVX-512 path was never compiled; this patch eliminates the advisory from
the resolved graph (the project's "fix, don't ignore" posture) rather than accepting
it. Drop once upstream snow bumps curve25519-dalek.
