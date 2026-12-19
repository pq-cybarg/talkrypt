# snow 0.9.7 — talkrypt vendor patch

`snow` is the Noise Protocol implementation pulled by `nym-noise` under the `nym`
feature. This vendored copy carries **two** fixes over the crates.io release:

## Fix 1 — RUSTSEC-2026-0626 (base version bump 0.9.6 -> 0.9.7)

`snow 0.9.6`'s handshake `read_message` rolled back `SymmetricState` on a bad
input but NOT the cipher key/nonce, so a failed read could leave the cipher
rekeyed — **RUSTSEC-2026-0626** ("HandshakeState error rollback does not restore
the CipherState", unauthenticated DoS + potential sealed-public-key leak on an XX
retry, fixed in `^0.9.7`).

This copy's `src/` is **upstream snow 0.9.7 verbatim** (the four files the fix
touched — `cipherstate.rs`, `handshakestate.rs`, `symmetricstate.rs`, `utils.rs` —
were taken directly from the published 0.9.7 crate; the rest is byte-identical to
0.9.6). We take the fix as genuine upstream source rather than hand-porting a
cryptographic rollback patch (project rule: never hand-roll crypto). The manifest
`version` is bumped `0.9.6 -> 0.9.7` to match.

## Fix 2 — RUSTSEC-2026-0620 (curve25519-dalek "4" -> "5")

Upstream snow (0.9.6 and 0.9.7) pins `curve25519-dalek = "4"`, the last crate in
the resolved graph holding **curve25519-dalek 4.1.3** — affected by
**RUSTSEC-2026-0620** ("Scalar Multiplication Arithmetic Bug in AVX-512 Backend",
patched in 5.1.0). We bump the optional `curve25519-dalek` dependency to `"5"`.
snow's entire curve25519 surface is two calls in `src/resolvers/default.rs`
(`MontgomeryPoint::mul_base_clamped(privkey)` and
`MontgomeryPoint(pubkey).mul_clamped(privkey).to_bytes()`), both present and
source-compatible in curve25519-dalek 5.1.0, so no code change is needed. Verified
by compiling snow under the `nym` feature (its `test_curve25519` X25519 round-trip
still passes).

## Scope

Both fixes are wired via `[patch.crates-io]`. talkrypt builds on stable Rust with
curve25519-dalek's default serial backend, so the vulnerable AVX-512 path was never
compiled either way; these patches eliminate both advisories from the resolved graph
(the project's "fix, don't ignore" posture) rather than accepting them. The
vendored-crate advisory gate (`scripts/audit-vendored.sh`) scans this crate's
name+version against RustSec so a future regression cannot silently escape. Drop the
dalek bump once upstream snow bumps curve25519-dalek; drop the whole fork once nym
depends on a snow >= 0.9.7 that also carries the dalek bump.
