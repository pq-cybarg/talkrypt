# ed25519-zebra 5.0.0 — talkrypt vendor patch

## Why

Upstream `ed25519-zebra 5.0.0` pins `curve25519-dalek = ">= 5.0, < 5.1"`. That upper
bound is the sole reason the whole 5.x curve25519-dalek subtree (ed25519-dalek 3.0,
nym-crypto, tor-llcrypto, x25519-dalek 3.0, cosmwasm-crypto's ed25519-zebra dep)
cannot resolve to **curve25519-dalek 5.1.0**, which is the patched release for
**RUSTSEC-2026-0620** ("Scalar Multiplication Arithmetic Bug in AVX-512 Backend").

## The patch

Exactly one line: loosen the bound to `">= 5.0, < 5.2"`. curve25519-dalek 5.1.0 is a
semver-compatible minor over 5.0 (it adds the AVX-512 fix; no breaking API change), so
ed25519-zebra 5.0.0 compiles and runs unchanged against it. No source edit. Wired via
`[patch.crates-io]` in the workspace `Cargo.toml`.

## Scope

talkrypt builds on **stable Rust with curve25519-dalek's default serial backend**, so
the vulnerable AVX-512 code was never compiled in the first place; this patch is the
"fix at the source / zero vulnerability ignores" posture — the advisory is eliminated
from the resolved graph rather than accepted. Drop this vendor copy once upstream
`ed25519-zebra` widens its curve25519-dalek bound.
