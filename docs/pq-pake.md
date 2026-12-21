# OQUAKE+ PQ-PAKE channel-password mode (EXPERIMENTAL)

Status: experimental, **off by default**, feature-gated behind `pq-pake`. This is the
true fix for Onyx **L-1** (plan 0008): it removes the offline password-guessing surface
that the default Argon2-fold password mode still has. **NOT externally audited.**

> Honest scope: talkrypt is NOT certified / accredited / audited. OQUAKE+ is a young,
> draft-stage construction whose full post-quantum security proof rests on a
> *programmable quantum ideal cipher* assumption (eprint 2025/458). Treat it as the
> stronger password option, not a certified guarantee.

## The problem it solves

The default password mode (`PasswordMode::Argon2Fold`) folds `Argon2id(password)` into
the session root. That resists outsiders strongly, but an **invite-holder** who captures
a password-gated handshake can mount an **offline** dictionary attack — any value derived
from the password (the root, and hence the M-1 key-confirmation MAC) is offline-testable,
bounded only by the Argon2 cost. A true PAKE removes this: no password-derived value is
offline-checkable, so each guess costs one **online** interaction (rate-limitable).

## What OquakePlus does

`PasswordMode::OquakePlus` runs the **OQUAKE+** PQ-PAKE inside the pairwise handshake
(an OCAKE-family construction over ML-KEM-1024):

1. The client Kemeleon-encodes its ephemeral ML-KEM public key to a near-uniform string
   and **password-encrypts** it with an ideal-cipher EKE (2-round Feistel, KDF pads) —
   this is handshake `msg1`.
2. The server unmasks under its password-derived key, encapsulates, and both sides run
   **mutual key confirmation**; the PAKE key is mixed into the transcript-bound session
   root. The three OQUAKE+ messages ride the Init/Resp/Confirm flights.
3. For an OquakePlus channel, `derive_root` **omits** the Argon2 password fold — the root
   carries no offline-testable password material; the password authenticates only via the
   PAKE.

A password mismatch fails the handshake **closed** (the key confirmation does not verify).
The password-hiding property is machine-checked in `formal/OquakePakePQ.ec`.

## Enabling it

1. Build with the feature: `cargo build --features talkrypt-crypto/pq-pake` (or enable
   `pq-pake` on `talkrypt-core`). A build **without** the feature refuses an OquakePlus
   channel rather than fall through to a password-unbound handshake (fail-closed).
2. On **both** sides, out of band, set the same password and select the mode:
   ```rust
   let desc = base_descriptor
       .with_password(Some(ChannelPassword::new("<shared out-of-band password>")))
       .with_password_mode(PasswordMode::OquakePlus);
   ```
   The mode is runtime-only (never encoded into the invite), so it adds no on-wire
   downgrade vector and leaves the v8 invite format byte-identical.

## When to use it

Choose OquakePlus for a high-value password channel where an **invite-holder** might
offline-guess a weak password. Otherwise the default Argon2Fold (now 64 MiB/t=3) is
fine against outsiders and is the stable, audited-path, byte-reproducible default. Use a
high-entropy password regardless.

## Status / remaining work

- ✅ Kemeleon encoding, ideal-cipher EKE, 3-message flow, descriptor mode + KSF, live
  handshake wiring, and **two** EasyCrypt reductions — password-hiding
  (`formal/OquakePakePQ.ec`) and explicit authentication / online-only guessing
  (`formal/OquakeAuthPQ.ec`) — all merged, feature-gated, tested (incl. the
  `oquake_decode` fuzz target for the peer-reachable parser).
- ⏳ Tracked (not done): the full **simulation-based UC PAKE** proof (BPR/UC composition)
  under a **programmable quantum ideal cipher** (eprint 2025/458) — genuinely open; and
  external review. The two mechanized properties above are the headline PAKE guarantees,
  but they are standalone reductions, not the UC composition. See
  `docs/plans/0008-pq-pake.md` and `docs/compliance/fv-gap.md` (row O-a).
