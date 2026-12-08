# Unmaintained-dependency code review (supply-chain disposition)

Status: audit artifact (deep audit 2026-12, lane L5 follow-up). Policy directive:
**an "unmaintained" RustSec notice is resolved by code review, not by a silent
ignore.** A crate with no active upstream upkeep is not itself a vulnerability, but
"nobody is watching it" is only acceptable once *we* have looked at what it does,
where it sits, and whether anything a network peer controls can reach it. This
document is that review: one row per unmaintained advisory currently in the
resolved graph, each with its build path, runtime reachability, a source-review
verdict, and the concrete trigger that would retire the dependency. The
`deny.toml` `[advisories].ignore` list points here; every entry there is backed by
a row below.

Honest-scope invariant stands: talkrypt is NOT certified / accredited / audited.
This is a self-review of the trust surface, not an attestation.

## Method

For each crate: (1) `cargo tree -i <crate>` to establish *who* pulls it and under
which feature; (2) classify the build path — **compile-time** (proc-macro / codegen
/ build script, no bytes in the running binary's data path), **tor-only**,
**nym-only**, **desktop-GUI**, or **dev/test**; (3) the decisive security question —
**is it reachable by attacker-controlled bytes before signature/AEAD
verification?** (the project's standing bar for every decoder); (4) a verdict:
*retain-reviewed* (safe to carry, reason given) or *migrate* (maintained drop-in
exists — tracked). No unmaintained crate on the default **load-bearing crypto /
engine runtime path** is acceptable as retain-reviewed; none is on it.

## Disposition

| Crate | Ver | Advisory | Pulled by (path) | Class | Attacker-reachable? | Verdict |
|-------|-----|----------|------------------|-------|---------------------|---------|
| `paste` | 1.0.15 | RUSTSEC-2024-0436 | fs-mistrust → arti-client | compile-time (proc-macro) | No — expands at build time, no runtime code | retain-reviewed |
| `proc-macro-error2` | — | RUSTSEC-2026-0173 | proc-macro diagnostics (transitive derive) | compile-time (proc-macro) | No | retain-reviewed |
| `derivative` | 2.2.0 | RUSTSEC-2024-0388 | ark-ec → cosmwasm (nym cosmos EC) | compile-time (proc-macro), nym-only | No | retain-reviewed |
| `pin-utils` | — | RUSTSEC-2026-0441 | futures-util (async plumbing) | compile-time macro util | No — `pin_mut!`/projection macros, no I/O | retain-reviewed |
| `basic-toml` | 0.1.10 | RUSTSEC-2026-0374 | askama → uniffi_bindgen → ffi | build-time codegen | No — parses our OWN templates at bindgen time | retain-reviewed |
| `humantime` | 2.3.0 | RUSTSEC-2026-0542 | arti-client | tor-only; duration fmt/parse | No — formats our own timeouts, not peer input | retain-reviewed |
| `chrono` | 0.4.45 | RUSTSEC-2026-0543 | tor stack (time formatting) | tor-only | No — formats local time for logs/certs validity | retain-reviewed |
| `bincode` | 1.3.3 / 2.0.1 | RUSTSEC-2025-0141 | transitive (nym / platform) serialization | nym/dev transitive | No on the talkrypt wire — talkrypt uses its own `wire` codecs, never bincode for peer frames | retain-reviewed |
| `unsafe-libyaml` | 0.2.11 | RUSTSEC-2024-0449 | serde_yaml → nym-http-api-client → nym-sdk | nym-only config parse | **Scrutinized** — see note below | retain-reviewed (nym-gated) |
| `ttf-parser` | 0.25.1 | RUSTSEC-2026-0192 | owned_ttf_parser → ab_glyph → egui → eframe | desktop-GUI font parse | No — parses egui's **bundled** fonts, not peer data | retain-reviewed |
| `zvariant` | 4.2.0 | RUSTSEC-2026-0370 | zbus (Linux desktop notifications) | desktop-GUI, **Linux-only** | No — D-Bus to the local session notifier | retain-reviewed |
| `zbus_names` | 3.0.0 | RUSTSEC-2026-0371 | zbus (Linux desktop notifications) | desktop-GUI, **Linux-only** | No | retain-reviewed |
| `zvariant_derive` | 4.2.0 | RUSTSEC-2026-0372 | zbus (Linux desktop notifications) | compile-time (proc-macro), Linux-only | No | retain-reviewed |

## Per-crate review notes

- **Compile-time proc-macros / codegen** (`paste`, `proc-macro-error2`,
  `derivative`, `pin-utils`, `zvariant_derive`, and `basic-toml` at bindgen time):
  these run inside `rustc`/the build host and emit source; **no bytes they touch
  appear in the data path of the running binary.** "Unmaintained" here means
  feature-complete and archived (e.g. `paste`, `pin-utils` are classic
  rust-lang-nursery-era utilities). The relevant trust layer is the compiler/build
  host, already owned in `docs/compliance/trust-chain.md` (L5-03 toolchain pin +
  BUILD-PROVENANCE). Verdict: safe to carry.

- **`unsafe-libyaml` (the one that earns a hard look).** Named "unsafe" because it
  is a hand-port of the C `libyaml` state machine, and it parses YAML — a format
  that *can* carry untrusted input. Review findings: (1) it is reachable **only**
  under the `nym` feature, via `serde_yaml` inside `nym-http-api-client`; (2) the
  YAML it parses is nym's **own** client/network configuration and API responses
  from the operator-chosen nym API endpoint, **not** peer-to-peer message bytes;
  (3) it sits **outside** the talkrypt content path entirely — talkrypt frames use
  the in-house `crates/wire` length-prefixed codecs (each with a Kani totality
  proof and a fuzz target), never YAML. So even a parser bug cannot corrupt a
  sealed talkrypt message. It is still the top migration candidate (see below).
  Verdict: retain-reviewed, nym-gated, migration-tracked.

- **`ttf-parser`.** Parses font files, which is a classic untrusted-input surface —
  but talkrypt only ever hands it egui's **compiled-in default fonts** (the
  `default_fonts` feature; see the OFL/Ubuntu-font license entries in `deny.toml`).
  No code path loads a font supplied by a peer or read from attacker-writable
  storage. Desktop-GUI only; absent from CLI/TUI/mobile. Verdict: safe to carry.

- **The zbus notification stack** (`zvariant`, `zbus_names`, `zvariant_derive`) is
  Linux-desktop-only (session-bus "message received" notifications) and speaks
  D-Bus to the local, already-trusted session daemon. Not present on macOS/Windows/
  mobile, not on any network path. Verdict: safe to carry.

## Migration triggers (tracked, not closed)

None of the above is fixable by talkrypt today — each is a transitive dependency of
upstream (`arti`, `nym`, `egui`, `uniffi`, `zbus`) and cannot be dropped without
upstream moving. They retire automatically when:

- **`unsafe-libyaml` / `serde_yaml`** — when nym drops `serde_yaml` (it is itself
  deprecated upstream) or we pin a nym rev that has. Highest priority given the C
  port + YAML surface, even though it is off the content path.
- **`chrono` / `humantime`** — when Arti migrates to `jiff`/`time` (in progress
  upstream).
- **`paste`** — when `fs-mistrust`/`pwd-grp` drop it (several Arti crates already
  have).
- **zbus stack** — when `eframe`'s notification path moves to a maintained `zbus`
  (4.x line is being revived upstream).
- **`basic-toml`** — when `uniffi_bindgen`/`askama` update; build-time only, lowest
  priority.

Re-run `scripts/audit-deps.sh` (or the weekly `audit.yml` schedule) after any
`arti`/`nym`/`egui`/`uniffi` bump; prune the corresponding `deny.toml` ignore + the
row here the moment the crate leaves the graph. The weekly scheduled scan is what
catches a *new* unmaintained notice (or a newly-disclosed vulnerability in one of
these) against the unchanged tree — at which point it comes back here for review,
not a reflexive ignore.
