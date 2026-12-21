# Release runbook

Operational, copy-paste procedures for cutting a talkrypt release: generate the
signing identity, build, co-sign, verify, deploy, and deliver to package
managers — plus recovery for the things that actually go wrong (lost passphrase,
duplicate key identities, skipped cross-targets).

This is the operator companion to [`PACKAGING.md`](PACKAGING.md) (what each
packaging script produces), [`packaging-policy.md`](packaging-policy.md) (the
Linux first-class-packaging gate), and
[`packaging-recipes.md`](packaging-recipes.md) (per-distro recipes).

> **NOT FIPS-validated · NOT CSfC-accredited · NOT NSA-approved · NOT audited.**
> "CNSA-aligned" refers to algorithm choice only. Do not add or strengthen any
> certification/compliance wording when publishing — every manifest already
> carries the honest-scope banner; keep it.

## Security invariants (do not violate)

- **The repo holds ZERO key material.** Signing seeds live OUTSIDE the tree in a
  gitignored keys dir (`.release-keys/`, overridable via `$TALKRYPT_KEYS_DIR`).
  `*.seed`, `*.seed.enc`, `/.release-keys/`, and `dist/` are all gitignored.
- **Secrets never cross an automation boundary.** The keyvault reads passphrases
  and shows the recovery mnemonic on your controlling terminal (`/dev/tty`) only —
  never through stdin/stdout, never through an AI agent or a piped shell. Run the
  signing steps in **your own terminal** (prefix with `!` in Claude Code so the
  command runs locally).
- **Draft-first deploy.** `release-deploy.sh` creates a *draft* GitHub release by
  default; the public tag ref is not created until you explicitly `--publish`.

---

## 0. Prerequisites (one-time)

Use the **rustup** toolchain, not Homebrew rust (Homebrew ships only the host
arch's `std`, so cross-target and Android builds fail with "can't find crate for
core").

```sh
# Desktop targets
rustup target add aarch64-apple-darwin x86_64-apple-darwin \
  x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu armv7-unknown-linux-gnueabihf \
  x86_64-unknown-linux-musl aarch64-unknown-linux-musl armv7-unknown-linux-musleabihf \
  x86_64-pc-windows-gnu

cargo install cross        # Linux/musl cross-builds via Docker (needs Docker running)

# Supporting tools:
#   jq                         (SBOM generation)
#   openssl 3.x | python3 | rhash   (SHA3-384 backend for hashing/verify)
#   gh                         (GitHub CLI, for deploy)
# Mobile:
#   Android: SDK + NDK, cargo-ndk, JDK
#   iOS:     a Mac with Xcode (+ an Apple account for TestFlight)
```

A build host only produces what its toolchain supports; every skipped target is
**recorded** in `dist/SKIPPED.txt` and `dist/MANIFEST.txt`, never silently
dropped. Run the packagers on (or cross to) each platform, or in CI, to assemble
the full matrix.

---

## 1. Generate the release signing identity (ONCE)

Mints **two** post-quantum co-signing keys — ML-DSA-87 (general) and
SLH-DSA-SHA2-256s (FIPS 205, stateless) — each sealed with Argon2id + AES-256-GCM.
The passphrase is read from your terminal; the plaintext seed is generated,
sealed, and wiped in-process — it never touches the script, the environment, or
the repo.

```sh
! bash scripts/release-keygen-build-sign.sh                # keygen, build all, sign, verify
! bash scripts/release-keygen-build-sign.sh --skip-build   # keygen + sign the existing dist/ only
# pass-through flags: --mobile, --attest  (forwarded to release-build-sign.sh)
```

What it writes to `$TALKRYPT_KEYS_DIR` (default `<repo>/.release-keys`, created
`chmod 700`):

```
ml-dsa.seed.enc      sealed ML-DSA-87 release secret
slh-dsa.seed.enc     sealed SLH-DSA-SHA2-256s release secret
```

On screen (terminal only, shown once) you get each key's **public address +
pubkey** and its **24-word QRL mnemonic + hexseed** recovery backup.

> ### >>> BACK UP THE MNEMONIC / HEXSEED OFFLINE, AND REMEMBER THE PASSPHRASE. <<<
> The sealed seed + its passphrase **are** the release identity. Lose the
> passphrase (and the backup) and you can never ship an update under the same
> key; leak either the seed or an unsealed backup and anyone can forge a "signed"
> release. Treat it like an offline root key. See
> [§Recovery](#recovery-keyvault-wrong-passphrase-or-tampered-seed) for what is
> and isn't recoverable.

The keygen script **refuses to overwrite** an existing identity. After the first
run, use `release-build-sign.sh` (next section) for every subsequent release.
Deliberately minting a *new* identity (which invalidates every prior signature)
requires `--force`.

---

## 2. Build + co-sign (reuses the existing identity)

```sh
! bash scripts/release-build-sign.sh              # build all desktop targets, co-sign, verify
! bash scripts/release-build-sign.sh --mobile     # also run the Android/iOS packager
! bash scripts/release-build-sign.sh --skip-build # re-sign the EXISTING dist/ (no rebuild)
! bash scripts/release-build-sign.sh --attest     # also write per-binary launch-attestation sidecars
```

With **sealed** keys the vault prompts for the passphrase on your terminal and
signs in-process (nothing is exported to the environment). With **legacy
plaintext** seeds (`*.seed`), the script exports them to `hash-dist.sh` exactly
as a CI secret would (`TALKRYPT_RELEASE_SK` / `TALKRYPT_RELEASE_SK_SLH`).

Output in `dist/`, for **every** artifact:

- `SHA384SUMS` + `SHA3-384SUMS` — two independent 384-bit families (FIPS 180-4 and
  FIPS 202 / Keccak), so a weakness in one hash family cannot mask a tampered
  artifact.
- `SHA384SUMS.sig` (ML-DSA-87) + `SHA384SUMS.slh.sig` (SLH-DSA) — PQ co-signatures.
- `RELEASE_PUBKEY.hex` + `RELEASE_PUBKEY_SLH.hex` — the published public keys
  (derived from the sealed header; needs no passphrase).
- `sbom.default.cdx.json` + `sbom.tor-nym.cdx.json` + `BUILD-PROVENANCE` — the
  dependency inventory and the exact compiler/host, hashed INTO the signed
  manifest so verifying the release also authenticates them.
- `MANIFEST.txt` (sizes, both digests, every skipped target + why) and the
  `verify.sh` / `verify.ps1` checkers.

### Build only (no keys involved)

```sh
! bash scripts/release.sh          # desktop + mobile + unified dual-family checksums (unsigned)
! bash scripts/package.sh --list   # list desktop targets + which toolchains are present
! bash scripts/package.sh          # desktop only
! bash scripts/package-mobile.sh   # mobile only (folds into the same checksums)

# Android feature variants:
! bash android/build-apk.sh                                 # LAN-only
! TALKRYPT_TOR=1 TALKRYPT_NYM=1 bash android/build-apk.sh   # Tor and/or Nym
```

An unsigned run prints `note: no TALKRYPT_RELEASE_SK* set — release is
checksum-only (unsigned)`. That is expected for a dry run; sign via §2 before
deploying.

---

## 3. Verify (what a downstream consumer runs)

```sh
! bash dist/verify.sh dist         # checks SHA-384 AND SHA3-384 + every PQ co-signature present
#  Windows:  pwsh dist/verify.ps1 -Dir dist
```

Exit 0 only if every listed file is present, **both** digests match, and every
co-signature present verifies. The SBOM + `BUILD-PROVENANCE` are ordinary entries
in `SHA384SUMS`, so a passing verify also authenticates the dependency inventory
and the compiler that built the binaries.

> **Trust anchor:** pin the `RELEASE_PUBKEY*.hex` you obtained **out of band** — a
> mirror could swap both the artifact and the key. The verifier needs the
> `talkrypt-relsign` binary beside the artifacts to check PQ co-signatures
> (`release-deploy.sh` copies it into `dist/` automatically).

---

## 4. Deploy to GitHub Releases (draft-first, reversible)

> **Tag naming (Onyx D-8).** This is pre-release software, so the tag MUST be a
> SemVer **prerelease**: `v1.0.0-rc.N` (e.g. `v1.0.0-rc.2`), never a bare
> `v1.0.0` and never a non-SemVer form like `1.0.0rc.1a`. GitHub auto-marks a
> `-rc.*` tag as a prerelease. Reserve the bare `v1.0.0` tag for the final release
> once an independent audit clears the honest-scope gate. The `--tag v1.0.0` below
> is only a flag example — pass the current `-rc.N`.

```sh
! bash scripts/release-deploy.sh                 # re-verify dist/, create a DRAFT (nothing public, no tag ref yet)
! bash scripts/release-deploy.sh --tag v1.0.0-rc.2  # override tag (default: v<cli version>); use the -rc.N prerelease form
! GIT_SSH_COMMAND=/usr/bin/ssh bash scripts/release-deploy.sh --publish   # make PUBLIC (explicit, outward-facing)
! bash scripts/release-deploy.sh --repo owner/name
```

It re-verifies `dist/` (both hashes + every co-signature) and **refuses to deploy
on any failure**. It uploads ONLY public assets — artifacts, both sums, the
signatures, the published pubkeys, the verifier scripts, and `MANIFEST.txt` — and
will not upload anything that looks like a seed/key. Pushing via the repo's custom
SSH host alias needs `GIT_SSH_COMMAND=/usr/bin/ssh`.

---

## 5. Package-manager delivery

Linux **first-class** packaging is gated on a distro's public commitment never to
mandate age/identity attestation (see [`packaging-policy.md`](packaging-policy.md)).
Access is unaffected — talkrypt is Apache-2.0 and builds from source everywhere
(Tier 3). The confirmed-PASS roster collapses to **three formats**, all currently
**Tier 2** (recipe in-repo, not yet a signed-and-published CI channel). Full
per-distro table: [`packaging-recipes.md`](packaging-recipes.md).

### Debian `.deb`
Covers Zorin, Pop!_OS/System76, Parrot, Adenix, Devuan (+ hedged: MX,
Whonix/Kicksecure).
```sh
! bash scripts/package.sh          # -> dist/talkrypt_<ver>_<arch>.deb  (portable ar+tar, no dpkg-deb needed)
# glibc targets -> talkrypt ; musl targets -> talkrypt-static (one fully-static binary)
```

### Arch `PKGBUILD`
Covers Artix (+ hedged: Garuda).
```sh
! cd packaging/arch && TALKRYPT_LOCAL_SRC="$(git rev-parse --show-toplevel)" makepkg -si
# Honors TALKRYPT_RELEASE_SK -> writes the same <binary>.sig attestation sidecars as the .deb
```

### Android `.apk`
Covers GrapheneOS.
```sh
! bash android/build-apk.sh        # cargo-ndk .so + UniFFI Kotlin + Gradle; see android/README.md
```

### Host-OS delivery (orthogonal to the Linux gate)
```sh
# Homebrew formula: packaging/homebrew/talkrypt.rb
# Generic .tar.gz / .dmg / .zip / musl-static all come from scripts/package.sh
! bash scripts/build-ios.sh --testflight    # iOS archive + upload (needs an Xcode project + Apple account)
```

### Reaching Tier 1 (CI builds + signs + publishes) — remaining work
Tracked in [`packaging-recipes.md`](packaging-recipes.md): a GitHub Actions
publish-on-tag pipeline per format (apt repo / AUR submission / APK release asset)
and the per-format channel hosting. The build scripts, dual-checksum manifest, PQ
signing, and the gate roster already exist.

---

## Recovery: keyvault "wrong passphrase, or the sealed seed was tampered"

This appears at the co-sign step when `seal::unseal` cannot authenticate the
sealed seed with the passphrase you typed (AES-256-GCM tag mismatch). **Your build
and `dist/` are intact — only the signature step stopped.** Re-sign the existing
`dist/` with `--skip-build`; no rebuild is needed. Pick the matching case:

### Case A — you know the passphrase (most common: a typo)
The keyvault now gives you **up to 3 attempts** per prompt (it re-prompts on a
wrong passphrase instead of aborting the build), so just retype it — watch for
caps lock, keyboard layout, and a trailing space. If you still exhaust the
attempts, re-run the sign-only step in your own terminal:
```sh
! bash scripts/release-build-sign.sh --skip-build
```

### Case B — passphrase lost, but you recorded the mnemonic / hexseed at keygen
> **Known gap:** the keyvault `keygen` always generates a *fresh random* seed and
> has **no import subcommand**, so a recorded mnemonic cannot currently be
> re-sealed through the vault CLI. Recover via the **legacy plaintext** path
> instead: archive the sealed keys so the script falls back to plaintext seeds,
> and write your recorded **hexseed** (64 hex chars) into them.

```sh
mkdir -p .release-keys/_archived
mv .release-keys/ml-dsa.seed.enc .release-keys/slh-dsa.seed.enc .release-keys/_archived/

# Write each recorded hexseed into the matching plaintext seed, owner-only:
printf '%s\n' '<ml-dsa-hexseed>'  > .release-keys/ml-dsa.seed  && chmod 600 .release-keys/ml-dsa.seed
printf '%s\n' '<slh-dsa-hexseed>' > .release-keys/slh-dsa.seed && chmod 600 .release-keys/slh-dsa.seed

! bash scripts/release-build-sign.sh --skip-build   # signs via the legacy env path (no passphrase)
```
(Do this in your own terminal, not through an agent — the hexseed is secret.)

### Case C — passphrase AND backup both lost
The sealed identity is unrecoverable. If nothing has been published yet (the
draft-first workflow), mint a fresh identity and re-sign the existing `dist/` —
**and this time record the mnemonic offline and remember the passphrase**:
```sh
! bash scripts/release-keygen-build-sign.sh --force --skip-build
```
`--force` invalidates every signature made under the old sealed key. Never use it
once a release signed by that key is public unless you intend a deliberate key
rotation (and then re-publish pubkeys out of band).

---

## Recovery: two different key identities in `.release-keys/`

If the dir holds **both** a sealed and a legacy plaintext seed for the same algo,
e.g.:
```
ml-dsa.seed       (plaintext, older)      <- legacy identity
ml-dsa.seed.enc   (sealed, newer)         <- a DIFFERENT key / pubkey
```
`release-build-sign.sh` **prefers `*.seed.enc`**. These are different keys with
different pubkeys — a consumer who pinned one cannot verify the other. Before
publishing, decide which is canonical and move the other out of the way so the
script cannot silently pick the wrong one:
```sh
mkdir -p .release-keys/_archived
# keep the sealed identity (stronger custody); archive the plaintext leftovers:
mv .release-keys/ml-dsa.seed .release-keys/slh-dsa.seed .release-keys/_archived/
```
Plaintext seeds on disk are the weaker posture; prefer the sealed pair unless you
have a specific reason to use the plaintext (e.g. a CI environment that injects
`TALKRYPT_RELEASE_SK*` directly).

---

## Troubleshooting: skipped Linux cross-targets

A run that ends with, e.g.:
```
SKIPPED (not silently — install the toolchain to include these):
  - x86_64-unknown-linux-gnu — 'talkrypt-cli' failed to build (cross linker/toolchain missing?)
  - armv7-unknown-linux-musleabihf — rustup target not installed
```
is **not a failure** — the script built every target its host supports, recorded
the rest, and continued. The gnu/musl Linux targets cross-compile via
[`cross`](https://github.com/cross-rs/cross), which needs Docker running. To
include them from a macOS/non-Linux host:
```sh
# with Docker Desktop running:
cargo install cross
rustup target add armv7-unknown-linux-musleabihf   # (and any other missing triple)
```
`cross` also needs a **running container engine**. If it is installed but the
daemon is down, `package.sh` now says so precisely (`'cross' is installed but no
running container engine`) rather than the old vague "linker missing". Start one:
```sh
open -a Docker            # Docker Desktop, then: docker context use default
# or:  colima start       # (if a colima VM is your engine; `colima delete` if it won't boot)
docker info               # confirm the daemon is reachable before re-running
```

**Apple-Silicon: do not try to cross-build Linux locally.** `cross` publishes
**amd64-only** container images — *every* tag (`0.2.5`, `main`) lacks a
`linux/arm64` variant, confirmed via `docker manifest inspect`. So on an arm64 mac
`cross` can only run its images under amd64 emulation, which then fails inside the
container (the pinned toolchain isn't on the emulated image's PATH: `cargo: not
found`). There is **no reliable local path** on Apple Silicon. `package.sh` still
sets `DOCKER_DEFAULT_PLATFORM=linux/amd64` so an amd64 *Linux* host (or an Intel
mac) can use cross, but on arm64 the Linux targets will skip — and that skip is
harmless: `MANIFEST.txt` records exactly what built.

**Produce Linux artifacts on amd64 Linux / CI instead.** On an amd64 Linux runner
the cross images run natively (binfmt/QEMU only to *run* foreign-arch test
binaries, never to compile), so all gnu/musl/arm Linux targets build. Use the
`release-linux` GitHub Actions workflow (`.github/workflows/release-linux.yml`):
```sh
gh workflow run release-linux -R pq-cybarg/talkrypt          # or it runs on a v* tag
gh run download -R pq-cybarg/talkrypt -n talkrypt-linux-dist # fetch the Linux dist/
```
or run `bash scripts/package.sh` directly on any amd64 Linux box.

### Multi-host release assembly

A full signed release is assembled from per-host builds, because windowing/GL and
platform packaging don't cross-compile:

| Host | Produces | How |
|------|----------|-----|
| Apple-Silicon mac | macOS universal `.dmg`/`.tar.gz`, Windows `.zip` | `scripts/package.sh` locally (the toolchain guard makes these build) |
| amd64 Linux / CI | Linux `.tar.gz` + `.deb` (all arches), Linux GUI | `release-linux` workflow, or `package.sh` on a Linux box |
| Mobile host | Android `.apk` (+ iOS on a Mac w/ Xcode) | `package-mobile.sh` |

Collect every host's artifacts into one `dist/` on the machine that holds the
release keys, then run `scripts/release-build-sign.sh --skip-build` once over the
combined `dist/` — `hash-dist.sh` re-hashes everything and the keyvault co-signs a
single `SHA384SUMS` covering all platforms. The CI Linux artifacts are **unsigned**
on their own; the signature is applied only in this final combine-and-sign step.

### The Homebrew-rust shadow (E0463 "can't find crate for `core`")

If **native/adjacent** targets fail too — e.g. `x86_64-apple-darwin` or
`x86_64-pc-windows-gnu` reported as "failed to build (cargo)" on an Apple-Silicon
mac, with `rustc` complaining it "can't find crate for `core` … the `<triple>`
target may not be installed" **even though `rustup target list --installed` shows
it** — the cause is a **Homebrew `rust` ahead of rustup on PATH**. Homebrew's
rustc ships only the host arch's std; because cargo shells out to `rustc` by name,
a PATH lookup hits Homebrew's rustc, which has no cross-target std.

The packagers now **auto-correct** this: `package.sh`, `package-mobile.sh`, and
`release-build-sign.sh` source `scripts/lib/rust-toolchain-guard.sh`, which
resolves the active rustup toolchain's real bin (honoring the `rust-toolchain.toml`
pin) and pins `$RUSTC`/`$CARGO` to it — so cargo's by-name `rustc` can't fall
through to Homebrew. (Prepending `~/.cargo/bin` alone did **not** fix this, because
the rustup shim still dispatches to a cargo that does the PATH lookup.)

If you hit E0463 in a bare `cargo` invocation outside those scripts, apply the
same guard in your shell, or remove the Homebrew trap at the source:
```sh
. scripts/lib/rust-toolchain-guard.sh      # pins rustc/cargo to the rustup toolchain
# or, permanently, drop the Homebrew rust that shadows rustup:
brew uninstall rust        # rustup provides rustc/cargo with all target std
```

---

## Quick reference

| Step | Command |
|---|---|
| Keygen (once) | `bash scripts/release-keygen-build-sign.sh` |
| Build + sign | `bash scripts/release-build-sign.sh [--mobile] [--attest]` |
| Re-sign existing `dist/` | `bash scripts/release-build-sign.sh --skip-build` |
| Build only (unsigned) | `bash scripts/release.sh` |
| Verify | `bash dist/verify.sh dist` |
| Deploy (draft) | `bash scripts/release-deploy.sh` |
| Deploy (public) | `bash scripts/release-deploy.sh --publish` |
| `.deb` | `bash scripts/package.sh` |
| Arch | `cd packaging/arch && TALKRYPT_LOCAL_SRC="$(git rev-parse --show-toplevel)" makepkg -si` |
| Android | `bash android/build-apk.sh` |
| iOS / TestFlight | `bash scripts/build-ios.sh --testflight` |

Run every key/sign command in your **own** terminal (prefix `!` in Claude Code);
the vault takes the passphrase and shows the recovery mnemonic on `/dev/tty` only.
