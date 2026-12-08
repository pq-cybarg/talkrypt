# Desktop packaging

> For the full step-by-step release procedure — keygen, build, sign, verify,
> deploy, package-manager delivery, and recovery (lost passphrase, duplicate key
> identities, skipped cross-targets) — see the operator
> [**release runbook**](RELEASE-RUNBOOK.md).


talkrypt's desktop product is the **CLI** (`talkrypt`) and **TUI**
(`talkrypt-tui`), with the key-custody **helper** (`talkrypt-helper`) alongside.
The crypto is pure Rust (RustCrypto: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-3,
Argon2) and the default transport is plain TCP, so the binaries link **no C
libraries** — they build as single, dependency-free executables on every
desktop OS. (`--features tor` pulls Arti and is a separate, heavier build.)

There is also a **native desktop GUI** — `crates/desktop` (`talkrypt-desktop`,
egui/eframe, links the core directly) — which **`package.sh` now ships in the
host-OS package** (its windowing/GL libs don't cross-compile like the headless
CLI, so it rides only in the host's `.tar.gz`/`.dmg`/`.zip`; `TALKRYPT_DESKTOP=off`
to skip). All clients share the same shared core the Android app consumes through
`crates/ffi`.

## Scripts

| Script | Output |
| --- | --- |
| `scripts/release.sh` | **Everything**: desktop + mobile, then one unified set of dual-family checksums. The one command to cut a release. |
| `scripts/package.sh` | Desktop **distributables**: macOS `.app` + `.dmg`, Linux `.tar.gz` + `.deb`, Windows `.zip`. |
| `scripts/package-mobile.sh` | Mobile: Android `.apk` (and, on a Mac with Xcode, the iOS `.xcframework`). |
| `scripts/build-ios.sh` | iOS XCFramework + Swift bindings; `--testflight` archives + uploads (needs Xcode app project + Apple account). |
| `scripts/hash-dist.sh` | Hashes **all** of `dist/` with SHA-384 **and** SHA3-384; writes `SHA384SUMS`, `SHA3-384SUMS`, `MANIFEST.txt`, and the `verify.sh` / `verify.ps1` checkers. The single hashing authority. |
| `scripts/build-portable.sh` | Bare, self-contained `talkrypt` binaries per target (hand one to a peer; it just runs). |
| `scripts/gen-icons.sh` | Regenerate the app icons (macOS `.icns`, Linux PNGs) from `assets/talkrypt-logo.svg`. |

```sh
bash scripts/release.sh            # build desktop + mobile, hash everything
bash scripts/package.sh --list     # show desktop targets + which toolchains are present
bash scripts/package.sh            # desktop only
bash scripts/package-mobile.sh     # mobile only (folds into the same checksums)
```

`package.sh` builds the CLI, TUI and helper for each available target (plus the
`talkrypt-desktop` egui GUI natively for the host OS), then:

- **macOS** — `lipo`s the two arches into a universal binary, assembles
  `talkrypt.app` (a Terminal launcher over the CLI), ad-hoc-codesigns it, and
  builds `talkrypt-<version>-macos.dmg` (with an `/Applications` symlink).
- **Linux** — a `.tar.gz` of the binaries plus a **`.deb`** built *portably* with
  `ar` + `tar` (no `dpkg-deb` needed), including a `talkrypt.desktop` entry. The
  glibc (gnu) targets produce the `talkrypt` package; the static (musl) targets
  produce a separate `talkrypt-static` package (one fully-static binary, runs on
  any Linux of that arch). Linux targets cross-compile via
  [`cross`](https://github.com/cross-rs/cross) (Docker) when it is installed.
- **Windows** — a `.zip` of the `.exe`s (cross-compiled via `x86_64-pc-windows-gnu`).
- **All** — **two** independent checksum files, `SHA384SUMS` (FIPS 180-4) and
  `SHA3-384SUMS` (FIPS 202 / Keccak), so a weakness in one hash family can't mask
  a tampered artifact; the `verify.sh` / `verify.ps1` checkers; and a
  `MANIFEST.txt` that lists sizes, both digests, and — explicitly — **every
  target it skipped and why** (a missing cross-toolchain is reported, never
  silently dropped).

Artifacts land in `dist/`.

## Targets

`package.sh` knows these triples (install with `rustup target add <triple>`; musl
and the Linux/Windows cross-builds also need the matching linker, easiest via
[`cross`](https://github.com/cross-rs/cross)):

| Triple | Platform | Package |
| --- | --- | --- |
| `aarch64-apple-darwin` | macOS Apple Silicon | universal `.dmg`, `.tar.gz` |
| `x86_64-apple-darwin` | macOS Intel | universal `.dmg`, `.tar.gz` |
| `x86_64-unknown-linux-gnu` | Linux x86_64 (glibc) | `.tar.gz`, `.deb (amd64)` |
| `aarch64-unknown-linux-gnu` | Linux arm64 (glibc) | `.tar.gz`, `.deb (arm64)` |
| `armv7-unknown-linux-gnueabihf` | Linux armv7 32-bit (glibc) | `.tar.gz`, `.deb (armhf)` |
| `x86_64-unknown-linux-musl` | Linux x86_64 (static) | `.tar.gz`, `talkrypt-static .deb (amd64)` |
| `aarch64-unknown-linux-musl` | Linux arm64 (static) | `.tar.gz`, `talkrypt-static .deb (arm64)` |
| `armv7-unknown-linux-musleabihf` | Linux armv7 32-bit (static) | `.tar.gz`, `talkrypt-static .deb (armhf)` |
| `x86_64-pc-windows-gnu` | Windows x86_64 | `.zip` |

A build host only produces what its toolchain supports; run `package.sh` on (or
cross to) each platform to assemble the full set. The macOS host in this repo
produces both Darwin arches (hence the universal `.dmg`) and cross-compiles the
Windows `.zip` out of the box. The Linux `.deb` is produced wherever a Linux
binary builds — on a Linux host, or via `cross` for the musl targets.

## Mobile

`scripts/package-mobile.sh` builds the mobile artifacts and folds them into the
**same** `SHA384SUMS` / `SHA3-384SUMS` as the desktop set (one manifest covers
every platform).

| Platform | Artifact | Built by | Needs |
| --- | --- | --- | --- |
| Android arm64 | `talkrypt-<version>-android-arm64.apk` | `android/build-apk.sh` | Android SDK + NDK, `cargo-ndk`, JDK |
| iOS (device + sim) | `talkrypt-<version>-ios-xcframework.zip` | `scripts/build-ios.sh` | **full Xcode** + iOS SDK |

- **Android** — the APK bundles the FFI `.so` (cross-compiled to
  `aarch64-linux-android` via `cargo-ndk`) + the uniffi Kotlin bindings,
  assembled by Gradle. It is **debug-signed** (the sideload/P2P/Seeker path,
  not Play Store); `TALKRYPT_TOR=1` compiles the Arti transport in. Install:
  `adb install -r talkrypt-<version>-android-arm64.apk`.
- **iOS** — `build-ios.sh` cross-compiles the FFI to the iOS device + simulator
  targets, generates the uniffi **Swift** bindings, and assembles an
  **XCFramework** (the consumable an iOS app embeds). With `--testflight` and an
  Xcode app project + an Apple Developer account, it archives and uploads via
  `xcrun altool` / fastlane. **This requires full Xcode (the iOS SDK):** a host
  with only the Command Line Tools cannot compile/link for iOS or create an
  XCFramework, so the iOS artifact is reported as *skipped* in `MANIFEST.txt`
  there — never silently omitted. The remaining native-app shell (a thin SwiftUI
  view over the XCFramework) + TestFlight upload are the Apple-account-gated
  steps the script scaffolds but cannot perform without credentials.

## Install

- **macOS** — open `talkrypt-<version>-macos.dmg`, drag `talkrypt.app` to
  Applications. The bundle is **ad-hoc signed, not notarized**, so Gatekeeper
  warns on first launch (right-click → Open). The app opens the CLI in Terminal;
  power users can copy `talkrypt.app/Contents/MacOS/talkrypt-bin` onto `$PATH`.
- **Homebrew** — `packaging/homebrew/talkrypt.rb` is a from-source formula
  (`brew install --build-from-source ./packaging/homebrew/talkrypt.rb`, or via a
  tap once a release URL + sha256 are filled in). It compiles with the system
  Rust toolchain — no prebuilt-binary trust assumptions.
- **Debian/Ubuntu** — `sudo apt install ./talkrypt_<version>_<arch>.deb`
  (installs `talkrypt`, `talkrypt-tui`, `talkrypt-helper` to `/usr/bin` and a
  desktop entry). For the fully-static build, install
  `talkrypt-static_<version>_<arch>.deb` instead (it `Conflicts`/`Provides`
  `talkrypt`, so pick one). The `.deb`s are unsigned; verify against the
  checksums (below).
- **Windows** — unzip and run `talkrypt.exe` from a terminal.
- **Any** — the `scripts/build-portable.sh` binaries are fully self-contained;
  copy one anywhere (USB, AirDrop, the in-app P2P share) and run it.

## Integrity

Every release ships **two** independent checksum files — `SHA384SUMS` (SHA-384,
FIPS 180-4, a Merkle–Damgård construction) and `SHA3-384SUMS` (SHA3-384, FIPS
202, a Keccak sponge). Both must match for every file: the two families are
structurally unrelated, so a cryptanalytic break or a deliberate collision in
one cannot also satisfy the other. Verify before installing.

**One step, both hashes** (ships in `dist/`, cross-platform):

```sh
bash verify.sh                                 # bash: macOS / Linux / *BSD / WSL
```
```powershell
pwsh ./verify.ps1                              # PowerShell: Windows / cross-platform
```

`verify.sh` uses `sha384sum`/`shasum` for SHA-384 and auto-detects a SHA3-384
backend (`openssl` 3.x, `python3`, or `rhash`). `verify.ps1` uses the built-in
`Get-FileHash` for SHA-384 and .NET 8+'s `SHA3_384` (or `python3`/`openssl`) for
SHA3-384. Each prints OK/FAIL per file and exits non-zero on any mismatch.

**By hand**, if you prefer the stock tools:

```sh
shasum -a 384 -c SHA384SUMS        # macOS / BSD          (SHA-384)
sha384sum  -c SHA384SUMS           # Linux                (SHA-384)
openssl dgst -sha3-384 <file>      # compare to SHA3-384SUMS (any OpenSSL 3.x)
```

### PQ release signature (SECURITY-AUDIT F-8)

The dual checksums bind each artifact to a hash, but a mirror could serve a
tampered artifact **and** a matching checksum file. To add a signing authority the
project controls — without depending on Apple notarization or a Debian archive key
(neither of which an opsec-clean, CA-free project uses) — the release **checksum
manifest is PQ-co-signed** with a **selectable set** of post-quantum signatures,
and the verifier requires **every signature present** to pass (defense-in-depth,
like the dual hashes). The set spans the three standards bodies' preferences:

- **ML-DSA-87** (FIPS 204) — `SHA384SUMS.sig` — the general PQ signature (dogfoods
  talkrypt's own primitive).
- **SLH-DSA-SHA2-256s** (FIPS 205, stateless hash-based) — `SHA384SUMS.slh.sig` —
  the NIST stateless software-signing standard.
- **LMS** (SP 800-208, the **CNSA-designated** *stateful* software signer) —
  `SHA384SUMS.lms.sig` — an **offline-only** follow-up (a stateful one-time key
  must never run in CI; see `docs/plans/0003-release-cosigning.md`).

Each signature is produced only when its signing secret (`TALKRYPT_RELEASE_SK*`)
is provided, so the set is operator-selectable. Integrity then chains:

```
artifact  ->  SHA-384 + SHA3-384 (SHA384SUMS)  ->  { ML-DSA-87, SLH-DSA[, LMS] } co-signatures  ->  published release public keys
```

**Anyone can sign — there is no central signing authority.** The project signs its
own releases, and *you* can sign your own copies, rebuilds, or mirror the same way,
then hand your public key to the people you distribute to. The mechanism is
identical; the only difference is *which* public key a verifier trusts.

- **Generate your keypair (once):** `cargo run -p talkrypt-relsign -- keygen` prints a
  `SEED` (secret) and a `PUBKEY`. Keep the SEED offline or in a CI secret; publish the
  PUBKEY to whoever verifies your copies. The project keeps its SEED in
  `TALKRYPT_RELEASE_SK` and **publishes its PUBKEY *with each release*** — `hash-dist.sh`
  derives it from the secret (`talkrypt-relsign pubkey`) and writes `dist/RELEASE_PUBKEY.hex`
  next to the artifacts, and the binaries bake it in at build time from
  `TALKRYPT_RELEASE_PUBKEY`. **The git repository holds no key material of any kind;**
  a downstream packager or individual user uses their own key identically.
- **Sign:** `talkrypt-relsign sign SHA384SUMS <seed>` writes `SHA384SUMS.sig`. At an
  official release `hash-dist.sh` does this automatically when `TALKRYPT_RELEASE_SK`
  is set; a user re-signing their own copy just runs the tool directly. `<seed>` and
  `<pubkey>` may be the hex or a path to a (optionally `#`-commented) file.
- **Verify:** `verify.sh` checks the dual checksums always, and — if `talkrypt-relsign`
  is on PATH and a signer public key is provided (`TALKRYPT_RELEASE_PUBKEY` or a
  pinned `RELEASE_PUBKEY.hex`) — also verifies the signature; a bad signature fails
  the whole verification. **Pin the public key you obtained out of band** (the release
  page / signed notes for an official build, or the person's who gave you their copy) —
  never a key bundled by an untrusted mirror, which could swap both file and key. An ML-DSA
  signature cannot be checked in pure shell, so this step needs the tool; it is
  advisory (skipped, reported) when the tool or a real key is absent.

### Launch-attestation sidecars (self-integrity)

Separate from the *manifest* signature above, each shipped **executable** can carry
a detached `<binary>.sig` (ML-DSA-87) that the binary verifies against its
compiled-in release key (injected at build time from `TALKRYPT_RELEASE_PUBKEY`,
never a repo file) **at startup** when run with
`TALKRYPT_HARDEN=1` — an in-process, post-quantum integrity check independent of
the OS code-signature stack (for hosts with SIP/AMFI relaxed; see
`docs/custody-options.md`).

- **Sign:** `TALKRYPT_RELEASE_SK=<seed> bash scripts/sign-binaries.sh <file|dir>...`
  writes a `<binary>.sig` next to each executable. `build-portable.sh` calls it
  automatically for the portable binaries (no-op without the key). Installer
  packaging (`package.sh`) should invoke it per staged binary directory before
  archiving so the sidecar travels inside each `.app` / `.deb` / `.zip`.
- **Verify (at runtime):** set `TALKRYPT_HARDEN=1`; the binary resolves the key
  from `TALKRYPT_ATTEST_PUBKEY` (else the embedded release key) and the signature
  from `TALKRYPT_ATTEST_SIG` (else the `<binary>.sig` sidecar), and **refuses to
  start** on a mismatch. Inactive-by-default until an official build injects a release
  key (`TALKRYPT_RELEASE_PUBKEY`) and a sidecar is shipped — the repo holds no key.

**Still no OS code-signing authority:** macOS bundles remain ad-hoc (`codesign -s -`)
and un-notarized and the `.deb`s remain unsigned — those need an Apple Developer ID /
notarization and a Debian archive key respectively, deliberately out of scope. The
PQ manifest signature is the project-controlled integrity layer on top of the (dual)
checksums and building from source. This matches the project's honesty posture — see
`SECURITY.md` and `README.md`.

## Packaging policy (political filter)

Distributing the *source* is unconditional: talkrypt is Apache-2.0 and builds
everywhere. **Endorsing** a downstream packaging channel (a distro repo, a tap,
a store listing) is gated by `docs/packaging-policy.md` — the Tier-1 gate asks
whether the channel's host has publicly committed to never implement
government-mandated age-verification or identity-attestation mandates. The gate
is about *endorsement*, not access: anyone may build and run the software.

## Reproducibility

Builds are `--release` from a pinned `Cargo.lock` (the Homebrew formula uses
`--locked`). `MANIFEST.txt` records the source git revision and the host triple
so an artifact can be traced to a commit. Pure-Rust, C-free builds make
bit-for-bit reproduction tractable; a fully reproducible-build pipeline (pinned
toolchain + `SOURCE_DATE_EPOCH`) is future work.

## Not certified

These packages carry the same disclaimer as the rest of the project: **NOT
FIPS-validated, NOT CSfC-accredited, NOT NSA-approved, NOT independently
audited.** Experimental, pre-release software. See `docs/COMPLIANCE.md` and
`docs/SECURITY-AUDIT.md` for the self-assessments.
