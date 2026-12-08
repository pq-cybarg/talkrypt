# Desktop & mobile (the platform shells)

> This file documents what is **built/integration-ready today**. For the full
> planned platform matrix (desktop OS helper, the named Linux distros, mobile
> hardware-keystore bridges, radio/IoT, browser extensions, companion bridges,
> and the packaging political-filter), see [`ROADMAP.md`](ROADMAP.md) — all of
> which is planned, not implemented.

Every platform is a **thin shell over the same `talkrypt-core`**, reached
through the `talkrypt-ffi` crate (uniffi). The security-critical code is
written once; no platform reimplements crypto or protocol.

```
                       talkrypt-core (Rust, shared core)
                                  │
                          talkrypt-ffi (uniffi)
        ┌──────────────┬──────────┴───────────┬───────────────┐
   Kotlin (Android)  Swift (iOS/macOS)   Python/…        C ABI (desktop)
        │                  │                  │                │
   Android app       (reference only;    scripting      egui app (built)
     (built)          not built — see     (bindings)     — NOT Tauri; the
                      ios/README.md)                     Tauri shell was
                                                         superseded, never built
```

Maturity, honestly: **Android** and the **egui desktop** app are built and tested;
**iOS is reference-only** (no committed app target — `ios/README.md`); the Tauri
shell shown in earlier drafts was superseded by egui and never built. The diagram
shows the *seams*, not a claim that every branch is a shipped product.

The exported API (`TalkryptClient`): `host(listen, channel)`, `join(uri)`,
`send(text)`, `invite_uri()`, `safety_number()`, `peer_count()`,
`poll_event()`. It is synchronous; UIs poll `poll_event` on a timer. Verified
end to end by the FFI integration test.

## Generating language bindings

```bash
# Build the dynamic library
cargo build -p talkrypt-ffi --release        # -> target/release/libtalkrypt_ffi.{so,dylib}

# Generate bindings (uniffi-bindgen for your target language)
cargo run -p talkrypt-ffi --bin uniffi-bindgen -- \
    generate --library target/release/libtalkrypt_ffi.dylib \
    --language kotlin --out-dir bindings/kotlin
#   --language swift  --out-dir bindings/swift
#   --language python --out-dir bindings/python
```

(uniffi 0.31 generates from the compiled library's embedded metadata — no UDL
file is needed.)

## Android (Solana Seeker, A23, GrapheneOS)

talkrypt-ffi builds a `cdylib`/`staticlib`. Cross-compile for the device ABIs
and drop the Kotlin bindings into an app module:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
cargo install cargo-ndk
cargo ndk -t arm64-v8a -t armeabi-v7a -o app/src/main/jniLibs \
    build -p talkrypt-ffi --release
```

- The `.so` per ABI goes in `jniLibs/`; the generated `talkrypt.kt` in the
  app's source. The Kotlin UI calls `TalkryptClient.host(...)` / `.join(...)`.
- **GrapheneOS / Solana Seeker:** the app is a standard sideloadable APK; no
  Google Play Services dependency, no telemetry. Network goes through Tor when
  built with the `tor` feature on the transport (Arti runs in-process — no
  separate Orbot needed).
- **Honest note:** building/running the actual APK requires the Android SDK,
  NDK, and Gradle, plus a device/emulator — that toolchain is outside this
  repo's `cargo` build, so the APK is integration-documented here, not built by
  CI. The Rust side (the hard part) is built and tested.

## Desktop (macOS / Windows 10 / Linux)

Three clients, all over the same core:

1. **Native CLI/TUI** — shipped (`talkrypt`, `talkrypt-tui`), runs on all three
   OSes today.
2. **Native desktop GUI** — **built**: `crates/desktop` (`talkrypt-desktop`) is
   an **egui/eframe** GUI that links `talkrypt-core` directly (no FFI), CI-built
   on every push; host shows a big QR a phone scans to join. It is **not yet in
   the packaging pipeline** (`scripts/package.sh` omits it) — see
   [`RELEASE-READINESS.md`](RELEASE-READINESS.md), punch-list item 3. (A Tauri/
   webview shell was the earlier idea; the egui app superseded it and is the one
   that exists.)
3. **Key-custody helper** (`talkrypt-helper`) — below.

> **Storage location (custody note, L6-02).** The desktop app roots identities and
> chat history under the platform data dir (`~/Library/Application Support/talkrypt`
> on macOS, `%LOCALAPPDATA%\talkrypt` on Windows, `$XDG_DATA_HOME`/`~/.local/share`
> on Linux). If NONE of `HOME` / `XDG_DATA_HOME` / `LOCALAPPDATA` is set, it falls
> back to the **temp directory** — which is NOT persistent and may be world-readable.
> The app shows a persistent red in-window banner when this happens; if you see it,
> set `HOME` (or the platform data dir) and restart before trusting the app with
> keys. Ephemeral identities (the default) hold nothing at rest regardless.

## Desktop key-custody helper (`talkrypt-helper`)

The desktop helper sidecar is a **Rust crate that reuses the shared core**
(`crates/helper`), resolving roadmap decision #1 in favor of the single-core
principle — no separate Go/second-language helper. The app connects over an
owner-only **Unix socket** (`<base>/helper.sock`, `chmod 0600`; macOS under
`~/Library/Application Support/talkrypt`, Linux under `$XDG_RUNTIME_DIR/talkrypt`)
and issues a small length-prefixed protocol for custody operations: `Seal`/
`Unseal`, named `Put`/`Get`/`Delete` of sealed blobs, `GenerateIdentity`/
`IdentityFingerprint` (ML-DSA-87), and `ValidateInvite`. All crypto is the core's
own code (`talkrypt_server::keystore`, `talkrypt_crypto`, `talkrypt_core`); the
helper adds only IPC + on-disk custody. Run it with the `talkrypt-helper` binary.

The **Windows Named-Pipe** transport is intentionally not enabled yet — it must
carry an SDDL ACL bound to the current user's SID before exposure (see
[`ROADMAP.md`](ROADMAP.md)); until then the helper refuses to open an
under-protected pipe.

## Why this shape

A single shared core eliminates the worst risk in cross-platform secure
messengers: divergent, separately-buggy crypto per platform. Here a fix in
`talkrypt-crypto` reaches every platform at once — and the desktop helper is
part of that same core, not a parallel implementation.
