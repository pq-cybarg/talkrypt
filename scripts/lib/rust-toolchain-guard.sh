#!/usr/bin/env bash
# rust-toolchain-guard.sh — make the rustup toolchain's compiler win over a
# Homebrew (or other) `rust` that may sit earlier on PATH.
#
# THE TRAP: Homebrew's `rust` ships ONLY the host arch's std. When it is earlier
# on PATH than rustup, cargo — which shells out to `rustc` BY NAME — resolves the
# Homebrew rustc, and every cross-target build dies with:
#       error[E0463]: can't find crate for `core`
#       = note: the `<triple>` target may not be installed
# even though `rustup target list --installed` shows the target present (that std
# lives in the rustup toolchain, which Homebrew's rustc never sees). Prepending
# the rustup *shim* dir (~/.cargo/bin) is NOT enough: the shim dispatches to a
# cargo that still does a PATH lookup for `rustc`.
#
# THE FIX: resolve the ACTIVE rustup toolchain's REAL bin dir (honoring any
# rust-toolchain.toml pin in CWD) and prepend it, and pin $RUSTC/$CARGO to it, so
# `rustc`/`cargo` by name — and cargo's own rustc invocation — all use rustup's.
#
# Source this (don't exec) from a packaging/build script AFTER `cd "$ROOT"` and
# BEFORE the first rustc/cargo call:  . "$ROOT/scripts/lib/rust-toolchain-guard.sh"
# No-op (leaves the environment untouched) when rustup is absent — e.g. a CI image
# or distro that uses a bare rustc with full target std.

if command -v rustup >/dev/null 2>&1; then
  _tg_rustc="$(rustup which rustc 2>/dev/null || true)"
  if [ -n "${_tg_rustc:-}" ] && [ -x "$_tg_rustc" ]; then
    _tg_bin="$(CDPATH= cd -- "$(dirname -- "$_tg_rustc")" && pwd)"
    case ":$PATH:" in
      *":$_tg_bin:"*) : ;;                 # already first-enough; still pin RUSTC/CARGO below
      *) PATH="$_tg_bin:$PATH"; export PATH ;;
    esac
    [ -x "$_tg_bin/rustc" ] && export RUSTC="$_tg_bin/rustc"
    [ -x "$_tg_bin/cargo" ] && export CARGO="$_tg_bin/cargo"
  fi
  unset _tg_rustc _tg_bin
fi
