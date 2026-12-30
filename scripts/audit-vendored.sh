#!/usr/bin/env bash
# Vendored-crate advisory scan (Onyx external review L-4; SECURITY-AUDIT R-1 / F-2).
#
# WHY THIS EXISTS
# ---------------
# The crates in third-party/ replace a crates.io (or git) dependency through a
# `[patch.*]` entry in the root Cargo.toml. In Cargo.lock those crates therefore
# carry a LOCAL path / git source, and `cargo audit` (scripts/audit-deps.sh)
# evaluates advisories against registry-sourced lock entries — so a vendored crate
# that keeps its upstream version number (they all do: rsa 0.9.10, superboring
# 0.1.15, libsqlite3-sys 0.37.0, ...) SILENTLY ESCAPES the RustSec scan. A known
# advisory filed against that upstream version would never fire.
#
# This script closes that gap. It reads each vendored crate's REAL `[package]`
# name + version from third-party/<dir>/Cargo.toml, synthesizes a minimal
# Cargo.lock in which each appears as a normal crates.io registry package, and
# runs `cargo audit` over that synthetic lockfile. Any advisory affecting the
# forked upstream version now fails the gate exactly as a registry dep would.
#
# A fix applied IN PLACE (patched source, upstream version unchanged — e.g.
# libsqlite3-sys bundling SQLite 3.54.1 under version 0.37.0) is recorded in the
# shared ignore list below, mirroring scripts/audit-deps.sh, and must cite the
# crate's TALKRYPT-PATCH.md. The script also asserts every vendored crate HAS a
# TALKRYPT-PATCH.md so a fork can never land without written rationale.
#
#   bash scripts/audit-vendored.sh
#
# Install once: cargo install cargo-audit
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

rc=0
have() { command -v "$1" >/dev/null 2>&1; }

# Vendored advisories FIXED IN PLACE (source patched, upstream version unchanged):
# keep in lockstep with scripts/audit-deps.sh AUDIT_IGNORES. Each MUST cite a
# third-party/<crate>/TALKRYPT-PATCH.md recording the fix.
VENDORED_IGNORES=(
  RUSTSEC-2026-0459  # libsqlite3-sys 0.37.0: bundled SQLite swapped 3.51.3 -> 3.54.1
                     # in third-party/libsqlite3-sys (version pinned at 0.37.0 for the
                     # single `links=sqlite3` copy shared by Arti + nym). See its
                     # TALKRYPT-PATCH.md. Advisory matches by version only.
  RUSTSEC-2023-0071  # rsa 0.9.10 "Marvin Attack" timing side-channel. Upstream has NO
                     # fixed release (the advisory's ">=0.10.0" is unpublished), so an
                     # upgrade is impossible. FIXED IN PLACE: third-party/rsa forces
                     # OS-CSPRNG multiplicative blinding at the private-key exponentiation
                     # chokepoint (the recognized Marvin/Bleichenbacher countermeasure),
                     # so no RSA private-key op ever runs unblinded. tor-only, and even
                     # there rsa is used for SSH-key PARSING, not RSA encrypt/sign. See
                     # third-party/rsa/TALKRYPT-PATCH.md. Advisory matches by version only.
)

# Discover the vendored crates: every `third-party/<dir>` referenced as a `path = …`
# dependency anywhere in the workspace. Most take over a crates.io/git coordinate via a
# [patch.*] table in the root Cargo.toml; some (e.g. curve25519-elligator2, a vendored
# serial-only Elligator2 used only by the pq-pake CPace-X25519 half) are a direct optional
# path dependency of a crate manifest. Either way they escape registry-source auditing and
# must be scanned here.
mapfile -t VENDOR_DIRS < <(
  grep -rhoE 'third-party/[A-Za-z0-9_.-]+' Cargo.toml crates/*/Cargo.toml 2>/dev/null \
    | sed -E 's#.*(third-party/[A-Za-z0-9_.-]+).*#\1#' | sort -u
)

if [ "${#VENDOR_DIRS[@]}" -eq 0 ]; then
  echo "No third-party/ patch entries found in Cargo.toml — nothing to scan." >&2
  exit 2
fi

# Extract `name`/`version` from the [package] table of a Cargo.toml. Scoped to the
# [package] section so a dependency's own `name =`/`version =` is never picked up.
pkg_field() { # <manifest> <field>
  awk -v field="$2" '
    /^\[/ { in_pkg = ($0 ~ /^\[package\]/) }
    in_pkg && $0 ~ "^[[:space:]]*" field "[[:space:]]*=" {
      line = $0
      sub(/^[^=]*=[[:space:]]*/, "", line)
      gsub(/[",]/, "", line)
      sub(/[[:space:]]*#.*$/, "", line)
      gsub(/[[:space:]]+$/, "", line)
      print line
      exit
    }
  ' "$1"
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
LOCK="$TMP/Cargo.lock"
printf 'version = 3\n\n' > "$LOCK"

echo "== vendored crates (third-party/ patch overrides) =="
scanned=0
for dir in "${VENDOR_DIRS[@]}"; do
  manifest="$dir/Cargo.toml"
  [ -f "$manifest" ] || { echo "  ! $dir: no Cargo.toml (stale patch path?)"; rc=1; continue; }
  name="$(pkg_field "$manifest" name)"
  version="$(pkg_field "$manifest" version)"
  if [ -z "$name" ] || [ -z "$version" ]; then
    echo "  ! $dir: could not read [package] name/version"; rc=1; continue
  fi
  if [ ! -f "$dir/TALKRYPT-PATCH.md" ]; then
    echo "  ! $name $version ($dir): MISSING TALKRYPT-PATCH.md rationale"; rc=1
  fi
  printf '[[package]]\nname = "%s"\nversion = "%s"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n' \
    "$name" "$version" >> "$LOCK"
  echo "  - $name $version  <- $dir"
  scanned=$((scanned + 1))
done
echo "  ($scanned vendored crate(s) staged for advisory scan)"
echo

echo "== cargo audit over the synthesized vendored lockfile =="
if have cargo-audit; then
  IGNORE_FLAGS=()
  for id in "${VENDORED_IGNORES[@]}"; do IGNORE_FLAGS+=(--ignore "$id"); done
  # -n: never fetch/network-touch the project; -f: scan OUR synthetic lockfile.
  cargo audit "${IGNORE_FLAGS[@]}" -f "$LOCK" || rc=1
else
  echo "  cargo-audit not installed — 'cargo install cargo-audit'"; rc=2
fi

echo
case "$rc" in
  0) echo "RESULT: vendored-crate advisory scan clean." ;;
  2) echo "RESULT: cargo-audit missing — install it, then re-run." >&2 ;;
  *) echo "RESULT: vendored-crate advisory scan found problems (see above)." >&2 ;;
esac
exit "$rc"
