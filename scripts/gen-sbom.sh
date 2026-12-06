#!/usr/bin/env bash
# gen-sbom.sh — generate a CycloneDX 1.5 SBOM for a talkrypt release (AUD-SBOM-1).
#
# Pre-ship audit obligation (plan 0006, Workstream E / G-6): every release ships a
# software bill of materials enumerating the exact dependency set, so a downstream
# consumer can diff it against advisory feeds. Derived straight from the pinned
# lockfile via `cargo metadata --locked --offline` — host-safe (runs NO build
# scripts, no network) and reproducible: the same Cargo.lock yields the same SBOM.
#
# L5-01 (deep audit 2026-12): the SBOM now states the REAL compiled content, not the
# crates.io placeholder — (1) every component carries a SHA-256 `hashes[]` entry: the
# Cargo.lock checksum (the exact .crate tarball hash) for a registry crate, or a
# deterministic source-tree digest for a VENDORED `[patch.crates-io]` crate; and
# (2) each vendored-patched crate is flagged `talkrypt:patched=true` with its patch
# doc, so a consumer diffing against RustSec sees that e.g. libsqlite3-sys 0.37.0 is
# locally remediated and not the unpatched upstream version.
#
# Default output covers the DEFAULT feature set (no tor/nym). Pass features to widen:
#     scripts/gen-sbom.sh                 # default build
#     scripts/gen-sbom.sh tor,nym         # full transport build
#     OUT=sbom.json scripts/gen-sbom.sh   # custom path
#
# Requires: cargo, jq, and a sha256 tool (shasum or sha256sum). No external SBOM tool.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FEATURES="${1:-}"
OUT="${OUT:-sbom.cdx.json}"
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

sha256_of_stdin() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum | cut -d' ' -f1
  else shasum -a 256 | cut -d' ' -f1; fi
}
# Deterministic digest of a source tree: hash of the sorted list of per-file hashes.
tree_digest() {
  local dir="$1"
  ( cd "$dir" && find . -type f ! -name '*.tmp*' -print0 | LC_ALL=C sort -z \
      | xargs -0 shasum -a 256 2>/dev/null | shasum -a 256 | cut -d' ' -f1 )
}

META_ARGS=(metadata --locked --offline --format-version 1)
if [ -n "$FEATURES" ]; then
  META_ARGS+=(--no-default-features --features "$FEATURES")
  FEATURE_LABEL="$FEATURES"
else
  FEATURE_LABEL="(default)"
fi

echo "Generating SBOM for feature set: $FEATURE_LABEL -> $OUT" >&2

# 1. name@version -> checksum map from Cargo.lock (registry crates only).
LOCK_HASHES="$(awk '
  /^\[\[package\]\]/ { n=""; v=""; c="" }
  /^name = /    { n=$3; gsub(/"/,"",n) }
  /^version = / { v=$3; gsub(/"/,"",v) }
  /^checksum = /{ c=$3; gsub(/"/,"",c); if (n!="" && v!="" && c!="") printf "{\"k\":\"%s@%s\",\"h\":\"%s\"}\n", n, v, c }
' Cargo.lock | jq -s 'map({ (.k): .h }) | add // {}')"

# 2. Vendored-patched crates: source-tree digest + patch-doc marker, keyed name@version.
PATCHED="{}"
if [ -d third-party ]; then
  entries=""
  for d in third-party/*/; do
    [ -f "${d}Cargo.toml" ] || continue
    name="$(awk -F' = ' '/^name = /{gsub(/[" ]/,"",$2); print $2; exit}' "${d}Cargo.toml")"
    ver="$(awk -F' = ' '/^version = /{gsub(/[" ]/,"",$2); print $2; exit}' "${d}Cargo.toml")"
    [ -n "$name" ] && [ -n "$ver" ] || continue
    digest="$(tree_digest "$d")"
    doc=""; [ -f "${d}TALKRYPT-PATCH.md" ] && doc="${d}TALKRYPT-PATCH.md"
    entries="${entries}$(jq -nc --arg k "${name}@${ver}" --arg h "$digest" --arg doc "$doc" '{($k): {h:$h, doc:$doc}}')"$'\n'
  done
  PATCHED="$(printf '%s' "$entries" | jq -s 'map(select(. != null)) | add // {}')"
fi

cargo "${META_ARGS[@]}" | jq \
  --arg ts "$TS" \
  --arg features "$FEATURE_LABEL" \
  --argjson lock "$LOCK_HASHES" \
  --argjson patched "$PATCHED" '
  (.resolve.nodes | map(.id)) as $in_graph
  | {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: {
        timestamp: $ts,
        tools: [ { vendor: "talkrypt", name: "gen-sbom.sh", version: "2.0" } ],
        properties: [ { name: "talkrypt:featureSet", value: $features } ]
      },
      components: (
        [ .packages[]
          | select(.id as $id | $in_graph | index($id))
          | (.name + "@" + .version) as $key
          | ($patched[$key]) as $pat
          | {
              type: "library",
              name: .name,
              version: .version,
              purl: ("pkg:cargo/" + .name + "@" + .version),
              licenses: ( if .license then [ { license: { name: .license } } ] else [] end ),
              hashes: (
                if $lock[$key] then [ { alg: "SHA-256", content: $lock[$key] } ]
                elif $pat then [ { alg: "SHA-256", content: $pat.h } ]
                else [] end
              ),
              properties: (
                [ { name: "talkrypt:source",
                    value: (if $pat then "vendored-patch" elif $lock[$key] then "crates.io" else "path-or-git" end) } ]
                + ( if $pat then
                      [ { name: "talkrypt:patched", value: "true" } ]
                      + ( if ($pat.doc // "") != "" then [ { name: "talkrypt:patchDoc", value: $pat.doc } ] else [] end )
                    else [] end )
              ),
              externalReferences: (
                ( if .repository then [ { type: "vcs", url: .repository } ] else [] end )
                + ( if .source then [ { type: "distribution", url: .source } ] else [] end )
              )
            }
        ] | sort_by(.name, .version) | unique
      )
    }
  ' > "$OUT"

COUNT="$(jq '.components | length' "$OUT")"
HASHED="$(jq '[.components[] | select(.hashes | length > 0)] | length' "$OUT")"
PATCHED_N="$(jq '[.components[] | select(.properties[]?.name == "talkrypt:patched")] | length' "$OUT")"
echo "Wrote $OUT: $COUNT components ($HASHED hashed, $PATCHED_N vendored-patched), feature set $FEATURE_LABEL, timestamp $TS" >&2
