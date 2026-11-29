#!/usr/bin/env bash
# gen-sbom.sh — generate a CycloneDX 1.5 SBOM for a talkrypt release (AUD-SBOM-1).
#
# Pre-ship audit obligation (plan 0006, Workstream E / G-6): every release ships a
# software bill of materials enumerating the exact dependency set, so a downstream
# consumer can diff it against advisory feeds. We derive it straight from the pinned
# lockfile via `cargo metadata --locked --offline` — host-safe (runs NO build
# scripts, no network) and reproducible: the same Cargo.lock yields the same SBOM.
#
# Default output covers the DEFAULT feature set (no tor/nym) — the load-bearing
# graph every user builds. Pass a feature list to widen it:
#     scripts/gen-sbom.sh                 # default build
#     scripts/gen-sbom.sh tor,nym         # full transport build
#     OUT=sbom.json scripts/gen-sbom.sh   # custom path
#
# Requires: cargo, jq. No external SBOM tool (keeps the supply chain of the SBOM
# itself trivial). Validate the output against the CycloneDX 1.5 schema with any
# CycloneDX validator if a formal check is wanted.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FEATURES="${1:-}"
OUT="${OUT:-sbom.cdx.json}"
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

META_ARGS=(metadata --locked --offline --format-version 1)
if [ -n "$FEATURES" ]; then
  META_ARGS+=(--no-default-features --features "$FEATURES")
  FEATURE_LABEL="$FEATURES"
else
  FEATURE_LABEL="(default)"
fi

echo "Generating SBOM for feature set: $FEATURE_LABEL -> $OUT" >&2

cargo "${META_ARGS[@]}" | jq \
  --arg ts "$TS" \
  --arg features "$FEATURE_LABEL" '
  # Only packages actually in the resolved graph for this feature set.
  (.resolve.nodes | map(.id)) as $in_graph
  | {
      bomFormat: "CycloneDX",
      specVersion: "1.5",
      version: 1,
      metadata: {
        timestamp: $ts,
        tools: [ { vendor: "talkrypt", name: "gen-sbom.sh", version: "1.0" } ],
        properties: [ { name: "talkrypt:featureSet", value: $features } ]
      },
      components: (
        [ .packages[]
          | select(.id as $id | $in_graph | index($id))
          | {
              type: "library",
              name: .name,
              version: .version,
              purl: ("pkg:cargo/" + .name + "@" + .version),
              licenses: ( if .license then [ { license: { name: .license } } ] else [] end ),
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
echo "Wrote $OUT: $COUNT components, feature set $FEATURE_LABEL, timestamp $TS" >&2
