#!/usr/bin/env bash
# Assembles the static Opcode Explorer site into OUTDIR (default: _site).
# The site is index.html plus the generated langspec_vN.json files and a
# versions.json manifest listing the available versions and the stable one.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOGIC="$HERE/../../data/transactions/logic"
OUT="${1:-_site}"

mkdir -p "$OUT"
cp "$HERE/index.html" "$OUT/"
cp "$LOGIC"/langspec_v*.json "$OUT/"

versions=$(ls "$LOGIC"/langspec_v*.json | sed -E 's/.*langspec_v([0-9]+)\.json/\1/' | sort -n)
latest=$(echo "$versions" | tail -1)
# LogicSigVersion is the highest version enabled by the current consensus protocol.
stable=$(jq -r .LogicSigVersion "$LOGIC/langspec_v${latest}.json")

# Source links point at a fixed commit so line numbers stay valid. SOURCE_REF
# overrides it, e.g. when HEAD has not been pushed.
ref="${SOURCE_REF:-$(git -C "$HERE" rev-parse HEAD)}"

# Map each opcode name to the eval function named in its OpSpec in opcodes.go,
# and that function to its file and line. When a name has several OpSpecs (one
# per version range), the last one wins.
sources=$(
  sed -nE 's/^[[:space:]]*\{[A-Za-z0-9_]+, "([^"]+)", (op[A-Za-z0-9_]+),.*/\1 \2/p' "$LOGIC/opcodes.go" |
    while read -r name fn; do
      loc=$(cd "$LOGIC" && grep -n "^func $fn(" -- *.go | grep -v '_test\.go:' | head -1 | cut -d: -f1,2)
      [ -n "$loc" ] && jq -n --arg n "$name" --arg f "$fn" --arg l "$loc" \
        '{($n): {fn: $f, file: ($l | split(":")[0]), line: ($l | split(":")[1] | tonumber)}}'
    done | jq -s add
)

jq -n --argjson v "$(echo "$versions" | jq -s .)" --argjson s "$stable" \
  --arg base "https://github.com/algorand/go-algorand/blob/$ref/data/transactions/logic/" \
  --argjson src "$sources" \
  '{versions: $v, stable: $s, sourceBase: $base, sources: $src}' > "$OUT/versions.json"

echo "Built opcode explorer in $OUT (versions 1-$latest, stable v$stable)"
