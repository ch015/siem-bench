#!/usr/bin/env bash
# Real-use verification of v0.3 on public data (docs/real-use.md).
#
#   scripts/real_use.sh OUT_DIR [DATA_DIR]
#
# Runs, in order, each step once: a finished step leaves OUT_DIR/<step>.done
# and is skipped when the script is run again (resume after an interruption).
# Logs go to OUT_DIR/<step>.log; keep OUT_DIR outside the clone. Network is
# used only by the fetch steps (pinned commits, SHA-256 checked).
#
#   fetch-evtx, fetch-attack-data, fetch-sigma   download the inputs
#   convert-evtx, convert-attack-data            convert + both schema checks
#   impact-evtx, impact-attack-data              sigma-impact with the pinned SigmaHQ rules
#   throughput-xml, throughput-evtx              >= 1,000,000 records (inputs repeated)
set -euo pipefail

OUT=${1:?usage: scripts/real_use.sh OUT_DIR [DATA_DIR]}
DATA=${2:-data}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
SB=(uv run siem-bench)
RULES="$DATA/sigma/sigma-552f3fee420e/rules/windows"
EVTX="$DATA/raw/evtx-attack-samples"
AD="$DATA/raw/splunk-attack-data"
MILLION=1000000
# peak memory: BSD time (macOS) takes -l, GNU time (Linux) -v
if /usr/bin/time -l true >/dev/null 2>&1; then TIME=(/usr/bin/time -l); else TIME=(/usr/bin/time -v); fi

step() {
  local name=$1; shift
  if [[ -e "$OUT/$name.done" ]]; then echo "skip $name (done $(cat "$OUT/$name.done"))"; return; fi
  echo "run  $name"
  local t0=$SECONDS
  "$@" > "$OUT/$name.log" 2>&1
  echo "$((SECONDS - t0))s $(date '+%F %T')" > "$OUT/$name.done"
  tail -n 4 "$OUT/$name.log"
}

# A directory with links to the input files, repeated until it holds >= 1,000,000 records.
repeat_inputs() {
  local src=$1 records=$2 dst=$3
  local n=$(( (MILLION + records - 1) / records ))
  rm -rf "$dst"; mkdir -p "$dst"
  local i f
  for ((i = 1; i <= n; i++)); do
    while IFS= read -r f; do
      local rel=${f#"$src"/}
      mkdir -p "$dst/r$i/$(dirname "$rel")"
      ln -s "$(cd "$(dirname "$f")" && pwd)/$(basename "$f")" "$dst/r$i/$rel"
    done < <(find "$src" -type f \( -name '*.evtx' -o -name '*.log' \) | sort)
  done
  echo "$n"
}

records_of() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['input']['records_read'])" "$1"; }

step fetch-evtx "${SB[@]}" fetch --registry specs/datasets/evtx-attack-samples.yaml --data-dir "$DATA"
step fetch-attack-data "${SB[@]}" fetch --registry specs/datasets/splunk-attack-data.yaml --data-dir "$DATA"
step fetch-sigma "${SB[@]}" fetch-sigma --data-dir "$DATA"

step convert-evtx "${SB[@]}" convert "$EVTX" --out-dir "$OUT/convert-evtx" --per-file --resume --validate both --quiet
step convert-attack-data "${SB[@]}" convert "$AD" --out-dir "$OUT/convert-attack-data" --per-file --resume --validate both --quiet

step impact-evtx "${SB[@]}" sigma-impact --rules "$RULES" --logs "$EVTX" --out-dir "$OUT/impact-evtx"
step impact-attack-data "${SB[@]}" sigma-impact --rules "$RULES" --logs "$AD" --out-dir "$OUT/impact-attack-data"

if [[ ! -e "$OUT/throughput-xml.done" ]]; then
  n=$(repeat_inputs "$AD" "$(records_of "$OUT/convert-attack-data/convert-report.json")" "$OUT/repeat-xml")
  echo "attack_data inputs repeated $n times" > "$OUT/throughput-xml.inputs"
fi
step throughput-xml "${TIME[@]}" "${SB[@]}" convert "$OUT/repeat-xml" --out-dir "$OUT/throughput-xml" --gzip --quiet

if [[ ! -e "$OUT/throughput-evtx.done" ]]; then
  n=$(repeat_inputs "$EVTX" "$(records_of "$OUT/convert-evtx/convert-report.json")" "$OUT/repeat-evtx")
  echo "EVTX-ATTACK-SAMPLES inputs repeated $n times" > "$OUT/throughput-evtx.inputs"
fi
step throughput-evtx "${TIME[@]}" "${SB[@]}" convert "$OUT/repeat-evtx" --out-dir "$OUT/throughput-evtx" --gzip --quiet

echo "all steps done: $OUT"
