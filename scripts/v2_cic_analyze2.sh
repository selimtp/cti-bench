#!/usr/bin/env bash
# Re-analyze CIC runs per day with analyze_cic2.py (no new Suricata runs).
set -euo pipefail
cd "$(dirname "$0")/.."
C=$HOME/cic; OUT=results/v2/cic
for day in Thursday Monday; do
  for n in R2017 C1 MID C2 C3; do
    python3 scripts/analyze_cic2.py "$C" "$day" "$OUT/$day/$n/eve.json" "$n" "$OUT/$day/$n" | tee -a "$OUT/summary2_$day.txt"
  done
done
gcloud storage cp -r "$OUT" gs://cti-bench-514918-ctibench/v2/ >/dev/null 2>&1 && echo uploaded
