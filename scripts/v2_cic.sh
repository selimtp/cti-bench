#!/usr/bin/env bash
# TARGET VM, step 3 (long, run with nohup): CIC-IDS2017 Monday (benign) + Thursday (web attacks).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=results/v2/cic; R=rulesets; C=$HOME/cic; mkdir -p "$OUT"
bash scripts/cic_download.sh "$C"
cd "$C"; for z in *.zip; do unzip -o -q "$z"; done; cd - >/dev/null
[ -s "$C/labels.json" ] || python3 scripts/cic_labels.py "$C/labels.json" "$C" | tee "$OUT/label_counts.txt"
SETS="R2017=$R/R2017.rules C1=$R/C1.rules MID=$R/MID.rules C2=$R/C2.rules C3=$R/C3.rules"
for day in Thursday Monday; do
  P=$(ls "$C"/*"$day"*.pcap | head -1)
  bash scripts/run_offline.sh "$P" "$OUT/$day" $SETS
  for n in R2017 C1 MID C2 C3; do
    python3 scripts/analyze_cic.py "$C/labels.json" "$OUT/$day/$n/eve.json" "$n" "$OUT/$day/$n" | tee -a "$OUT/summary_$day.txt"
    gcloud storage cp -r "$OUT" gs://"${BUCKET:-cti-bench-514918-ctibench}"/v2/ >/dev/null 2>&1 || true
  done
done
echo "CIC done"
