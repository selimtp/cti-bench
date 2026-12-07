#!/usr/bin/env bash
# Run in WSL (lab folder): copy results from the bucket and export the Cloud IDS threat log.
# usage: v2_collect.sh <bucket>   e.g. v2_collect.sh gs://myproject-ctibench
set -euo pipefail
cd "$(dirname "$0")/.."
B=$1; OUT=results/v2; mkdir -p "$OUT"
gcloud storage cp -r "$B/v2/*" "$OUT/" || true
START=$(cat "$OUT/gen_start.txt")
P=$(gcloud config get-value project)
gcloud logging read "logName=\"projects/$P/logs/ids.googleapis.com%2Fthreat\" AND timestamp>=\"$START\"" \
  --limit 200000 --format json > "$OUT/cloudids_raw.json"
python3 -c "import json,sys; [print(json.dumps(e)) for e in json.load(open('$OUT/cloudids_raw.json'))]" > "$OUT/cloudids.jsonl"
echo "Cloud IDS threat log entries: $(wc -l < "$OUT/cloudids.jsonl")"
python3 scripts/analyze_v2.py --proxy "$OUT/proxy_log.jsonl" --truth "$OUT/live_truth.csv" "$OUT/nuc_truth.csv" \
   --alerts "$OUT/cloudids.jsonl" --fmt cloudids --name C4 --out "$OUT/live/C4"
