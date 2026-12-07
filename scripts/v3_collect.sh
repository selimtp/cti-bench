#!/usr/bin/env bash
# WSL (lab folder): get everything from the bucket + the Cloud IDS threat log, analyze Cloud IDS per capture.
set -euo pipefail
cd "$(dirname "$0")/.."
B=${1:-gs://cti-bench-514918-ctibench}; O=results/v3; mkdir -p "$O"
gcloud storage cp -r "$B/v3/*" "$O/" --no-clobber 2>/dev/null || gcloud storage cp -r "$B/v3/*" "$O/"
rm -f "$O"/capture/*.pcap 2>/dev/null || true
P=$(gcloud config get-value project 2>/dev/null)
START=$(cat "$O"/rep1/start.txt)
gcloud logging read "logName=\"projects/$P/logs/ids.googleapis.com%2Fthreat\" AND timestamp>=\"$START\"" --limit 500000 --format json > "$O/cloudids_raw.json"
python3 -c "import json; [print(json.dumps(e)) for e in json.load(open('$O/cloudids_raw.json'))]" > "$O/cloudids.jsonl"
echo "Cloud IDS entries: $(wc -l < "$O/cloudids.jsonl")"
for cap in rep1 rep2 rep3 vuln; do
  if [ $cap = vuln ]; then PX="$O/vuln/proxy_log.jsonl"; TR="$O/vuln/vuln_truth.csv"
  else PX="$O/$cap/proxy_log.jsonl"; TR="$O/$cap/live_truth.csv $O/$cap/nuc_truth.csv $O/$cap/ioc_truth.csv"; fi
  [ -s "$PX" ] || continue
  mkdir -p "$O/offline/$cap"
  python3 scripts/analyze_v2.py --proxy $PX --truth $TR --alerts "$O/cloudids.jsonl" --fmt cloudids --name C4 --out "$O/offline/$cap/C4" | cut -c1-200
done
