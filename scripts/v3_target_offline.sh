#!/usr/bin/env bash
# TARGET VM: for each capture (rep1..3, vuln) run every rule set offline and analyze.
# Rule sets: R2017, C1 (Nov 2023), MID (Nov 2025), C2 (current), C3 (C2 + old OTX), C3N (C2 + fresh OTX)
set -euo pipefail
cd "$(dirname "$0")/.."
B=${BUCKET:-gs://cti-bench-514918-ctibench}; R=rulesets; O=results/v3; mkdir -p "$O" capture "$R"
gcloud storage cp -r "$B/v3/*" "$O/" >/dev/null
cp "$O/ioc/otx_full.rules" rules/otx_full.rules
[ -s "$R/C2.rules" ] || { echo "run v2_target_offline.sh first (rule sets)"; exit 1; }
cat "$R/C2.rules" rules/otx_full.rules > "$R/C3N.rules"
SETS="R2017=$R/R2017.rules C1=$R/C1.rules MID=$R/MID.rules C2=$R/C2.rules C3=$R/C3.rules C3N=$R/C3N.rules"
for cap in ${CAPS:-rep1 rep2 rep3 vuln}; do
  P="$O/capture/$cap.pcap"; [ -s "$P" ] || { echo "skip $cap (no pcap)"; continue; }
  D="$O/offline/$cap"; mkdir -p "$D"
  bash scripts/run_offline.sh "$P" "$D" $SETS
  if [ "$cap" = vuln ]; then PX="$O/vuln/proxy_log.jsonl"; TR="$O/vuln/vuln_truth.csv"
  else PX="$O/$cap/proxy_log.jsonl"; TR="$O/$cap/live_truth.csv $O/$cap/nuc_truth.csv $O/$cap/ioc_truth.csv"; fi
  for n in R2017 C1 MID C2 C3 C3N; do
    python3 scripts/analyze_v2.py --proxy $PX --truth $TR --alerts "$D/$n/eve.json" --rules "$R/$n.rules" --name "$n" --out "$D/$n" | cut -c1-200
  done
  gcloud storage cp -r "$D" "$B/v3/offline/" >/dev/null
done
echo "v3 offline done"
