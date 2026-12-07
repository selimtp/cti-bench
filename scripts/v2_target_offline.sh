#!/usr/bin/env bash
# TARGET VM, step 2: stop the capture, build the rule sets, run Suricata offline on the live capture.
# usage: v2_target_offline.sh            (needs results/v2/proxy_log.jsonl + *_truth.csv from the generator)
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=results/v2; R=rulesets; mkdir -p "$R"
sudo pkill tcpdump 2>/dev/null || true; sleep 2
sudo chown "$USER" capture/live.pcap
ET=suricata-lib/rules/suricata.rules
sudo cp "$ET" "$R/et_full.rules"; sudo chown "$USER" "$R/et_full.rules"
python3 scripts/ruleset_snapshot.py "$R/et_full.rules" "$R/R2017.rules" 2017-07-06 | tee  "$R/sizes.txt"
python3 scripts/ruleset_snapshot.py "$R/et_full.rules" "$R/C1.rules"    2023-11-14 | tee -a "$R/sizes.txt"
python3 scripts/ruleset_snapshot.py "$R/et_full.rules" "$R/MID.rules"   2025-11-14 | tee -a "$R/sizes.txt"
cp "$R/et_full.rules" "$R/C2.rules"
cat "$R/C2.rules" rules/otx.rules > "$R/C3.rules"
SETS="R2017=$R/R2017.rules C1=$R/C1.rules MID=$R/MID.rules C2=$R/C2.rules C3=$R/C3.rules"
bash scripts/run_offline.sh capture/live.pcap "$OUT/live" $SETS
for n in R2017 C1 MID C2 C3; do
  python3 scripts/analyze_v2.py --proxy "$OUT/proxy_log.jsonl" --truth "$OUT/live_truth.csv" "$OUT/nuc_truth.csv" \
     --alerts "$OUT/live/$n/eve.json" --rules "$R/$n.rules" --name "$n" --out "$OUT/live/$n"
done
echo "offline live analysis done"
