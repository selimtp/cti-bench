#!/usr/bin/env bash
# GENERATOR VM: labeled payload attacks + benign traffic + nuclei CVE templates, all through tagproxy.
# usage: v2_generator_run.sh [target_ip]
set -euo pipefail
cd "$(dirname "$0")/.."
T=${1:-10.10.0.10}; OUT=results/v2; mkdir -p "$OUT"
exec 9>/tmp/ctibench.lock; flock -n 9 || { echo "already running"; exit 1; }
pkill -f tagproxy.py 2>/dev/null || true; sleep 1
nohup python3 scripts/tagproxy.py 8888 "$OUT/proxy_log.jsonl" > "$OUT/proxy.out" 2>&1 &
sleep 2
[ -d data/nuclei-templates ] || tar xzf data/nuclei-templates-selected.tgz -C data
which nuclei >/dev/null || { echo "nuclei missing"; exit 1; }
date -u +%FT%TZ > "$OUT/gen_start.txt"
echo "[$(date +%T)] payload + benign traffic"
BENIGN_N=${BENIGN_N:-5000} RPS=${RPS:-40} WORKERS=8 python3 scripts/gen_live.py live "http://$T" data/attack_set.csv "$OUT"
sleep 5
echo "[$(date +%T)] nuclei CVE templates"
PAR=${PAR:-8} bash scripts/run_nuclei.sh nuc "http://$T" data/nuclei_selected.csv data/nuclei-templates "$OUT"
sleep 10
date -u +%FT%TZ > "$OUT/gen_end.txt"
pkill -f tagproxy.py || true
python3 - "$OUT" <<'PY'
import json, sys, collections
L = [json.loads(l) for l in open(sys.argv[1] + "/proxy_log.jsonl")]
print("proxied requests:", len(L), "errors:", collections.Counter(e["err"] for e in L if e["err"]))
print("labels:", collections.Counter(e["tid"].split("-")[0] for e in L))
PY
echo "done. results in $OUT"
