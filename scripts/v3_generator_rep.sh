#!/usr/bin/env bash
# GENERATOR VM: one repetition = payload attacks + 5000 benign + nuclei CVE templates + indicator test,
# all through tagproxy, captured on the generator, uploaded to the bucket.
# usage: v3_generator_rep.sh <rep 1..3> [target_ip]
set -euo pipefail
cd "$(dirname "$0")/.."
REP=$1; T=${2:-10.10.0.10}; OUT=results/v3/rep$REP; mkdir -p "$OUT" capture
B=${BUCKET:-gs://cti-bench-514918-ctibench}
exec 9>/tmp/ctibench.lock; flock -n 9 || { echo "already running"; exit 1; }
[ -d data/nuclei-templates ] || tar xzf data/nuclei-templates-selected.tgz -C data
[ -s data/ioc_set.csv ] || { echo "data/ioc_set.csv missing (run the IOC step first)"; exit 1; }
code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' "http://$T/")
[ "$code" = 200 ] || { echo "TARGET NOT READY: http://$T/ answered '$code' (start Juice Shop on the target)"; exit 1; }
rm -rf "$OUT"; mkdir -p "$OUT"
which tcpdump >/dev/null || sudo apt-get install -y -qq tcpdump >/dev/null
IF=$(ip route show default | awk '{print $5}' | head -1)
pkill -f tagproxy.py 2>/dev/null || true; sleep 1
nohup python3 scripts/tagproxy.py 8888 "$OUT/proxy_log.jsonl" > "$OUT/proxy.out" 2>&1 &
sudo pkill tcpdump 2>/dev/null || true
sudo nohup tcpdump -i "$IF" -s 0 -B 65536 -w "capture/rep$REP.pcap" "host $T and tcp port 80" > /dev/null 2>&1 &
sleep 2; date -u +%FT%TZ > "$OUT/start.txt"
echo "[$(date +%T)] rep $REP: payload + benign"
BENIGN_N=${BENIGN_N:-5000} RPS=${RPS:-40} WORKERS=8 python3 scripts/gen_live.py live "http://$T" data/attack_set.csv "$OUT"
echo "[$(date +%T)] rep $REP: nuclei"
PAR=${PAR:-8} bash scripts/run_nuclei.sh nuc "http://$T" data/nuclei_selected.csv data/nuclei-templates "$OUT"
echo "[$(date +%T)] rep $REP: indicators"
RPS=40 python3 scripts/gen_ioc.py ioc "http://$T" data/ioc_set.csv "$OUT"
sleep 10; date -u +%FT%TZ > "$OUT/end.txt"
sudo pkill tcpdump; pkill -f tagproxy.py || true; sleep 2
sudo chown "$USER" "capture/rep$REP.pcap"
python3 - "$OUT" <<'PY'
import json, sys, collections
L = [json.loads(l) for l in open(sys.argv[1] + "/proxy_log.jsonl")]
print("proxied:", len(L), "errors:", dict(collections.Counter(e["err"] for e in L if e["err"])),
      "labels:", dict(collections.Counter(e["tid"].split("-")[0] for e in L)))
PY
python3 - "$OUT" <<'PY' || { echo "TOO MANY ERRORS - repetition not uploaded"; exit 1; }
import json, sys
L = [json.loads(l) for l in open(sys.argv[1] + "/proxy_log.jsonl")]
bad = sum(1 for e in L if e["err"] and e["err"] != "gaierror")
sys.exit(1 if bad > 0.01 * len(L) else 0)
PY
gcloud storage cp "capture/rep$REP.pcap" "$B/v3/capture/rep$REP.pcap"
gcloud storage cp -r "$OUT" "$B/v3/"
echo "[$(date +%T)] rep $REP uploaded"
