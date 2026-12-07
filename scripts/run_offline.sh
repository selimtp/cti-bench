#!/usr/bin/env bash
# Run Suricata 8.0.7 offline (-r) over one pcap with several rule files.
# For each rule file: rule load time (suricata -T), total run time and peak memory.
# usage: run_offline.sh <pcap> <out_dir> <name>=<rules_file> [<name>=<rules_file> ...]
# Result: <out_dir>/<name>/eve.json (alerts only) and a line in <out_dir>/offline_cost.csv
set -euo pipefail
PCAP=$(readlink -f "$1"); OUT=$(readlink -f "$2"); shift 2
IMG=${IMG:-jasonish/suricata:8.0.7}
mkdir -p "$OUT"
if [ ! -f "$OUT/suricata-ctib.yaml" ]; then
  docker run --rm --entrypoint cat "$IMG" /etc/suricata/suricata.yaml > "$OUT/suricata-base.yaml"
  python3 - "$OUT/suricata-base.yaml" "$OUT/suricata-ctib.yaml" <<'PY'
import sys, yaml
src, dst = sys.argv[1:3]
txt = open(src).read()
c = yaml.safe_load(txt.split("---", 1)[1] if txt.startswith("%YAML") else txt)
c["vars"]["address-groups"]["HOME_NET"] = "any"
c["vars"]["address-groups"]["EXTERNAL_NET"] = "any"
outs = []
for o in c["outputs"]:
    k = list(o.keys())[0]
    if k == "eve-log":
        o[k]["enabled"] = "yes"
        o[k]["types"] = [{"alert": {"metadata": "yes", "tagged-packets": "no"}}]
        outs.append(o)
    elif k == "stats":
        o[k]["enabled"] = "yes"; outs.append(o)
    else:
        o[k]["enabled"] = "no"; outs.append(o)
c["outputs"] = outs
for k in ("pcap-file",):
    c.setdefault(k, {})["checksum-checks"] = "no"
open(dst, "w").write("%YAML 1.1\n---\n" + yaml.safe_dump(c, sort_keys=False))
PY
fi
[ -f "$OUT/offline_cost.csv" ] || echo "name,rules_file,rules_loaded,load_s,run_s,peak_mem_mib,alerts,pcap_bytes" > "$OUT/offline_cost.csv"
for spec in "$@"; do
  NAME=${spec%%=*}; RULES=$(readlink -f "${spec#*=}")
  D="$OUT/$NAME"; mkdir -p "$D"
  if [ -s "$D/times.txt" ] && [ "${FORCE:-0}" != 1 ]; then echo "[$(date +%T)] $NAME: already done, skipping"; continue; fi
  rm -f "$D"/eve.json "$D"/suricata.log
  echo "[$(date +%T)] $NAME: rule load test"
  T0=$(date +%s.%N)
  docker run --rm -v "$RULES":/r/rules:ro -v "$OUT":/cfg:ro --entrypoint suricata "$IMG" \
     -T -c /cfg/suricata-ctib.yaml -S /r/rules > "$D/load_test.txt" 2>&1 || true
  T1=$(date +%s.%N)
  echo "[$(date +%T)] $NAME: pcap run"
  docker run --rm -v "$RULES":/r/rules:ro -v "$OUT":/cfg:ro -v "$PCAP":/p/in.pcap:ro -v "$D":/o \
     --entrypoint sh "$IMG" -c 'S=$(date +%s.%N); suricata -c /cfg/suricata-ctib.yaml -S /r/rules -r /p/in.pcap -l /o -k none >/o/run.txt 2>&1; E=$(date +%s.%N); echo "$S $E" >/o/times.txt; cat /sys/fs/cgroup/memory.peak >/o/mempeak.txt 2>/dev/null || echo 0 >/o/mempeak.txt'
  read S E < "$D/times.txt"
  LOADED=$(grep -o '[0-9]* rules successfully loaded' "$D/suricata.log" | head -1 | cut -d' ' -f1)
  MEM=$(awk '{printf "%.1f", $1/1048576}' "$D/mempeak.txt")
  ALERTS=$(grep -c '"event_type":"alert"' "$D/eve.json" || true)
  LOAD=$(echo "$T1 - $T0" | bc); RUN=$(echo "$E - $S" | bc)
  echo "$NAME,$(basename "$RULES"),${LOADED:-?},$LOAD,$RUN,$MEM,$ALERTS,$(stat -c %s "$PCAP")" | tee -a "$OUT/offline_cost.csv"
done
