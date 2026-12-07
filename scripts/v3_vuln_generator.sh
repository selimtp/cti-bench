#!/usr/bin/env bash
# GENERATOR VM: send each vulnerable app's own CVE template to the vulnerable app (<name>.lab)
# and to Juice Shop (juice.lab), 3 times, through tagproxy, with packet capture.
# usage: v3_vuln_generator.sh [target_ip]
set -euo pipefail
cd "$(dirname "$0")/.."
T=${1:-10.10.0.10}; OUT=results/v3/vuln; mkdir -p "$OUT" capture
A=data/vuln_apps.csv; B=${BUCKET:-gs://cti-bench-514918-ctibench}
[ -d data/nuclei-templates ] || tar xzf data/nuclei-templates-selected.tgz -C data
for n in juice $(tail -n +2 $A | cut -d, -f1); do grep -q " $n.lab$" /etc/hosts || echo "$T $n.lab" | sudo tee -a /etc/hosts >/dev/null; done
which tcpdump >/dev/null || sudo apt-get install -y -qq tcpdump >/dev/null
code=$(curl -s -o /dev/null -m 10 -w "%{http_code}" -H "Host: juice.lab" "http://$T/"); [ "$code" = 200 ] || { echo "TARGET NOT READY ($code)"; exit 1; }
IF=$(ip route show default | awk '{print $5}' | head -1)
pkill -f tagproxy.py 2>/dev/null || true; sleep 1
nohup python3 scripts/tagproxy.py 8888 "$OUT/proxy_log.jsonl" > "$OUT/proxy.out" 2>&1 &
sudo pkill tcpdump 2>/dev/null || true
sudo nohup tcpdump -i "$IF" -s 0 -B 65536 -w capture/vuln.pcap "host $T and tcp port 80" > /dev/null 2>&1 &
sleep 2; date -u +%FT%TZ > "$OUT/start.txt"
echo "tid,label,category,cve,year,app,target,rep" > "$OUT/vuln_truth.csv"
for rep in 1 2 3; do
  tail -n +2 $A | while IFS=, read -r name cve image cport extra; do
    path=$(grep ",$cve," data/nuclei_selected.csv | head -1 | cut -d, -f5); year=${cve:4:4}
    for tgt in "$name" juice; do
      tid="vul-r$rep-$name-$tgt"
      echo "$tid,attack,cve,$cve,$year,$name,$( [ $tgt = juice ] && echo juice || echo vulnerable ),$rep" >> "$OUT/vuln_truth.csv"
      nuclei -t "data/nuclei-templates/$path" -u "http://$tgt.lab" -proxy http://127.0.0.1:8888 \
        -H "X-Tid: $tid" -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) cti-bench" \
        -duc -ni -silent -nc -timeout 15 -retries 0 -nmhe -disable-clustering -jsonl -o "$OUT/nuclei_$tid.jsonl" </dev/null >/dev/null 2>&1 || true  # </dev/null: nuclei must not eat the app list
      sleep 2
    done
  done
  echo "[$(date +%T)] rep $rep done"
done
sleep 10; date -u +%FT%TZ > "$OUT/end.txt"
sudo pkill tcpdump; pkill -f tagproxy.py || true; sleep 2
echo "exploit confirmed by nuclei (vulnerable target): $(cat $OUT/nuclei_vul-*-[a-z]*-[a-z]*.jsonl 2>/dev/null | grep -c '"matched-at"')"
sudo chown "$USER" capture/vuln.pcap
gcloud storage cp capture/vuln.pcap "$B/v3/capture/vuln.pcap"
gcloud storage cp -r "$OUT" "$B/v3/"
echo done
