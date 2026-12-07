#!/bin/bash
# Juice Shop'un tek basina kapasitesini olcer; son satirda onerilen LOAD_RPS'i (%70) yazar.
# suricata-lab dizininden: bash scripts/capacity_probe.sh
NET=${NET:-suricata-lab_default}
PROBE_SECS=${PROBE_SECS:-10}
docker compose -f docker-compose.c1.yml up -d juice-shop >/dev/null 2>&1
i=0
until docker run --rm --network "$NET" python:3-slim python -c "import urllib.request; urllib.request.urlopen('http://juice-shop:3000/', timeout=3)" >/dev/null 2>&1; do
  sleep 1; i=$((i+1)); [ $i -ge 120 ] && { echo "HATA: Juice Shop hazir degil" >&2; exit 1; }
done
sleep 5
best=0
for W in 32 64 128; do
  out=$(docker run --rm --network "$NET" -v "$PWD/scripts:/s:ro" \
        -e LOAD_RPS=1000 -e LOAD_SECS="$PROBE_SECS" -e LOAD_WORKERS="$W" python:3-slim python /s/load.py)
  echo "workers=$W $out"
  rps=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["rps"])' "$out" 2>/dev/null || echo 0)
  best=$(python3 -c 'import sys; print(max(float(sys.argv[1]), float(sys.argv[2])))' "$best" "$rps")
done
docker compose -f docker-compose.c1.yml down >/dev/null 2>&1
python3 -c 'import sys; b=float(sys.argv[1]); print("max rps = %.1f -> onerilen LOAD_RPS = %d" % (b, int(b*0.7)))' "$best"
