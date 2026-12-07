#!/bin/bash
# CTI-Bench kaynak maliyeti olcumu (v2). suricata-lab dizininden calistir:
#   [ENV_TAG=local|gcp] [LOAD_RPS=50] [LOAD_WORKERS=64] [LOAD_SECS=60] [RUNS=3] [CONFIGS="c1 c2 c3"] [OUT=...] bash scripts/bench_cost_v2.sh
ENV_TAG=${ENV_TAG:-local}
LOAD_RPS=${LOAD_RPS:-50}
LOAD_WORKERS=${LOAD_WORKERS:-64}
LOAD_SECS=${LOAD_SECS:-60}
RUNS=${RUNS:-3}
CONFIGS=${CONFIGS:-"c1 c2 c3"}
OUT=${OUT:-results/resource_bench_v2_${ENV_TAG}.csv}
NET=${NET:-suricata-lab_default}
SAMPLES=$(mktemp)
LOADOUT=$(mktemp)
trap 'rm -f "$SAMPLES" "$LOADOUT"' EXIT

# ayni anda tek olcum: ikinci bir baslatma reddedilir (run_all.sh kilidi tutuyorsa atlanir)
if [ -z "$CTIBENCH_LOCK_HELD" ]; then
  exec 8>/tmp/ctibench.lock
  flock -n 8 || { echo "HATA: baska bir olcum zaten calisiyor (pgrep -af bench_cost_v2.sh)." >&2; exit 1; }
fi

echo "env,config,run,load_time_ms,idle_mem_mib,avg_cpu_pct,max_cpu_pct,avg_mem_mib,max_mem_mib,window_pkts,window_drops,drop_pct,target_rps,req_sent,req_ok,req_err,achieved_rps,lat_avg_ms,lat_p95_ms" > "$OUT"

to_mib() { awk -v s="$1" 'BEGIN{ v=s+0; if (s ~ /GiB/) v*=1024; else if (s ~ /KiB/) v/=1024; else if (s !~ /MiB/ && s ~ /B/) v/=1048576; printf "%.1f", v }'; }
stats_lines() { local n; n=$(grep -c '"event_type":"stats"' logs/eve.json 2>/dev/null); echo "${n:-0}"; }
wait_new_stats() {
  local n i=0; n=$(stats_lines)
  until [ "$(stats_lines)" -gt "$n" ] || [ $i -ge 120 ]; do sleep 0.5; i=$((i+1)); done
}
last_counter() { grep '"event_type":"stats"' logs/eve.json | tail -n 1 | grep -o "\"$1\":[0-9]*" | head -n 1 | cut -d: -f2; }
wait_engine() {
  local i=0
  until docker logs suricata 2>&1 | grep -q "Engine started"; do
    sleep 0.2; i=$((i+1))
    if [ $i -ge 600 ]; then echo "HATA: Suricata 120 sn icinde baslamadi" >&2; exit 1; fi
  done
}
wait_app() {
  local i=0
  until docker run --rm --network "$NET" python:3-slim python -c "import urllib.request; urllib.request.urlopen('http://juice-shop:3000/', timeout=3)" >/dev/null 2>&1; do
    sleep 1; i=$((i+1))
    if [ $i -ge 120 ]; then echo "HATA: Juice Shop 120 sn icinde hazir olmadi" >&2; exit 1; fi
  done
}

for CFG in $CONFIGS; do
  FILE="docker-compose.${CFG}.yml"
  for RUN in $(seq 1 "$RUNS"); do
    echo "=== [$ENV_TAG] $CFG run $RUN/$RUNS ==="
    docker compose -f "$FILE" down >/dev/null 2>&1
    sudo truncate -s 0 logs/eve.json logs/fast.log logs/stats.log 2>/dev/null

    # yukleme suresi: v1 ile ayni tanim (container baslatma dahil, "Engine started"a kadar)
    START_MS=$(date +%s%3N)
    docker compose -f "$FILE" up -d >/dev/null 2>&1
    wait_engine
    END_MS=$(date +%s%3N)
    LOAD_MS=$((END_MS - START_MS))

    wait_app
    sleep 5
    IDLE_MEM=$(to_mib "$(docker stats --no-stream --format '{{.MemUsage}}' suricata | awk '{print $1}')")

    # yuk penceresi baslangic sayaclari (taze bir stats olayindan)
    wait_new_stats
    BASE_PKTS=$(last_counter kernel_packets); BASE_DROPS=$(last_counter kernel_drops)
    BASE_PKTS=${BASE_PKTS:-0}; BASE_DROPS=${BASE_DROPS:-0}

    : > "$SAMPLES"
    docker run --rm --network "$NET" -v "$PWD/scripts:/s:ro" \
      -e LOAD_RPS="$LOAD_RPS" -e LOAD_SECS="$LOAD_SECS" -e LOAD_WORKERS="$LOAD_WORKERS" \
      python:3-slim python /s/load.py > "$LOADOUT" 2>/dev/null &
    LOAD_PID=$!
    while kill -0 $LOAD_PID 2>/dev/null; do
      docker stats --no-stream --format "{{.CPUPerc}} {{.MemUsage}}" suricata >> "$SAMPLES"
    done

    # yuk bittikten sonraki ilk taze stats olayi: tum yuk paketlerini icerir
    wait_new_stats
    END_PKTS=$(last_counter kernel_packets); END_DROPS=$(last_counter kernel_drops)
    END_PKTS=${END_PKTS:-0}; END_DROPS=${END_DROPS:-0}
    WIN_PKTS=$((END_PKTS - BASE_PKTS)); WIN_DROPS=$((END_DROPS - BASE_DROPS))
    DROP_PCT=$(awk -v d="$WIN_DROPS" -v p="$WIN_PKTS" 'BEGIN{ if (p>0) printf "%.3f", 100*d/p; else print 0 }')

    read AVG_CPU MAX_CPU AVG_MEM MAX_MEM < <(awk '
      function mib(s,  v){ v=s+0; if (s ~ /GiB/) v*=1024; else if (s ~ /KiB/) v/=1024; else if (s !~ /MiB/ && s ~ /B/) v/=1048576; return v }
      NF<2{next}
      { c=$1; sub("%","",c); c+=0; m=mib($2); n++; cs+=c; ms+=m; if(c>cm) cm=c; if(m>mm) mm=m }
      END { if(n==0) print "0 0 0 0"; else printf "%.2f %.2f %.1f %.1f", cs/n, cm, ms/n, mm }' "$SAMPLES")
    read SENT OK ERR RPS LAT_AVG LAT_P95 < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["sent"], d["ok"], d["errors"], d["rps"], d.get("lat_avg_ms",0), d.get("lat_p95_ms",0))' "$LOADOUT" 2>/dev/null || echo "0 0 0 0 0 0")

    echo "$ENV_TAG,$CFG,$RUN,$LOAD_MS,$IDLE_MEM,$AVG_CPU,$MAX_CPU,$AVG_MEM,$MAX_MEM,$WIN_PKTS,$WIN_DROPS,$DROP_PCT,$LOAD_RPS,$SENT,$OK,$ERR,$RPS,$LAT_AVG,$LAT_P95" | tee -a "$OUT"
  done
done
docker compose -f "docker-compose.${CFG}.yml" down >/dev/null 2>&1
