#!/bin/bash
# 1. C2 uzerinde CTI testi
docker compose -f docker-compose.c3.yml down >/dev/null 2>&1
docker compose -f docker-compose.c2.yml up -d
until docker logs suricata 2>&1 | grep -q "Engine started"; do sleep 1; done; sleep 10
sudo truncate -s 0 logs/eve.json logs/fast.log
docker run --rm --user "$(id -u):$(id -g)" --network suricata-lab_default \
  -v "$PWD/scripts:/s:ro" -v "$PWD/results:/results" \
  python:3-slim python /s/gen_cti.py c2_cti
sleep 8
grep '"event_type":"alert"' logs/eve.json > results/c2_cti_alerts.json
python3 scripts/analyze.py c2_cti

# 2. C3 uzerinde hem gen.py (c3r1) hem gen_cti.py (c3_cti) testi
docker compose -f docker-compose.c2.yml down >/dev/null 2>&1
docker compose -f docker-compose.c3.yml up -d
until docker logs suricata 2>&1 | grep -q "Engine started"; do sleep 1; done; sleep 10

sudo truncate -s 0 logs/eve.json logs/fast.log
docker run --rm --user "$(id -u):$(id -g)" --network suricata-lab_default \
  -v "$PWD/scripts:/s:ro" -v "$PWD/results:/results" \
  python:3-slim python /s/gen.py c3r1
sleep 8
grep '"event_type":"alert"' logs/eve.json > results/c3r1_alerts.json
python3 scripts/analyze.py c3r1

sudo truncate -s 0 logs/eve.json logs/fast.log
docker run --rm --user "$(id -u):$(id -g)" --network suricata-lab_default \
  -v "$PWD/scripts:/s:ro" -v "$PWD/results:/results" \
  python:3-slim python /s/gen_cti.py c3_cti
sleep 8
grep '"event_type":"alert"' logs/eve.json > results/c3_cti_alerts.json
python3 scripts/analyze.py c3_cti

# 3. C3 Kaynak Maliyeti Olcumu (3 kosu)
OUT="results/resource_bench.csv"
FILE="docker-compose.c3.yml"
for RUN in 1 2 3; do
  echo "=== Measuring c3 (Run $RUN/3) ==="
  docker compose -f $FILE down >/dev/null 2>&1
  sudo truncate -s 0 logs/eve.json logs/fast.log logs/stats.log 2>/dev/null
  START_MS=$(date +%s%3N)
  docker compose -f $FILE up -d >/dev/null 2>&1
  until docker logs suricata 2>&1 | grep -q "Engine started"; do sleep 0.2; done
  END_MS=$(date +%s%3N)
  LOAD_MS=$((END_MS - START_MS))
  sleep 5
  IDLE_MEM=$(docker stats --no-stream --format "{{.MemUsage}}" suricata | awk '{print $1}')
  docker run --rm --user "$(id -u):$(id -g)" --network suricata-lab_default \
    -v "$PWD/scripts:/s:ro" -v "$PWD/results:/results" \
    python:3-slim python /s/gen.py "c3_bench${RUN}" >/dev/null 2>&1 &
  GEN_PID=$!
  PEAK_CPU=0
  PEAK_MEM=""
  while kill -0 $GEN_PID 2>/dev/null; do
    STAT=$(docker stats --no-stream --format "{{.CPUPerc}} {{.MemUsage}}" suricata)
    CPU=$(echo $STAT | awk '{gsub("%","",$1); print $1}')
    MEM=$(echo $STAT | awk '{print $2}')
    PEAK_CPU=$(awk -v a="$PEAK_CPU" -v b="$CPU" 'BEGIN{print (b>a)?b:a}')
    PEAK_MEM=$MEM
    sleep 0.5
  done
  sleep 8
  PKTS=$(grep '"event_type":"stats"' logs/eve.json | tail -n 1 | grep -o '"kernel_packets":[0-9]*' | cut -d: -f2)
  DROPS=$(grep '"event_type":"stats"' logs/eve.json | tail -n 1 | grep -o '"kernel_drops":[0-9]*' | cut -d: -f2)
  echo "c3,$RUN,$LOAD_MS,$IDLE_MEM,$PEAK_CPU,$PEAK_MEM,${PKTS:-0},${DROPS:-0}" | tee -a $OUT
done
