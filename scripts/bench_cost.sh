#!/bin/bash
OUT="results/resource_bench.csv"
echo "config,run,load_time_ms,idle_mem_mib,peak_cpu_pct,peak_mem_mib,pkts,drops" > $OUT

for CFG in c1 c2; do
  FILE="docker-compose.${CFG}.yml"
  for RUN in 1 2 3; do
    echo "=== Measuring $CFG (Run $RUN/3) ==="
    docker compose -f $FILE down >/dev/null 2>&1
    sudo truncate -s 0 logs/eve.json logs/fast.log logs/stats.log 2>/dev/null

    START_MS=$(date +%s%3N)
    docker compose -f $FILE up -d >/dev/null 2>&1
    until docker logs suricata 2>&1 | grep -q "Engine started"; do
      sleep 0.2
    done
    END_MS=$(date +%s%3N)
    LOAD_MS=$((END_MS - START_MS))

    sleep 5
    IDLE_MEM=$(docker stats --no-stream --format "{{.MemUsage}}" suricata | awk '{print $1}')

    # Arka planda trafik gönderirken CPU ve RAM zirvesini ölç
    docker run --rm --user "$(id -u):$(id -g)" --network suricata-lab_default \
      -v "$PWD/scripts:/s:ro" -v "$PWD/results:/results" \
      python:3-slim python /s/gen.py "${CFG}_bench${RUN}" >/dev/null 2>&1 &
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
    PKTS=${PKTS:-0}
    DROPS=${DROPS:-0}

    echo "$CFG,$RUN,$LOAD_MS,$IDLE_MEM,$PEAK_CPU,$PEAK_MEM,$PKTS,$DROPS" | tee -a $OUT
  done
done
