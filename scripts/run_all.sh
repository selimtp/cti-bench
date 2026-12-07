#!/bin/bash
# CTI-Bench: tum deneyleri tek ortamda kosar. suricata-lab dizininden:
#   ENV_TAG=gcp bash scripts/run_all.sh
# Opsiyonel: SKIP_DETECT=1, SKIP_BENCH=1, SETTLE=10, BENIGN_N=300,
#            LOAD_RPS=<sabit> (verilmezse kapasite sondasindan: min(50, kapasitenin %70'i))
ENV_TAG=${ENV_TAG:-local}
SETTLE=${SETTLE:-10}
NET=${NET:-suricata-lab_default}
P="${ENV_TAG}_"
T0=$(date +%s)
mkdir -p results logs

# ayni anda tek kosu: ikinci bir baslatma reddedilir
exec 9>/tmp/ctibench.lock
if ! flock -n 9; then
  echo "HATA: baska bir run_all.sh/bench zaten calisiyor (kontrol: pgrep -af run_all.sh)." >&2
  exit 1
fi
export CTIBENCH_LOCK_HELD=1

for f in suricata-lib/rules/suricata.rules suricata-lib/rules/suricata-c3.rules results/otx_sample_iocs.json results/otx_holdout.json \
         docker-compose.c1.yml docker-compose.c2.yml docker-compose.c3.yml; do
  sudo test -f "$f" || { echo "HATA: gerekli dosya yok: $f" >&2; exit 1; }   # suricata-lib root'a ait olabilir
done

{ echo "env=$ENV_TAG"; date -u +%FT%TZ; uname -r; lscpu | grep -E 'Model name|^CPU\(s\)'; free -h | sed -n 2p; docker --version; } > "results/${ENV_TAG}_env.txt" 2>&1
cat "results/${ENV_TAG}_env.txt"

wait_engine() {
  local i=0
  until docker logs suricata 2>&1 | grep -q "Engine started"; do
    sleep 0.5; i=$((i+1)); [ $i -ge 240 ] && { echo "HATA: Suricata baslamadi" >&2; exit 1; }
  done
}
wait_app() {
  local i=0
  until docker run --rm --network "$NET" python:3-slim python -c "import urllib.request; urllib.request.urlopen('http://juice-shop:3000/', timeout=3)" >/dev/null 2>&1; do
    sleep 1; i=$((i+1)); [ $i -ge 120 ] && { echo "HATA: Juice Shop hazir degil" >&2; exit 1; }
  done
}
start_cfg() {
  echo "=== konfigurasyon $1 baslatiliyor"
  docker compose -f "docker-compose.$1.yml" down >/dev/null 2>&1
  sudo truncate -s 0 logs/eve.json logs/fast.log logs/stats.log 2>/dev/null
  docker compose -f "docker-compose.$1.yml" up -d >/dev/null 2>&1
  wait_engine; wait_app; sleep "$SETTLE"
}
run_one() {   # $1=script  $2=kosu adi
  echo "--- $2 ($1)"
  sudo truncate -s 0 logs/eve.json logs/fast.log 2>/dev/null
  docker run --rm --user "$(id -u):$(id -g)" --network "$NET" -e BENIGN_N="${BENIGN_N:-300}" \
    -v "$PWD/scripts:/s:ro" -v "$PWD/results:/results" python:3-slim python "/s/$1" "$2" /results >/dev/null
  sleep "$SETTLE"
  grep '"event_type":"alert"' logs/eve.json > "results/${2}_alerts.json"
  cp logs/eve.json "results/${2}_eve.json"
  python3 scripts/analyze.py "$2" > "results/${2}_analysis.txt"
  sed -n '1p;4,5p' "results/${2}_analysis.txt"
}

echo "--- imajlar cekiliyor (yukleme suresi olcumunu etkilemesin)"
docker pull -q python:3-slim >/dev/null 2>&1
docker compose -f docker-compose.c1.yml pull -q >/dev/null 2>&1

if [ -z "$SKIP_DETECT" ]; then
  start_cfg c1; run_one gen.py "${P}c1r1"; run_one gen_benign.py "${P}c1_benign"
  start_cfg c2; run_one gen.py "${P}c2r1"; run_one gen_cti.py "${P}c2_cti"; run_one gen_benign.py "${P}c2_benign"
  start_cfg c3; run_one gen.py "${P}c3r1"; run_one gen_cti.py "${P}c3_cti"; run_one gen_cti_holdout.py "${P}c3_hold"; run_one gen_benign.py "${P}c3_benign"
  docker compose -f docker-compose.c3.yml down >/dev/null 2>&1
fi

if [ -z "$SKIP_BENCH" ]; then
  if [ -z "$LOAD_RPS" ]; then
    echo "--- kapasite sondasi (Juice Shop tek basina)"
    bash scripts/capacity_probe.sh | tee "results/${ENV_TAG}_capacity.txt"
    LOAD_RPS=$(sed -n 's/.*LOAD_RPS = \([0-9]*\).*/\1/p' "results/${ENV_TAG}_capacity.txt" | tail -n 1)
    LOAD_RPS=${LOAD_RPS:-25}
    [ "$LOAD_RPS" -gt 50 ] && LOAD_RPS=50
    [ "$LOAD_RPS" -lt 5 ] && LOAD_RPS=5
  fi
  export LOAD_RPS
  echo "kullanilacak LOAD_RPS=$LOAD_RPS"
  ENV_TAG="$ENV_TAG" bash scripts/bench_cost_v2.sh
fi

tar czf "$HOME/${ENV_TAG}_results.tgz" results/*"${ENV_TAG}"* 2>/dev/null
echo "BITTI: $(( $(date +%s) - T0 )) sn. Sonuc paketi: $HOME/${ENV_TAG}_results.tgz"
