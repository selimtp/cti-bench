#!/bin/bash
# CTI-Bench: Windows <-> WSL esitleme
#   bash sync.sh in      Windows -> WSL  (kod/konfigurasyon: scripts, rules, compose dosyalari, .env)
#   bash sync.sh out     WSL -> Windows  (sonuclar: results/)
#   bash sync.sh status  iki taraf arasindaki kod/konfigurasyon farklari
# Dokunmaz: logs/, suricata-lib/ (ET kural snapshot'i), results/ ("in" modunda)
WIN=${WIN:-/mnt/c/Users/Selim/Desktop/Projects/suricata/suricata-lab}
WSL=${WSL:-$HOME/suricata-lab}

case "$1" in
  in)
    [ -d "$WIN/scripts" ] || { echo "HATA: Windows klasoru bulunamadi: $WIN" >&2; exit 1; }
    mkdir -p "$WSL/scripts" "$WSL/rules" "$WSL/logs" "$WSL/results"
    if [ -n "$(ls -A "$WSL/scripts" 2>/dev/null)" ]; then
      BK="$WSL/scripts.bak-$(date +%Y%m%d-%H%M%S)"
      cp -a "$WSL/scripts" "$BK" && echo "yedek alindi: $BK"
    fi
    find "$WIN/scripts" -maxdepth 1 -type f -exec cp -f {} "$WSL/scripts/" \;
    find "$WIN/rules" -maxdepth 1 -type f -exec cp -f {} "$WSL/rules/" \;
    cp -f "$WIN"/docker-compose*.yml "$WSL/"
    [ -f "$WIN/.env" ] && cp -f "$WIN/.env" "$WSL/.env"
    # Windows satir sonlarini (CRLF) temizle
    find "$WSL/scripts" "$WSL/rules" -maxdepth 1 -type f -exec sed -i 's/\r$//' {} \;
    sed -i 's/\r$//' "$WSL"/docker-compose*.yml
    [ -f "$WSL/.env" ] && sed -i 's/\r$//' "$WSL/.env"
    echo "tamam: Windows -> WSL ($WSL)"
    ;;
  out)
    [ -d "$WSL/results" ] || { echo "HATA: WSL results klasoru yok: $WSL/results" >&2; exit 1; }
    mkdir -p "$WIN/results"
    cp -ru "$WSL/results/." "$WIN/results/"
    echo "tamam: WSL results -> Windows ($WIN/results)"
    ;;
  status)
    echo "--- scripts";  diff -rq "$WIN/scripts" "$WSL/scripts"
    echo "--- rules";    diff -rq "$WIN/rules" "$WSL/rules"
    for f in "$WIN"/docker-compose*.yml "$WIN/.env"; do
      b=$(basename "$f"); cmp -s "$f" "$WSL/$b" || echo "farkli/eksik: $b"
    done
    echo "(bos cikti = esit)"
    ;;
  *)
    echo "Kullanim: bash sync.sh in | out | status"; exit 1
    ;;
esac
