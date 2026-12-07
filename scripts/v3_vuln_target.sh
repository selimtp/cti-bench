#!/usr/bin/env bash
# TARGET VM: start really vulnerable apps (vulhub) behind an HAProxy on port 80.
# HAProxy routes by Host header: <name>.lab -> that app, anything else -> Juice Shop.
# usage: v3_vuln_target.sh up | down
set -uo pipefail
cd "$(dirname "$0")/.."
A=data/vuln_apps.csv
if [ "${1:-up}" = down ]; then
  sudo docker rm -f vnginx vproxy $(tail -n +2 $A | cut -d, -f1 | sed 's/^/v_/') >/dev/null 2>&1
  sudo docker rm -f juice >/dev/null 2>&1
  sudo docker run -d --name juice -p 80:3000 bkimminich/juice-shop:latest >/dev/null
  echo "vulnerable apps removed, Juice Shop back on :80"; exit 0
fi
sudo docker rm -f juice >/dev/null 2>&1
sudo docker run -d --name juice -p 127.0.0.1:18000:3000 bkimminich/juice-shop:latest >/dev/null
# HAProxy (not nginx): nginx answers 400 to raw "/../" paths (e.g. aiohttp CVE-2024-23334) before they reach the app;
# HAProxy forwards the request line unchanged.
CONF=capture/vproxy.cfg; mkdir -p capture; rm -f capture/vuln_ports.txt capture/vproxy.be
{ echo "global"; echo "  maxconn 4096"
  echo "defaults"; echo "  mode http"; echo "  option accept-invalid-http-request"
  echo "  timeout connect 5s"; echo "  timeout client 60s"; echo "  timeout server 60s"
  echo "frontend web"; echo "  bind :80"; echo "  default_backend b_juice"; } > $CONF
echo "backend b_juice"$'\n'"  server s 127.0.0.1:18000" > capture/vproxy.be
i=1
tail -n +2 $A | while IFS=, read -r name cve image cport extra; do
  port=$((18000 + i)); i=$((i + 1))
  cmd=""; args=""
  case "$extra" in CMD:*) cmd=${extra#CMD:};; *) args=$extra;; esac
  echo "[$(date +%T)] $name ($cve) $image -> 127.0.0.1:$port"
  sudo docker rm -f "v_$name" >/dev/null 2>&1
  sudo docker run -d --name "v_$name" $args -p 127.0.0.1:$port:$cport "$image" $cmd >/dev/null || echo "   FAILED to start $name"
  echo "  use_backend b_$name if { req.hdr(host),field(1,:) -i $name.lab }" >> $CONF
  echo "backend b_$name"$'\n'"  server s 127.0.0.1:$port" >> capture/vproxy.be
  echo "$name,$port" >> capture/vuln_ports.txt
done
cat capture/vproxy.be >> $CONF
sudo docker rm -f vnginx vproxy >/dev/null 2>&1
sudo docker run -d --name vproxy --user root --network host -v "$PWD/$CONF":/usr/local/etc/haproxy/haproxy.cfg:ro haproxy:2.8-alpine >/dev/null
echo "waiting for apps (max 8 min)..."
for t in $(seq 1 48); do
  ok=0; tot=0
  i=1; while IFS=, read -r name cve image cport extra; do
    tot=$((tot+1)); code=$(curl -s -o /dev/null -m 5 -w '%{http_code}' -H "Host: $name.lab" http://127.0.0.1/)
    [ "$code" != 000 ] && [ "$code" != 502 ] && [ "$code" != 503 ] && [ "$code" != 504 ] && ok=$((ok+1))
  done < <(tail -n +2 $A)
  echo "  $ok/$tot apps answer"; [ $ok = $tot ] && break; sleep 10
done
tail -n +2 $A | while IFS=, read -r name rest; do printf "%-9s %s\n" $name "$(curl -s -o /dev/null -m 5 -w '%{http_code}' -H "Host: $name.lab" http://127.0.0.1/)"; done
