#!/usr/bin/env bash
# TARGET VM, step 1: start Juice Shop on port 80 and capture all web traffic.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results/v2 capture
sudo docker pull -q bkimminich/juice-shop:latest >/dev/null
sudo docker pull -q jasonish/suricata:8.0.7 >/dev/null
sudo docker rm -f juice >/dev/null 2>&1 || true
sudo docker run -d --name juice -p 80:3000 bkimminich/juice-shop:latest >/dev/null
for i in $(seq 1 60); do curl -fs -o /dev/null http://127.0.0.1/ && break; sleep 2; done
sudo docker image inspect bkimminich/juice-shop:latest --format '{{index .RepoDigests 0}}' > results/v2/juice_shop_image.txt
IF=$(ip route show default | awk '{print $5}' | head -1)
sudo pkill tcpdump 2>/dev/null || true
sudo nohup tcpdump -i "$IF" -s 0 -B 65536 -w capture/live.pcap 'tcp port 80 and not host 127.0.0.1' >capture/tcpdump.log 2>&1 &
sleep 2
echo "Juice Shop up on :80, capturing on $IF -> capture/live.pcap"
