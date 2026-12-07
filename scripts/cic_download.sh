#!/usr/bin/env bash
# Download CIC-IDS2017 Monday (benign) + Thursday (web attacks) pcaps and the labeled flows.
# The official UNB server (https://www.unb.ca/cic/datasets/ids-2017.html) only shows its file
# list through JavaScript, so we use the public Hugging Face mirror bencorn/CICIDS2017 and
# record the SHA256 of every file we use.
set -euo pipefail
HF=${HF:-https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main}
DIR=${1:-$HOME/cic}; mkdir -p "$DIR"; cd "$DIR"
for f in csvs/GeneratedLabelledFlows.zip pcaps/Thursday-WorkingHours.pcap pcaps/Monday-WorkingHours.pcap; do
  b=$(basename "$f")
  want=$(curl -sIL "$HF/$f" | grep -i '^content-length' | tail -1 | tr -dc '0-9')
  have=$(stat -c %s "$b" 2>/dev/null || echo 0)
  if [ "$have" != "$want" ]; then
    echo "[$(date +%T)] downloading $b ($want bytes)"
    curl -fL --retry 5 --retry-delay 10 -C - -o "$b" "$HF/$f"
  else
    echo "[$(date +%T)] $b already complete"
  fi
done
sha256sum GeneratedLabelledFlows.zip Thursday-WorkingHours.pcap Monday-WorkingHours.pcap | tee sha256.txt
ls -la
