#!/usr/bin/env bash
# GENERATOR VM: fetch fresh OTX (needs OTX_API_KEY) and build the independent indicator test set.
set -euo pipefail
cd "$(dirname "$0")/.."
B=${BUCKET:-gs://cti-bench-514918-ctibench}; mkdir -p results/v3
[ -s results/v3/otx_full.json ] && [ -s rules/otx_full.rules ] || python3 scripts/fetch_otx_full.py rules/otx_full.rules results/v3/otx_full.json | tee results/v3/otx_full_meta.txt
python3 scripts/build_ioc_set.py rules/otx.rules results/v3/otx_full.json data/ioc_set.csv results/v3/ioc_overlap.json
gcloud storage cp rules/otx_full.rules data/ioc_set.csv results/v3/otx_full.json results/v3/otx_full_meta.txt results/v3/ioc_overlap.json "$B/v3/ioc/"
echo "IOC prepare done"
