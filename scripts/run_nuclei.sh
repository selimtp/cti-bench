#!/usr/bin/env bash
# Run each selected single-request CVE template once, through tagproxy, with its own label.
# usage: run_nuclei.sh <run> <target_base e.g. http://10.10.0.10> <selected.csv> <templates_root> <out_dir>
set -euo pipefail
RUN=$1; TARGET=$2; SEL=$3; ROOT=$4; OUT=$5
PROXY=${PROXY:-http://127.0.0.1:8888}; PAR=${PAR:-8}
UA="Mozilla/5.0 (X11; Linux x86_64) cti-bench"
mkdir -p "$OUT"
python3 - "$RUN" "$SEL" "$OUT/${RUN}_truth.csv" <<'PY'
import csv, sys
run, sel, out = sys.argv[1:4]
with open(out, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["tid", "label", "category", "cve", "year", "severity", "path"])
    for r in csv.DictReader(open(sel)):
        w.writerow([f"{run}-{r['template_id']}", "attack", "cve", r["cve"], r["year"], r["severity"], r["path"]])
PY
tail -n +2 "$SEL" | cut -d, -f1,5 | \
  xargs -P "$PAR" -L 1 bash -c 'IFS=, read -r id path <<< "$0"; \
    nuclei -t "'"$ROOT"'/$path" -u "'"$TARGET"'" -proxy "'"$PROXY"'" \
      -H "X-Tid: '"$RUN"'-$id" -H "User-Agent: '"$UA"'" \
      -duc -ni -silent -nc -timeout 8 -retries 0 -nmhe -disable-clustering >/dev/null 2>&1 || true'
echo "nuclei done: $(tail -n +2 "$SEL" | wc -l) templates"
