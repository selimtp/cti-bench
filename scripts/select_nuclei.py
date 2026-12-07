#!/usr/bin/env python3
"""Pick single-request CVE templates (one HTTP request, no flow, no OOB,
no unsafe raw) so that the exploit request is always sent, whatever the
target answers.  usage: select_nuclei.py <nuclei-templates dir> <out.csv>
"""
import csv, glob, os, sys, yaml
root, out = sys.argv[1], sys.argv[2]
rows = []
for f in sorted(glob.glob(os.path.join(root, "http/cves/*/*.yaml"))):
    t = open(f, encoding="utf-8", errors="ignore").read()
    try:
        d = yaml.safe_load(t)
    except Exception:
        continue
    info = d.get("info", {}) or {}
    mr = (info.get("metadata") or {}).get("max-request")
    if mr != 1 or "flow" in d or "interactsh" in t or "unsafe: true" in t or len(d.get("http", []) or []) != 1:
        continue
    cve = ((info.get("classification") or {}).get("cve-id") or d.get("id", ""))
    cve = cve[0] if isinstance(cve, list) else cve
    year = f.split(os.sep)[-2]
    rows.append([d.get("id"), str(cve).upper(), year, info.get("severity", ""), os.path.relpath(f, root)])
with open(out, "w", newline="") as fo:
    w = csv.writer(fo, lineterminator="\n"); w.writerow(["template_id", "cve", "year", "severity", "path"]); w.writerows(rows)
print(len(rows), "templates")
