#!/usr/bin/env python3
"""Approximate an older ET Open ruleset from today's file.

Keeps every enabled rule whose metadata created_at is on or before CUTOFF
(YYYY-MM-DD).  Rules without created_at are kept (assumed old).  Disabled
(commented) rules are copied unchanged.  Approximation: rules deleted from ET
before today are missing, and rules changed after CUTOFF have today's content.

usage: ruleset_snapshot.py <in.rules> <out.rules> <CUTOFF>
"""
import re, sys, json, collections
src, dst, cutoff = sys.argv[1], sys.argv[2], sys.argv[3].replace("-", "_")
rx = re.compile(r"created_at (\d{4}_\d{2}_\d{2})")
kept = dropped = nodate = 0
by_year = collections.Counter()
with open(src, encoding="utf-8", errors="replace") as f, open(dst, "w", encoding="utf-8") as o:
    for line in f:
        s = line.lstrip()
        if not (s.startswith("alert") or s.startswith("drop") or s.startswith("pass")):
            o.write(line); continue
        m = rx.search(line)
        if not m:
            nodate += 1; kept += 1; o.write(line); continue
        by_year[m.group(1)[:4]] += 1
        if m.group(1) <= cutoff:
            kept += 1; o.write(line)
        else:
            dropped += 1
print(json.dumps({"cutoff": sys.argv[3], "kept": kept, "dropped": dropped, "kept_without_date": nodate}))
