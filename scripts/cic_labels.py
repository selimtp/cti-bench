#!/usr/bin/env python3
"""Build a 5-tuple -> label map from the CIC-IDS2017 labeled flow CSVs.
usage: cic_labels.py <out.json> <csv> [<csv> ...]   (csv files from GeneratedLabelledFlows)
Key: "srcip|sport|dstip|dport|proto" in both directions.  If the same tuple has
several labels, an attack label wins over BENIGN (known label noise, see Engelen et al. 2021).
"""
import csv, json, sys, collections
import os
out, args = sys.argv[1], sys.argv[2:]
# arguments can be csv files or folders (folder names in the zip end with a space,
# so we walk folders here instead of letting the shell split paths)
files = []
for a in args:
    if os.path.isdir(a):
        for root, _, names in os.walk(a):
            for n in sorted(names):
                if n.lower().endswith(".csv") and ("monday" in n.lower() or "thursday" in n.lower()):
                    files.append(os.path.join(root, n))
    else:
        files.append(a)
print("label files:", [os.path.basename(f) for f in files])
lab = {}
cnt = collections.Counter()
for f in files:
    with open(f, encoding="latin-1", newline="") as fh:
        r = csv.reader(fh)
        h = [x.strip() for x in next(r)]
        ix = {k: h.index(k) for k in ("Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Label")}
        for row in r:
            if len(row) < len(h):
                continue
            L = row[ix["Label"]].strip().replace("\x96", "-").replace("–", "-").replace("  ", " ").replace("Â", "")
            if not L:
                continue
            s, sp, d, dp, pr = (row[ix[k]].strip() for k in ("Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol"))
            for key in (f"{s}|{sp}|{d}|{dp}|{pr}", f"{d}|{dp}|{s}|{sp}|{pr}"):
                old = lab.get(key)
                if old is None or (old == "BENIGN" and L != "BENIGN"):
                    lab[key] = L
            cnt[L] += 1
json.dump(lab, open(out, "w"))
print(dict(cnt))
