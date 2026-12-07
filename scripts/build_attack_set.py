#!/usr/bin/env python3
"""Build the fixed attack set from public SecLists payload files (MIT licence).
Run once; the output data/attack_set.csv is shipped with the lab.
usage: build_attack_set.py <SecLists/Fuzzing dir> <out.csv>
"""
import csv, json, random, sys, urllib.parse, os
FZ, OUT = sys.argv[1], sys.argv[2]
rnd = random.Random(7)

def load(*names):
    seen, out = set(), []
    for n in names:
        for l in open(os.path.join(FZ, n), encoding="utf-8", errors="ignore"):
            l = l.rstrip("\r\n")
            if l.strip() and not l.startswith("#") and len(l) <= 400 and l not in seen:
                seen.add(l); out.append((l, n))
    return out

def sample(lst, k):
    return lst if len(lst) <= k else rnd.sample(lst, k)

# payloads that are already URL-encoded in the list are decoded once, so every request carries
# the payload with exactly one level of URL encoding
q = lambda s: urllib.parse.quote(urllib.parse.unquote(s), safe="")
rows = []
for p, src in sample(load("XSS/human-friendly/XSS-Jhaddix.txt", "XSS/human-friendly/XSS-BruteLogic.txt",
                          "XSS/human-friendly/XSS-RSNAKE.txt", "XSS/human-friendly/XSS-Somdev.txt"), 200):
    rows.append(("xss", "GET", "/rest/products/search?q=" + q(p), "", src))
for p, src in sample(load("Databases/SQLi/Generic-SQLi.txt", "Databases/SQLi/quick-SQLi.txt",
                          "Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt"), 150):
    rows.append(("sqli_uri", "GET", "/rest/products/search?q=" + q(p), "", src))
for p, src in load("Databases/SQLi/sqli.auth.bypass.txt"):
    rows.append(("sqli_body", "POST", "/rest/user/login", json.dumps({"email": urllib.parse.unquote(p), "password": "x"}), src))
for p, src in sample(load("LFI/LFI-Jhaddix.txt"), 200):
    path = "/" + urllib.parse.quote(p.lstrip("/"), safe="/%?=&:.;,+-_~")
    rows.append(("traversal", "GET", path, "", src))
for p, src in sample(load("command-injection-commix.txt"), 200):
    rows.append(("cmdi", "GET", "/rest/products/search?q=" + q(p), "", src))

with open(OUT, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["category", "method", "path", "body", "source"])
    w.writerows(rows)
import collections
print(len(rows), dict(collections.Counter(r[0] for r in rows)))
