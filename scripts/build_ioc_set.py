#!/usr/bin/env python3
"""Independent indicator test set (run on the generator VM, it has internet through NAT).
Malicious hosts : URLhaus recent URLs (abuse.ch, CC0) - an independent source, not used for any rule.
Benign hosts    : Tranco top list (popular, legitimate domains).
Also writes a pure set-overlap summary: how many URLhaus hosts are in the old/new OTX indicator sets.
usage: build_ioc_set.py <otx_old.rules> <otx_full.json> <out.csv> <overlap.json> [N_MAL=1000] [N_BEN=1000]
"""
import csv, io, json, random, re, sys, urllib.request, zipfile, collections, datetime as dt
old_rules, new_json, out_csv, out_ov = sys.argv[1:5]
NM = int(sys.argv[5]) if len(sys.argv) > 5 else 1000; NB = int(sys.argv[6]) if len(sys.argv) > 6 else 1000
CUT = "2026-11-16"          # day the old OTX rules were fetched
rnd = random.Random(11)
UA = {"User-Agent": "CTI-Bench/2.0"}
def fetch(u): return urllib.request.urlopen(urllib.request.Request(u, headers=UA), timeout=120).read()
old_dom = set(re.findall(r'http\.host; content:"([^"]+)"', open(old_rules).read()))
old_ip = set(re.findall(r'alert ip any any -> (\S+) any', open(old_rules).read()))
N = json.load(open(new_json)); new_dom = set(N["domain_first_seen"]); new_ip = set(N["ipv4_first_seen"])
def covered(h, s):
    parts = h.split(".")
    return any(".".join(parts[i:]) in s for i in range(len(parts) - 1))
# ---- URLhaus
import os
KEY = os.environ.get("URLHAUS_AUTH_KEY", "").strip()   # free key from https://auth.abuse.ch/
src = os.environ.get("URLHAUS_URL") or (f"https://urlhaus-api.abuse.ch/v2/files/exports/{KEY}/recent.csv" if KEY
       else "https://urlhaus.abuse.ch/downloads/csv_recent/")
req = urllib.request.Request(src, headers={**UA, **({"Auth-Key": KEY} if KEY else {})})
blob = urllib.request.urlopen(req, timeout=180).read()
if blob[:2] == b"PK":                                   # some exports come zipped
    zz = zipfile.ZipFile(io.BytesIO(blob)); blob = zz.read(zz.namelist()[0])
raw = blob.decode("utf-8", "ignore")
rows = [r for r in csv.reader(l for l in raw.splitlines() if l and not l.startswith("#"))]
ipre = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
hosts = {}
for r in rows:
    if len(r) < 6: continue
    added, url = r[1][:10], r[2]
    m = re.match(r"^https?://([^/:?#]+)(?::\d+)?(/[^\s]*)?", url, re.I)
    if not m: continue
    h = m.group(1).lower().rstrip("."); path = m.group(2) or "/"
    if h not in hosts or added < hosts[h][0]:
        hosts[h] = (added, path[:300], r[5] if len(r) > 5 else "")
dom_hosts = {h: v for h, v in hosts.items() if not ipre.match(h)}
ip_hosts = {h: v for h, v in hosts.items() if ipre.match(h)}
def ov(hs, kind):
    res = {}
    for per in ("before_cut", "after_cut", "all"):
        sel = [h for h, v in hs.items() if per == "all" or (v[0] < CUT) == (per == "before_cut")]
        if kind == "dom":
            res[per] = {"n": len(sel), "in_old": sum(covered(h, old_dom) for h in sel), "in_new": sum(covered(h, new_dom) for h in sel)}
        else:
            res[per] = {"n": len(sel), "in_old": sum(h in old_ip for h in sel), "in_new": sum(h in new_ip for h in sel)}
    return res
overlap = {"urlhaus_rows": len(rows), "cutoff": CUT, "domains": ov(dom_hosts, "dom"), "ipv4": ov(ip_hosts, "ip"),
           "otx_old": {"domains": len(old_dom), "ipv4": len(old_ip)}, "otx_new": {"domains": len(new_dom), "ipv4": len(new_ip)}}
# ---- Tranco
z = zipfile.ZipFile(io.BytesIO(fetch("https://tranco-list.eu/top-1m.csv.zip")))
tr = [l.split(",")[1].strip() for l in z.read(z.namelist()[0]).decode().splitlines()[:20000] if "," in l]
mal_dom = set(dom_hosts)
ben = [d for d in tr if not covered(d, mal_dom)]   # OTX-listed popular domains are kept: they are real false-alarm risks
overlap["tranco_in_otx_new"] = sum(covered(d, new_dom) for d in tr[:20000])
overlap["tranco_in_otx_old"] = sum(covered(d, old_dom) for d in tr[:20000])
json.dump(overlap, open(out_ov, "w"), indent=1); print(json.dumps(overlap))
# ---- test set: malicious domains (balanced before/after cut) + benign
bef = [h for h, v in dom_hosts.items() if v[0] < CUT]; aft = [h for h, v in dom_hosts.items() if v[0] >= CUT]
pick = rnd.sample(bef, min(len(bef), NM // 2)) + rnd.sample(aft, min(len(aft), NM - min(len(bef), NM // 2)))
with open(out_csv, "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["category", "host", "path", "dateadded", "in_otx_old", "in_otx_new", "threat"])
    for h in pick:
        a, p, th = dom_hosts[h]
        w.writerow(["urlhaus_" + ("before" if a < CUT else "after"), h, p, a, int(covered(h, old_dom)), int(covered(h, new_dom)), th])
    for d in rnd.sample(ben[:5000], min(NB, len(ben[:5000]))):
        w.writerow(["tranco", d, "/", "", int(covered(d, old_dom)), int(covered(d, new_dom)), ""])
print("test set:", collections.Counter(r[0] for r in csv.reader(open(out_csv)) if r[0] != "category"))
