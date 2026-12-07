#!/usr/bin/env python3
"""Send one HTTP GET per indicator test host to the target, with Host: <host>, through tagproxy.
usage: gen_ioc.py <run> <target_base> <ioc_set.csv> <out_dir>   (env PROXY, RPS)
"""
import csv, os, sys, threading, time, urllib.request, urllib.error
run, BASE, SET, OUT = sys.argv[1:5]
for k in ("no_proxy", "NO_PROXY", "http_proxy", "HTTP_PROXY"): os.environ.pop(k, None)
PROXY = os.environ.get("PROXY", "http://127.0.0.1:8888"); RPS = float(os.environ.get("RPS", "40"))
op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": PROXY}))
items = []
for i, r in enumerate(csv.DictReader(open(SET)), 1):
    items.append({"tid": f"{run}-{i:05d}", "label": "benign" if r["category"] == "tranco" else "attack", **r})
res = {}; lock = threading.Lock(); idx = [0]; t0 = time.time()
def send(it):
    sep = "&" if "?" in it["path"] else "?"
    req = urllib.request.Request(f"{BASE}{it['path']}{sep}tid={it['tid']}",
          headers={"Host": it["host"], "X-Tid": it["tid"], "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) cti-bench"})
    try:
        with op.open(req, timeout=20) as r: return r.status
    except urllib.error.HTTPError as e: return e.code
    except Exception as e: return "ERR:" + type(e).__name__
def worker():
    while True:
        with lock: k = idx[0]; idx[0] += 1
        if k >= len(items): return
        d = t0 + k / RPS - time.time()
        if d > 0: time.sleep(d)
        res[items[k]["tid"]] = send(items[k])
ts = [threading.Thread(target=worker) for _ in range(8)]; [t.start() for t in ts]; [t.join() for t in ts]
os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, f"{run}_truth.csv"), "w", newline="") as f:
    cols = ["tid", "label", "category", "host", "path", "dateadded", "in_otx_old", "in_otx_new", "threat"]
    w = csv.writer(f, lineterminator="\n"); w.writerow(cols + ["status"])
    for it in items: w.writerow([it.get(c, "") for c in cols] + [res.get(it["tid"])])
print(f"{len(items)} indicator requests, errors={sum(str(v).startswith('ERR') for v in res.values())}")
