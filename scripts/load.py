#!/usr/bin/env python3
# Sabit hizli, iyi huylu (benign) yuk uretici. Cikti: tek satir JSON (hiz + gecikme).
import os, time, json, threading, urllib.request, urllib.error

BASE = os.environ.get("BASE", "http://juice-shop:3000")
SECS = float(os.environ.get("LOAD_SECS", "60"))
RPS = float(os.environ.get("LOAD_RPS", "50"))
WORKERS = int(os.environ.get("LOAD_WORKERS", "64"))
PATHS = ["/", "/rest/products/search?q=apple", "/api/Products",
         "/rest/products/search?q=juice", "/rest/admin/application-version",
         "/rest/products/1/reviews"]

lock = threading.Lock()
stats = {"sent": 0, "ok": 0, "errors": 0}
lats = []
interval = WORKERS / RPS
t_end = time.time() + SECS


def worker(idx):
    nxt = time.time() + idx * interval / WORKERS
    i = idx
    while time.time() < t_end:
        d = min(nxt, t_end) - time.time()
        if d > 0:
            time.sleep(d)
        if time.time() >= t_end:
            break
        path = PATHS[i % len(PATHS)]
        i += 1
        ok = True
        t1 = time.time()
        try:
            req = urllib.request.Request(BASE + path, headers={"User-Agent": "cti-bench-load/1.0"})
            with urllib.request.urlopen(req, timeout=10) as r:
                r.read()
        except urllib.error.HTTPError:
            pass          # sunucu cevap verdi (4xx/5xx de olsa)
        except Exception:
            ok = False
        lat = time.time() - t1
        with lock:
            stats["sent"] += 1
            stats["ok" if ok else "errors"] += 1
            lats.append(lat)
        nxt += interval
        if nxt < time.time():
            nxt = time.time()


def pct(sorted_list, p):
    if not sorted_list:
        return 0.0
    return sorted_list[min(len(sorted_list) - 1, int(round(p * (len(sorted_list) - 1))))]


ths = [threading.Thread(target=worker, args=(k,)) for k in range(WORKERS)]
t0 = time.time()
for t in ths:
    t.start()
for t in ths:
    t.join()
dur = time.time() - t0
lats.sort()
print(json.dumps({"sent": stats["sent"], "ok": stats["ok"], "errors": stats["errors"],
                  "secs": round(dur, 1), "rps": round(stats["sent"] / SECS, 1), "workers": WORKERS,
                  "lat_avg_ms": round(1000 * sum(lats) / len(lats), 1) if lats else 0,
                  "lat_p50_ms": round(1000 * pct(lats, 0.5), 1),
                  "lat_p95_ms": round(1000 * pct(lats, 0.95), 1)}))
