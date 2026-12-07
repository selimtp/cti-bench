#!/usr/bin/env python3
"""Send the labeled payload attacks + N benign requests through tagproxy.

usage: gen_live.py <run> <target_base> <attack_set.csv> <out_dir>
env: PROXY (http://127.0.0.1:8888), BENIGN_N (5000), WORKERS (8), RPS (40)
Each request carries X-Tid and tid=... in the URL. Writes <run>_truth.csv.
"""
import csv, json, os, random, sys, threading, time, urllib.parse, urllib.request, urllib.error
run, BASE, ASET, OUT = sys.argv[1:5]
for _k in ("no_proxy", "NO_PROXY", "http_proxy", "HTTP_PROXY"):
    os.environ.pop(_k, None)   # always use our own proxy, also for internal addresses
PROXY = os.environ.get("PROXY", "http://127.0.0.1:8888")
N = int(os.environ.get("BENIGN_N", "5000")); W = int(os.environ.get("WORKERS", "8"))
RPS = float(os.environ.get("RPS", "40"))
UA = "Mozilla/5.0 (X11; Linux x86_64) cti-bench"
rnd = random.Random(43)

WORDS = ("apple banana orange lemon lime grape melon mango pear peach cherry berry strawberry blueberry raspberry "
         "kiwi pineapple coconut papaya fig plum apricot pomegranate carrot beetroot ginger turmeric spinach kale "
         "celery cucumber tomato juice smoothie punch nectar cider lemonade green red sweet sour fresh organic "
         "vitamin detox energy protein gift card sticker mug shirt hoodie cap bag poster coffee tea water sugar "
         "salt honey mint basil pepper vanilla cinnamon bottle pack box bundle discount sale new best cheap large "
         "small cold hot tropical citrus summer winter breakfast lunch dinner snack healthy vegan gluten free "
         "family kids office party holiday birthday wedding christmas easter delivery order price review recipe "
         "taste flavor mix blend pure natural").split()
SPECIAL = ["O'Brien", "D'Angelo", "McDonald", "Smith & Sons", "Jean-Luc", "Zoe", "Muller", "Seker", "Cicek", "Izmir",
           "100% juice", "2 for 1", "fish & chips", "rock'n'roll", "50% off", "what's new", "buy 1 get 1", "a+b",
           "size: large", "vitamin C (500mg)", "select your favorite", "union jack", "i <3 juice", "1=1 is true",
           "drop shipping", "script writing course", "../ parent page", "cat food"]
PAGES = ["/", "/api/Quantitys", "/rest/admin/application-version", "/ftp", "/rest/user/whoami",
         "/rest/products/search?q=", "/assets/public/favicon_js.ico", "/api/Challenges", "/rest/languages",
         "/api/SecurityQuestions", "/rest/memories", "/assets/i18n/en.json"]

def benign():
    r = rnd.random()
    if r < 0.60:
        q = rnd.choice(SPECIAL) if rnd.random() < 0.15 else " ".join(rnd.sample(WORDS, rnd.choice([1, 1, 2, 3])))
        return "benign_search", "GET", "/rest/products/search?q=" + urllib.parse.quote(q, safe=""), ""
    if r < 0.75:
        return "benign_reviews", "GET", f"/rest/products/{rnd.randint(1, 40)}/reviews", ""
    if r < 0.85:
        return "benign_product", "GET", f"/api/Products/{rnd.randint(1, 40)}", ""
    if r < 0.95:
        return "benign_page", "GET", rnd.choice(PAGES), ""
    pw = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(10))
    return "benign_login", "POST", "/rest/user/login", json.dumps({"email": f"user{rnd.randint(1, 9999)}@example.com", "password": pw})

items = []
for i, r in enumerate(csv.DictReader(open(ASET)), 1):
    items.append([f"{run}-att-{i:04d}", "attack", r["category"], r["method"], r["path"], r["body"]])
for i in range(1, N + 1):
    c, m, p, b = benign(); items.append([f"{run}-ben-{i:05d}", "benign", c, m, p, b])
random.Random(42).shuffle(items)

opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": PROXY}))
lock = threading.Lock(); idx = [0]; results = {}
t_start = time.time()

def send(it):
    tid, label, cat, method, path, body = it
    sep = "&" if "?" in path else "?"
    h = {"User-Agent": UA, "X-Tid": tid}
    data = None
    if body:
        data = body.encode(); h["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{BASE}{path}{sep}tid={tid}", data=data, method=method, headers=h)
    try:
        with opener.open(req, timeout=20) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return "ERR:" + type(e).__name__

def worker():
    while True:
        with lock:
            k = idx[0]; idx[0] += 1
        if k >= len(items):
            return
        due = t_start + k / RPS
        d = due - time.time()
        if d > 0:
            time.sleep(d)
        results[items[k][0]] = send(items[k])

ts = [threading.Thread(target=worker) for _ in range(W)]
[t.start() for t in ts]; [t.join() for t in ts]
os.makedirs(OUT, exist_ok=True)
with open(os.path.join(OUT, f"{run}_truth.csv"), "w", newline="") as f:
    w = csv.writer(f); w.writerow(["tid", "label", "category", "method", "path", "status"])
    for it in items:
        w.writerow([it[0], it[1], it[2], it[3], it[4][:300], results.get(it[0])])
err = sum(1 for v in results.values() if str(v).startswith("ERR"))
print(f"{len(items)} requests in {time.time() - t_start:.0f}s, errors={err}")
