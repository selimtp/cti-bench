#!/usr/bin/env python3
# Dogal (benign) trafik: N istek, sabit tohum, benzersiz tid. Yalnizca yerel Juice Shop'a gider.
import sys, os, csv, json, time, random, datetime
import urllib.request, urllib.error, urllib.parse

BASE = os.environ.get("BASE", "http://juice-shop:3000")
run = sys.argv[1] if len(sys.argv) > 1 else "benign"
out_dir = sys.argv[2] if len(sys.argv) > 2 else "/results"
N = int(os.environ.get("BENIGN_N", "300"))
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
           "size: large", "vitamin C (500mg)"]
PAGES = ["/", "/api/Quantitys", "/rest/admin/application-version", "/ftp", "/rest/user/whoami",
         "/rest/products/search?q=", "/assets/public/favicon_js.ico"]


def build():
    r = rnd.random()
    if r < 0.60:
        if rnd.random() < 0.15:
            q = rnd.choice(SPECIAL)
        else:
            q = " ".join(rnd.sample(WORDS, rnd.choice([1, 1, 2, 3])))
        return "GET", "/rest/products/search?q=" + urllib.parse.quote(q, safe=""), None, "benign_search"
    if r < 0.75:
        return "GET", f"/rest/products/{rnd.randint(1, 40)}/reviews", None, "benign_reviews"
    if r < 0.85:
        return "GET", f"/api/Products/{rnd.randint(1, 40)}", None, "benign_product"
    if r < 0.95:
        return "GET", rnd.choice(PAGES), None, "benign_page"
    pw = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(10))
    return "POST", "/rest/user/login", {"email": f"user{rnd.randint(1, 9999)}@example.com", "password": pw}, "benign_login"


def send(tid, method, path, body):
    sep = "&" if "?" in path else "?"
    headers = {"User-Agent": "cti-bench/1.0"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(f"{BASE}{path}{sep}tid={tid}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception as e:
        return "ERR:" + type(e).__name__


items = [(f"{run}-ben-{i:03d}",) + build() for i in range(1, N + 1)]
with open(os.path.join(out_dir, f"{run}_truth.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["tid", "label", "category", "method", "path", "status", "sent_at"])
    for tid, method, path, body, cat in items:
        sent = datetime.datetime.now(datetime.timezone.utc).isoformat()
        w.writerow([tid, "benign", cat, method, path, send(tid, method, path, body), sent])
        time.sleep(0.05)
print(len(items), "benign requests sent")
