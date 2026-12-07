#!/usr/bin/env python3
# Held-out CTI testi: OTX'te listelenen ama kurallara YUKLENMEMIS domainler Host basliginda gonderilir.
# Sadece yerel Juice Shop'a istek gider; gercek zararli sunuculara baglanti kurulmaz.
import sys, os, csv, json, time, random, datetime
import urllib.request, urllib.error

BASE = os.environ.get("BASE", "http://juice-shop:3000")
run = sys.argv[1] if len(sys.argv) > 1 else "cti_holdout"
out_dir = sys.argv[2] if len(sys.argv) > 2 else "/results"

MAL_DOMAINS = json.load(open(os.path.join(out_dir, "otx_holdout.json")))["domains"][:20]

BEN_DOMAINS = [
    "juice-shop", "localhost", "example.com", "google.com", "github.com",
    "wikipedia.org", "owasp.org", "suricata.io", "docker.com", "python.org",
    "ubuntu.com", "debian.org", "mozilla.org", "apache.org", "nginx.org",
    "cloudflare.com", "ietf.org", "w3.org", "ieee.org", "mit.edu"
]


def send(tid, host):
    path = f"/rest/products/search?q=test&tid={tid}"
    headers = {"User-Agent": "cti-bench/1.0", "Host": host}
    req = urllib.request.Request(BASE + path, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, path
    except urllib.error.HTTPError as e:
        return e.code, path
    except Exception as e:
        return "ERR:" + type(e).__name__, path


items = []
for i, d in enumerate(MAL_DOMAINS, 1):
    items.append((f"{run}-att-{i:03d}", "attack", "otx_domain_holdout", d))
for i, d in enumerate(BEN_DOMAINS, 1):
    items.append((f"{run}-ben-{i:03d}", "benign", "benign_domain", d))
random.Random(42).shuffle(items)

with open(os.path.join(out_dir, f"{run}_truth.csv"), "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["tid", "label", "category", "method", "path", "status", "sent_at"])
    for tid, label, cat, host in items:
        sent = datetime.datetime.now(datetime.timezone.utc).isoformat()
        status, path = send(tid, host)
        w.writerow([tid, label, cat, "GET", f"{host}{path}", status, sent])
        time.sleep(0.1)
print(len(items), "CTI held-out requests sent")
