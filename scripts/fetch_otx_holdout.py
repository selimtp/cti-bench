#!/usr/bin/env python3
# OTX'te listelenen ama sensore YUKLENMEYEN domainleri toplar (held-out kontrol).
# fetch_otx.py ile ayni pulse toplama mantigini kullanir. Kurallara girmis domainleri ve onlari
# alt-dize olarak iceren domainleri eler (http.host content eslesmesi alt-dize eslesmesidir).
import os, sys, json, re, time, urllib.request

key = os.environ.get("OTX_API_KEY", "").strip()
if not key:
    sys.exit("HATA: OTX_API_KEY tanimli degil (export OTX_API_KEY=...)")
headers = {"X-OTX-API-KEY": key, "User-Agent": "CTI-Bench/1.0"}


def fetch_json(url):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())


loaded = set()
for line in open("rules/otx.rules"):
    m = re.search(r'http\.host; content:"([^"]+)"', line)
    if m:
        loaded.add(m.group(1).lower())
print("kurallarda yuklu domain:", len(loaded))
if not loaded:
    sys.exit("HATA: rules/otx.rules icinde domain kurali bulunamadi (suricata-lab dizininden mi calistiriyorsun?)")

pulses = []
try:
    pulses = fetch_json("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=30").get("results", [])
except Exception as e:
    print("Subscribed sorgusu uyarisi:", e)
if len(pulses) < 5:
    print("Abone olunan pulse az, genel zararli pulse havuzu sorgulaniyor...")
    data = fetch_json("https://otx.alienvault.com/api/v1/search/pulses?q=malware&sort=-modified&limit=40")
    for p in data.get("results", [])[:25]:
        pid = p.get("id")
        if pid:
            try:
                pulses.append(fetch_json(f"https://otx.alienvault.com/api/v1/pulses/{pid}"))
            except Exception:
                pass
print("islenen pulse:", len(pulses))

dom_re = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
cands, seen = [], set()
for p in pulses:
    for ind in p.get("indicators", []):
        v = (ind.get("indicator") or "").strip().lower()
        if ind.get("type") not in ("domain", "hostname") or not dom_re.match(v) or v in seen:
            continue
        seen.add(v)
        if any(l in v for l in loaded):
            continue
        cands.append(v)

os.makedirs("results", exist_ok=True)
out = {"fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
       "pulses_processed": len(pulses), "candidate_pool": len(cands), "domains": cands[:20]}
json.dump(out, open("results/otx_holdout.json", "w"), indent=2)
print("held-out domain sayisi:", len(out["domains"]), "(aday havuzu:", len(cands), ")")
if len(out["domains"]) < 20:
    print("UYARI: 20'den az held-out domain bulundu.")
