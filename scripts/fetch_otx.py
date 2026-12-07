#!/usr/bin/env python3
import os, sys, json, time, re, urllib.request

api_key = os.environ.get("OTX_API_KEY", "").strip()
if not api_key:
    print("HATA: OTX_API_KEY tanimli degil! Once 'export OTX_API_KEY=...' calistirin.")
    sys.exit(1)

headers = {"X-OTX-API-KEY": api_key, "User-Agent": "CTI-Bench/1.0"}
t0 = time.time()

def fetch_json(url):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode())

print("OTX API'den tehdit gostergeleri cekiliyor...")
pulses = []
try:
    data = fetch_json("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=30")
    pulses = data.get("results", [])
except Exception as e:
    print("Subscribed sorgusu uyarisi:", e)

if len(pulses) < 5:
    print("Abone olunan pulse az, OTX genel zararli pulse havuzu sorgulaniyor...")
    data = fetch_json("https://otx.alienvault.com/api/v1/search/pulses?q=malware&sort=-modified&limit=40")
    for p in data.get("results", [])[:25]:
        pid = p.get("id")
        if pid:
            try:
                pulses.append(fetch_json(f"https://otx.alienvault.com/api/v1/pulses/{pid}"))
            except Exception:
                pass

domains, ipv4s = [], []
seen = set()
dom_re = re.compile(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
ip_re = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")

for p in pulses:
    for ind in p.get("indicators", []):
        itype = ind.get("type")
        val = (ind.get("indicator") or "").strip().lower()
        if not val or val in seen:
            continue
        if itype in ("domain", "hostname") and dom_re.match(val) and len(domains) < 300:
            seen.add(val)
            domains.append(val)
        elif itype == "IPv4" and ip_re.match(val) and len(ipv4s) < 200:
            seen.add(val)
            ipv4s.append(val)

os.makedirs("rules", exist_ok=True)
os.makedirs("results", exist_ok=True)

sid = 9100001
rules = []
for d in domains:
    rules.append(f'alert http any any -> any any (msg:"C3 OTX Malicious Domain {d}"; flow:established,to_server; http.host; content:"{d}"; sid:{sid}; rev:1;)')
    sid += 1
for ip in ipv4s:
    rules.append(f'alert ip any any -> {ip} any (msg:"C3 OTX Malicious IP {ip}"; sid:{sid}; rev:1;)')
    sid += 1

with open("rules/otx.rules", "w") as f:
    f.write("\n".join(rules) + "\n")

elapsed_ms = int((time.time() - t0) * 1000)
meta = {
    "pulses_processed": len(pulses),
    "domain_rules": len(domains),
    "ip_rules": len(ipv4s),
    "total_otx_rules": len(rules),
    "fetch_and_convert_ms": elapsed_ms,
    "sample_domains": domains[:20],
    "sample_ips": ipv4s[:10]
}
with open("results/otx_sample_iocs.json", "w") as f:
    json.dump(meta, f, indent=2)

print(f"Tamamlandi! Toplam {len(rules)} OTX kurali ({len(domains)} domain, {len(ipv4s)} IP) rules/otx.rules dosyasina yazildi.")
print(f"OTX Guncelleme ve Donusturme Suresi: {elapsed_ms} ms")
