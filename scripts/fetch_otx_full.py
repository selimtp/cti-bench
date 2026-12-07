#!/usr/bin/env python3
"""Fetch ALL indicators of the subscribed OTX pulses (no 300/200 cap) and convert them to rules.
usage: OTX_API_KEY=... fetch_otx_full.py <out_rules> <out_json>
Domains/hostnames -> http.host rule (exact domain or subdomain); IPv4 -> ip rule.
Writes timing (fetch + convert) into the json.
"""
import json, os, re, sys, time, urllib.request
key = os.environ.get("OTX_API_KEY", "").strip()
if not key: sys.exit("OTX_API_KEY missing")
out_rules, out_json = sys.argv[1:3]
H = {"X-OTX-API-KEY": key, "User-Agent": "CTI-Bench/2.0"}
def get(u):
    for i in range(4):
        try:
            with urllib.request.urlopen(urllib.request.Request(u, headers=H), timeout=60) as r:
                return json.loads(r.read().decode())
        except Exception as e:
            err = e; time.sleep(5 * (i + 1))
    raise err
t0 = time.time()
pulses, page = [], 1
url = "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=50&page=1"
while url and page <= int(os.environ.get("MAX_PAGES", "60")):
    d = get(url); pulses += d.get("results", []); url = d.get("next"); page += 1
t_fetch = time.time() - t0
dom_re = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,}$"); ip_re = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
doms, ips = {}, {}
for p in pulses:
    for ind in p.get("indicators", []):
        t = ind.get("type"); v = (ind.get("indicator") or "").strip().lower().rstrip(".")
        when = ind.get("created") or p.get("created") or ""
        if t in ("domain", "hostname") and dom_re.match(v):
            doms[v] = min(doms.get(v, when), when) if doms.get(v) else when
        elif t == "IPv4" and ip_re.match(v):
            ips[v] = min(ips.get(v, when), when) if ips.get(v) else when
        elif t == "URL":
            m = re.match(r"^[a-z]+://([^/:?#]+)", v)
            if m and dom_re.match(m.group(1)):
                h = m.group(1); doms[h] = min(doms.get(h, when), when) if doms.get(h) else when
sid = 9200001; rules = []
for dname in sorted(doms):
    rules.append(f'alert http any any -> any any (msg:"C3N OTX domain {dname}"; flow:established,to_server; '
                 f'http.host; dotprefix; content:".{dname}"; endswith; sid:{sid}; rev:1;)'); sid += 1
for ip in sorted(ips):
    rules.append(f'alert ip any any -> {ip} any (msg:"C3N OTX IP {ip}"; sid:{sid}; rev:1;)'); sid += 1
open(out_rules, "w").write("\n".join(rules) + "\n")
meta = {"fetched_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "pulses": len(pulses),
        "domains": len(doms), "ipv4": len(ips), "rules": len(rules),
        "fetch_s": round(t_fetch, 1), "fetch_and_convert_s": round(time.time() - t0, 1),
        "domain_first_seen": doms, "ipv4_first_seen": ips}
json.dump(meta, open(out_json, "w"))
print(json.dumps({k: v for k, v in meta.items() if not k.endswith("first_seen")}))
