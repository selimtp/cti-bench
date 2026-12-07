#!/usr/bin/env python3
"""Match IDS alerts to labeled requests by (client source port, time).

usage: analyze_v2.py --proxy proxy_log.jsonl [...] --truth a_truth.csv [...]
                     --alerts eve.json|cloudids.jsonl --fmt eve|cloudids
                     [--rules suricata.rules] --name C2 --out results/C2
Writes <out>_requests.csv (one row per request) and <out>_summary.json.
"""
import argparse, bisect, collections, csv, datetime as dt, json, re

ap = argparse.ArgumentParser()
ap.add_argument("--proxy", nargs="+", required=True)
ap.add_argument("--truth", nargs="+", required=True)
ap.add_argument("--alerts", required=True)
ap.add_argument("--fmt", default="eve", choices=["eve", "cloudids"])
ap.add_argument("--rules")
ap.add_argument("--name", required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--port", type=int, default=80, help="server port of the target")
ap.add_argument("--slack", type=float, default=2.0, help="seconds of clock slack")
a = ap.parse_args()

# ---- requests: tid -> truth, src_port -> [(t0, t1, tid)]
truth = {}
for f in a.truth:
    for r in csv.DictReader(open(f)):
        truth[r["tid"]] = r
by_port = collections.defaultdict(list)
for f in a.proxy:
    for l in open(f):
        e = json.loads(l)
        if e.get("src_port") and e.get("tid") in truth:
            by_port[e["src_port"]].append((e["t0"], e["t1"], e["tid"]))
for v in by_port.values():
    v.sort()

def find(port, ts):
    lst = by_port.get(port)
    if not lst:
        return None
    i = bisect.bisect_right(lst, (ts + a.slack, 1e18, ""))
    for t0, t1, tid in reversed(lst[max(0, i - 3):i]):
        if t0 - a.slack <= ts <= t1 + a.slack + 30:   # alerts on a flow can be logged a bit later
            return tid
    return None

# ---- rule metadata (created_at, cve) from the rules file
meta = {}
if a.rules:
    for l in open(a.rules, errors="replace"):
        if not l.startswith("alert"):
            continue
        m = re.search(r"\bsid:\s*(\d+)", l)
        if not m:
            continue
        c = re.search(r"created_at (\d{4})_(\d{2})_(\d{2})", l)
        cves = set(x.replace("_", "-").upper() for x in re.findall(r"cve (CVE[_-]\d{4}[_-]\d+)", l, re.I))
        cves |= set(x.upper() for x in re.findall(r"CVE-\d{4}-\d+", l))
        meta[int(m.group(1))] = {"created": "-".join(c.groups()) if c else "", "cves": cves}

def ts_of(s):
    # works on Python 3.10: "+0000" -> "+00:00", "Z" -> "+00:00", max 6 fraction digits
    s = s.replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    return dt.datetime.fromisoformat(s).timestamp()

INFO_PREFIX = ("ET INFO", "ET POLICY", "ET HUNTING", "GPL INFO", "SURICATA", "ET USER_AGENTS")
def is_info(name):
    # informational/policy/protocol alerts: they do not claim an attack
    return name.upper().startswith(INFO_PREFIX)

hits = collections.defaultdict(list)   # tid -> [(sig_id, name, cves)]
unmatched = 0
for l in open(a.alerts):
    l = l.strip()
    if not l:
        continue
    e = json.loads(l)
    if a.fmt == "eve":
        if e.get("event_type") != "alert":
            continue
        sp, dp = e.get("src_port"), e.get("dest_port")
        port = sp if dp == a.port else dp if sp == a.port else None
        sid = e["alert"]["signature_id"]; name = e["alert"]["signature"]
        cves = meta.get(sid, {}).get("cves", set()) | set(re.findall(r"CVE-\d{4}-\d+", name.upper()))
        ts = ts_of(e["timestamp"])
    else:  # Cloud IDS threat log (jsonPayload)
        p = e.get("jsonPayload", e)
        sp, dp = int(p.get("source_port", 0) or 0), int(p.get("destination_port", 0) or 0)
        port = sp if dp == a.port else dp if sp == a.port else None
        sid = str(p.get("threat_id")); name = p.get("name", "")
        cves = set(c.upper() for c in (p.get("cves") or []))
        ts = ts_of(p.get("alert_time") or e.get("timestamp"))
    tid = find(port, ts) if port else None
    if tid is None:
        unmatched += 1
        continue
    hits[tid].append((sid, name, cves))

rows = []
for tid, t in truth.items():
    h = hits.get(tid, [])
    cve = (t.get("cve") or "").upper()
    strict = [x for x in h if not is_info(x[1])]
    rows.append({**t, "config": a.name, "alerted": int(bool(h)), "alerted_strict": int(bool(strict)),
                 "cve_specific": int(bool(cve) and any(cve in c for _, _, c in h)),
                 "sids": ";".join(sorted(set(str(s) for s, _, _ in h)))[:500],
                 "names": " | ".join(sorted(set(n for _, n, _ in h)))[:500]})
fields = list(dict.fromkeys(k for r in rows for k in r))
with open(a.out + "_requests.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore"); w.writeheader(); w.writerows(rows)

def rate(rs, key="alerted"):
    return [sum(int(r[key]) for r in rs), len(rs)]
att = [r for r in rows if r["label"] == "attack"]
ben = [r for r in rows if r["label"] == "benign"]
summ = {"config": a.name, "alerts_unmatched": unmatched,
        "attacks": rate(att), "benign_fp": rate(ben),
        "attacks_strict": rate(att, "alerted_strict"), "benign_fp_strict": rate(ben, "alerted_strict"),
        "by_category_strict": {c: rate([r for r in att if r["category"] == c], "alerted_strict") for c in sorted({r["category"] for r in att})},
        "by_category": {c: rate([r for r in att if r["category"] == c]) for c in sorted({r["category"] for r in att})},
        "cve_by_year": {y: {"any": rate(rs), "strict": rate(rs, "alerted_strict"), "specific": rate(rs, "cve_specific")}
                        for y in sorted({r.get("year", "") for r in att if r.get("year")})
                        for rs in [[r for r in att if r.get("year") == y]]}}
json.dump(summ, open(a.out + "_summary.json", "w"), indent=1)
print(json.dumps({k: summ[k] for k in ("config", "attacks", "benign_fp", "attacks_strict", "benign_fp_strict", "alerts_unmatched", "by_category_strict")}))
