#!/usr/bin/env python3
"""CIC-IDS2017 analysis per day (labels of that day only).
usage: analyze_cic2.py <day_csv_dir> <day: Monday|Thursday> <eve.json> <name> <out_prefix>
A flow = unique (ip,port,ip,port,proto) pair inside that day's label files.
Alerts are split in classes:
  info  : ET INFO / POLICY / HUNTING / GPL INFO / SURICATA / USER_AGENTS / ET DNS Query for <TLD>
  intel : reputation / indicator rules (JA3 hash lists, DROP/CINS/COMPROMISED/TOR/Spamhaus lists, ...)
  sig   : everything else (attack signatures)
"""
import csv, json, os, re, sys, collections
d_dir, day, eve, name, out = sys.argv[1:6]
files = []
for root, _, ns in os.walk(d_dir):
    for n in sorted(ns):
        if n.lower().endswith(".csv") and n.lower().startswith(day.lower()):
            files.append(os.path.join(root, n))
lab = {}
for f in files:
    with open(f, encoding="latin-1", newline="") as fh:
        r = csv.reader(fh); h = [x.strip() for x in next(r)]
        ix = {k: h.index(k) for k in ("Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Label")}
        for row in r:
            if len(row) < len(h): continue
            L = row[ix["Label"]].strip().replace("\x96", "-").replace("–", "-").replace("Â", "")
            L = re.sub(r"\s+", " ", L)
            if not L: continue
            a = (row[ix["Source IP"]].strip(), row[ix["Source Port"]].strip())
            b = (row[ix["Destination IP"]].strip(), row[ix["Destination Port"]].strip())
            key = tuple(sorted([a, b])) + (row[ix["Protocol"]].strip(),)
            old = lab.get(key)
            if old is None or (old == "BENIGN" and L != "BENIGN"):
                lab[key] = L
PROTO = {"TCP": "6", "UDP": "17", "ICMP": "1"}
INFO = ("ET INFO", "ET POLICY", "ET HUNTING", "GPL INFO", "SURICATA", "ET USER_AGENTS")
INTEL = ("ET JA3", "ET DROP", "ET CINS", "ET COMPROMISED", "ET TOR", "ET 3CORESEC", "ET DSHIELD", "ET CNC", "ET BOTCC")
def cls(s):
    u = s.upper()
    if u.startswith(INFO) or re.match(r"ET DNS QUERY (FOR|TO) (A )?\.?\*?\.?[A-Z]+ ", u + " ") and "TLD" in u or "DOMAIN - LIKELY HOSTILE" in u:
        return "info"
    if u.startswith(INTEL) or "SPAMHAUS" in u or "ABUSE.CH" in u:
        return "intel"
    return "sig"
hit = collections.defaultdict(set)          # key -> classes
sigs = collections.Counter(); unl = 0
for l in open(eve):
    e = json.loads(l)
    if e.get("event_type") != "alert": continue
    a = (e.get("src_ip"), str(e.get("src_port", 0))); b = (e.get("dest_ip"), str(e.get("dest_port", 0)))
    key = tuple(sorted([a, b])) + (PROTO.get(e.get("proto"), "0"),)
    L = lab.get(key)
    if L is None: unl += 1; continue
    c = cls(e["alert"]["signature"]); hit[key].add(c)
    sigs[(L, c, e["alert"]["signature"])] += 1
tot = collections.Counter(lab.values())
res = {"config": name, "day": day, "label_files": [os.path.basename(f) for f in files],
       "alerts_on_unlabeled_tuples": unl, "by_label": {}}
for L in sorted(tot):
    ks = [k for k, v in lab.items() if v == L]
    res["by_label"][L] = {"flows": tot[L],
        "sig": sum(1 for k in ks if "sig" in hit.get(k, ())),
        "intel": sum(1 for k in ks if "intel" in hit.get(k, ())),
        "info": sum(1 for k in ks if "info" in hit.get(k, ())),
        "any": sum(1 for k in ks if k in hit)}
res["top_signatures"] = [[L, c, s, n] for (L, c, s), n in sigs.most_common(60)]
json.dump(res, open(out + "_cic2.json", "w"), indent=1)
for L, v in res["by_label"].items():
    print(f"{day:<9}{name:<6} {L:<28} flows={v['flows']:>7} sig={v['sig']:>6} intel={v['intel']:>6} info={v['info']:>6}")
