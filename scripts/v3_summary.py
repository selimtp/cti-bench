"""Summarize v3 results: median/min-max over rep1..3 per config and category, cost, and vuln test
(vulnerable app vs Juice Shop). Writes results/v3/summary_v3.md.  usage: python3 scripts/v3_summary.py"""
import csv, json, os, statistics as st
O = "results/v3"; CFG = ["R2017", "C1", "MID", "C2", "C3", "C3N", "C4"]; REPS = ["rep1", "rep2", "rep3"]
out = []
def p(s=""): out.append(s)

def summ(cap, c):
    f = f"{O}/offline/{cap}/{c}_summary.json"
    return json.load(open(f)) if os.path.exists(f) else None

def mm(vals):
    vals = [v for v in vals if v is not None]
    if not vals: return "-"
    m = st.median(vals)
    return f"{m:g}" if min(vals) == max(vals) else f"{m:g} ({min(vals)}-{max(vals)})"

# detection table (strict), median (min-max) over reps
cats = set()
for c in CFG:
    s = summ("rep1", c)
    if s: cats |= set(s["by_category_strict"])
cats = sorted(cats)
p("## Detection, strict (median over 3 reps, min-max if different)\n")
p("| category | n | " + " | ".join(CFG) + " |"); p("|" + "---|" * (len(CFG) + 2))
for k in cats + ["ALL attacks", "benign FP", "benign FP (non-strict)"]:
    row, n = [], "-"
    for c in CFG:
        vs = []
        for r in REPS:
            s = summ(r, c)
            if not s: vs.append(None); continue
            if k == "ALL attacks": v = s["attacks_strict"]
            elif k == "benign FP": v = s["benign_fp_strict"]
            elif k == "benign FP (non-strict)": v = s["benign_fp"]
            else: v = s["by_category_strict"].get(k, [None, None])
            vs.append(v[0]); n = v[1]
        row.append(mm(vs))
    p(f"| {k} | {n} | " + " | ".join(row) + " |")

# CVE-specific named detections + by year (rep1..3 median)
p("\n## CVE templates: any strict / CVE-specific rule (median)\n")
p("| config | strict | cve-specific |"); p("|---|---|---|")
for c in CFG:
    st_, sp = [], []
    for r in REPS:
        f = f"{O}/offline/{r}/{c}_requests.csv"
        if not os.path.exists(f): continue
        rows = [x for x in csv.DictReader(open(f)) if x["label"] == "attack" and x.get("category") == "cve"]
        st_.append(sum(int(x["alerted_strict"]) for x in rows)); sp.append(sum(int(x["cve_specific"]) for x in rows))
    p(f"| {c} | {mm(st_)} | {mm(sp)} |")

# cost (Suricata only): times.txt / mempeak.txt per rep
p("\n## Cost per rep pcap (median over 3 reps)\n")
p("| config | rules | load s | run s | peak MiB |"); p("|---|---|---|---|---|")
# offline_cost.csv rows: name,rulefile,rules,load_s,run_s,peak_mib,alerts,pcap_bytes
cost = {}
for r in REPS:
    f = f"{O}/offline/{r}/offline_cost.csv"
    if not os.path.exists(f): continue
    for x in csv.reader(open(f)):
        if len(x) < 6 or x[0] not in CFG: continue
        cost.setdefault(x[0], []).append(x)
for c in CFG[:-1]:
    xs = cost.get(c, [])
    n = xs[0][2] if xs else "-"
    L = [round(float(x[3]), 1) for x in xs]; R = [round(float(x[4]), 1) for x in xs]; M = [round(float(x[5])) for x in xs]
    p(f"| {c} | {n} | {mm(L)} | {mm(R)} | {mm(M)} |")

# vuln test: per config, vulnerable vs juice, and per app
p("\n## Vulnerable app vs Juice Shop (same CVE template, any alert / strict, 33 each)\n")
p("| config | vulnerable any | juice any | vulnerable strict | juice strict |"); p("|---|---|---|---|---|")
apps = {}
for c in CFG:
    f = f"{O}/offline/vuln/{c}_requests.csv"
    if not os.path.exists(f): continue
    rows = list(csv.DictReader(open(f)))
    g = lambda tg, key: sum(int(x[key]) for x in rows if x["target"] == tg)
    p(f"| {c} | {g('vulnerable','alerted')} | {g('juice','alerted')} | {g('vulnerable','alerted_strict')} | {g('juice','alerted_strict')} |")
    for x in rows:
        apps.setdefault(x["app"], {}).setdefault(c, {"vulnerable": 0, "juice": 0})[x["target"]] += int(x["alerted"])
p("\n### per app (alerted of 3: vulnerable / juice)\n")
p("| app | " + " | ".join(CFG) + " |"); p("|" + "---|" * (len(CFG) + 1))
for a, d in apps.items():
    p(f"| {a} | " + " | ".join(f"{d[c]['vulnerable']}/{d[c]['juice']}" if c in d else "-" for c in CFG) + " |")

open(f"{O}/summary_v3.md", "w").write("\n".join(out) + "\n")
print("\n".join(out))
