#!/usr/bin/env python3
import sys, csv, json, re, collections

run = sys.argv[1]
d = "results"
truth = list(csv.DictReader(open(f"{d}/{run}_truth.csv")))

alerts = collections.defaultdict(set)
unmatched = 0
for line in open(f"{d}/{run}_alerts.json"):
    line = line.strip()
    if not line:
        continue
    ev = json.loads(line)
    m = re.search(r"tid=([\w-]+)", ev.get("http", {}).get("url", ""))
    sid = ev["alert"]["signature_id"]
    if m:
        alerts[m.group(1)].add(sid)
    else:
        unmatched += 1

def is_local(sid):
    return 1000000 <= sid < 1000200

rows = []
for t in truth:
    sids = alerts.get(t["tid"], set())
    loc = any(is_local(s) for s in sids)
    ext = any(not is_local(s) for s in sids)
    src = "both" if loc and ext else "local" if loc else "ET" if ext else "none"
    rows.append({**t, "alerted": bool(sids), "source": src,
                 "sids": ";".join(map(str, sorted(sids)))})

with open(f"{d}/{run}_detail.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)

att = [r for r in rows if r["label"] == "attack"]
ben = [r for r in rows if r["label"] == "benign"]
pct = lambda a, b: f"{100 * a / b:.1f}%" if b else "-"

failed = sum(1 for r in rows if str(r["status"]).startswith("ERR"))
print(f"== {run} ==  requests: {len(rows)}  send errors: {failed}  alerts without tid: {unmatched}\n")

da = sum(r["alerted"] for r in att)
fb = sum(r["alerted"] for r in ben)
print("Table 1 - Overall")
print(f"  Detection rate      : {da}/{len(att)} = {pct(da, len(att))}")
print(f"  False-positive rate : {fb}/{len(ben)} = {pct(fb, len(ben))}\n")

print("Table 2 - Detection by attack category")
cats = collections.OrderedDict()
for r in att:
    c = cats.setdefault(r["category"], [0, 0])
    c[1] += 1
    c[0] += r["alerted"]
for k, (a, b) in cats.items():
    print(f"  {k:<12} {a:>2}/{b:<2} {pct(a, b)}")

print("\nTable 3 - Which rule set detected the attacks")
cnt = collections.Counter(r["source"] for r in att)
for k in ["local", "ET", "both", "none"]:
    print(f"  {k:<6} {cnt.get(k, 0)}")

print("\nMissed attacks:")
for r in att:
    if not r["alerted"]:
        print(f"  {r['tid']} [{r['category']}] {r['path']}")
print("\nFalse positives:")
fps = [r for r in ben if r["alerted"]]
for r in fps:
    print(f"  {r['tid']} [{r['category']}] {r['path']}  sids={r['sids']}")
if not fps:
    print("  none")
