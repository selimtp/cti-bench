"""v3 paper figures (IEEE column width 3.5 in, 300 dpi). Medians over rep1..3, min-max whiskers.
usage (lab folder): python scripts/../results/v3/figures/make_v3_figs.py  -> results/v3/figures/*.png + v3_fig_numbers.json
Palette validated with dataviz validate_palette.js (light): all checks pass; low-contrast hues carry direct labels."""
import csv, json, os, statistics as st, collections
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
V3 = os.path.normpath(os.path.join(HERE, "..")); V2 = os.path.normpath(os.path.join(HERE, "..", "..", "v2"))
OUT = HERE; REPS = ["rep1", "rep2", "rep3"]

# ---- names used in the paper (change here only). Old v4 report used C1-C3 for other things, so new names.
LAB = {"R2017": "ET-2017", "C1": "ET-2023", "MID": "ET-2025", "C2": "ET-2026",
       "C3": "ET-2026 + OTX (Nov)", "C3N": "ET-2026 + OTX (Dec)", "C4": "Cloud IDS"}
COL = {"R2017": "#f2a600", "C1": "#257de0", "MID": "#00b894", "C2": "#f47230", "C3N": "#6a4ce2", "C4": "#ee7fac"}
MK = {"R2017": "v", "C1": "o", "MID": "s", "C2": "^", "C3N": "P", "C4": "D"}
INK, MUT, GRID = "#191919", "#666666", "#e5e5e2"
plt.rcParams.update({"font.size": 7, "font.family": "DejaVu Sans", "axes.edgecolor": "#aaa", "axes.labelcolor": INK,
    "text.color": INK, "xtick.color": INK, "ytick.color": INK, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": .5, "axes.axisbelow": True, "axes.linewidth": .6})

def load(cap, c):
    return list(csv.DictReader(open(f"{V3}/offline/{cap}/{c}_requests.csv")))
R = {r: {c: load(r, c) for c in ["R2017", "C1", "MID", "C2", "C3", "C3N", "C4"]} for r in REPS}
def cnt(rows, f): return sum(1 for x in rows if f(x))
def med(vals): return st.median(vals), min(vals), max(vals)
NUM = {}

def det(c, cat, key="alerted_strict"):
    """per-rep (count, n) for a category"""
    out = []
    for r in REPS:
        rows = [x for x in R[r][c] if x["category"] == cat]
        out.append((cnt(rows, lambda x: x[key] == "1"), len(rows)))
    return out

def save(fig, name):
    fig.savefig(f"{OUT}/{name}.png", dpi=300); plt.close(fig)

# ================= Fig 1: detection per attack category (dot plot) =================
cats = [("cve", "CVE templates"), ("xss", "XSS"), ("sqli_uri", "SQLi in URL"), ("sqli_body", "SQLi in body"),
        ("traversal", "Path traversal"), ("cmdi", "Command inj.")]
cf = ["R2017", "C1", "MID", "C2", "C3N", "C4"]
fig, ax = plt.subplots(figsize=(3.5, 2.6))
NUM["fig1"] = {}
for i, (cat, name) in enumerate(cats):
    for j, c in enumerate(cf):
        v = det(c, cat); n = v[0][1]
        m, lo, hi = med([100 * a / n for a, _ in v])
        y = i + (j - (len(cf) - 1) / 2) * 0.12
        # no min-max line: Suricata runs are identical, Cloud IDS ranges are given in the text
        ax.scatter([m], [y], s=12, marker=MK[c], color=COL[c], edgecolor="white", linewidth=.4, zorder=3,
                   label=LAB[c] if i == 0 else None)
        NUM["fig1"].setdefault(cat, {})[c] = [st.median([a for a, _ in v]), n]
ax.set_yticks(range(len(cats))); ax.set_yticklabels([f"{nm} (n={det('C2', k)[0][1]})" for k, nm in cats], fontsize=6.2)
ax.invert_yaxis(); ax.set_xlim(-1.5, 45); ax.set_xlabel("Attack requests detected (%), median of 3 runs", fontsize=6.3)
ax.grid(axis="y", visible=False)
ax.legend(frameon=False, fontsize=5.6, ncol=3, loc="upper center", bbox_to_anchor=(.42, 1.2), handletextpad=.2, columnspacing=.8)
fig.tight_layout(pad=.4); save(fig, "fig1_detection_by_category")

# ================= Fig 2: CVE detection by CVE year =================
def bk(y):
    y = int(y); return "≤14" if y <= 2014 else "15–17" if y <= 2017 else str(y)[2:]
order = ["≤14", "15–17"] + [str(y)[2:] for y in range(2018, 2027)]
fig, ax = plt.subplots(figsize=(3.5, 2.3)); x = np.arange(len(order)); NUM["fig2"] = {}
for c in ["C1", "MID", "C2", "C4"]:
    ys, lo, hi = [], [], []
    for k in order:
        per = []
        for r in REPS:
            rows = [t for t in R[r][c] if t["category"] == "cve" and bk(t["year"]) == k]
            per.append(100 * cnt(rows, lambda t: t["alerted_strict"] == "1") / len(rows))
        m, a, b = med(per); ys.append(m); lo.append(m - a); hi.append(b - m)
    ax.errorbar(x, ys, yerr=[lo, hi], color=COL[c], marker=MK[c], ms=3.5, lw=1.2, elinewidth=.6, capsize=0,
                label=LAB[c], mec="white", mew=.4)
    NUM["fig2"][c] = dict(zip(order, [round(v, 1) for v in ys]))
nrow = [t for t in R["rep1"]["C2"] if t["category"] == "cve"]
ax.set_xticks(x); ax.set_xticklabels([f"{k}\n({cnt(nrow, lambda t, k=k: bk(t['year']) == k)})" for k in order], fontsize=5.4)
ax.set_ylim(0, 100); ax.set_ylabel("CVE requests detected (%)"); ax.set_xlabel("CVE year, 20xx (number of templates)", fontsize=6.5)
ax.legend(frameon=False, fontsize=5.8, ncol=2, loc="upper right")
fig.tight_layout(pad=.4); save(fig, "fig2_cve_by_year")

# ================= Fig 3: detection vs rule-set date (from v2 age curve; rule property, same templates) =================
A = json.load(open(f"{V2}/live/age_curve.json")); cuts = [k for k in A["cve_all"] if k != "n"]; n = A["cve_all"]["n"]
xs = [int(c[:4]) + (int(c[5:7]) - 1) / 12 for c in cuts]
fig, ax = plt.subplots(figsize=(3.5, 2.1))
ax.plot(xs, [100 * A["cve_all"][c] / n for c in cuts], color=COL["C2"], lw=1.6, label="All ET rules")
ax.plot(xs, [100 * A["cve_no_etc_passwd"][c] / n for c in cuts], color=COL["C1"], lw=1.6, ls="--",
        label="Without one generic rule (sid 2049400, /etc/passwd in URI)")
pts = {"R2017": 2017 + 6 / 12, "C1": 2023 + 10 / 12, "MID": 2025 + 10 / 12, "C2": 2026 + 10 / 12}
for k, xx in pts.items():
    v = st.median(a for a, _ in det(k, "cve")) / n * 100
    ax.scatter([xx], [v], s=14, color=INK, zorder=5)
    off = {"MID": (0, -10), "C2": (0, 5)}.get(k, (-4, 5)); ha = "right" if k in ("R2017", "C1") else "center"
    ax.annotate(LAB[k], (xx, v), textcoords="offset points", xytext=off, fontsize=5.6, ha=ha)
ax.set_xlabel("Date of the rule set"); ax.set_ylabel("CVE requests detected (%)"); ax.set_ylim(0, 45)
ax.legend(frameon=False, fontsize=5.6, loc="lower right")
fig.tight_layout(pad=.4); save(fig, "fig3_rule_age_curve")

# ================= Fig 4: Suricata ET-2026 vs Cloud IDS overlap =================
parts = [("both", "Both", "#4d4d4a"), ("s", "Suricata ET-2026 only", COL["C2"]), ("c", "Cloud IDS only", COL["C4"]), ("none", "Neither", "#e3e3de")]
fig, ax = plt.subplots(figsize=(3.5, 2.3)); bottom = np.zeros(len(cats)); NUM["fig4"] = {}
for k, lab, col in parts:
    vals = []
    for cat, _ in cats:
        per = []
        for r in REPS:
            s = {t["tid"]: t["alerted_strict"] == "1" for t in R[r]["C2"] if t["category"] == cat}
            c4 = {t["tid"]: t["alerted_strict"] == "1" for t in R[r]["C4"] if t["category"] == cat}
            f = {"both": lambda t: s[t] and c4[t], "s": lambda t: s[t] and not c4[t],
                 "c": lambda t: c4[t] and not s[t], "none": lambda t: not s[t] and not c4[t]}[k]
            per.append(sum(1 for t in s if f(t)) / len(s) * 100)
        vals.append(st.median(per)); NUM["fig4"].setdefault(cat, {})[k] = round(st.median(per), 1)
    ax.bar(range(len(cats)), vals, .62, bottom=bottom, color=col, edgecolor="white", linewidth=1, label=lab)
    bottom += np.array(vals)
ax.set_xticks(range(len(cats))); ax.set_xticklabels([nm.replace(" ", "\n", 1) for _, nm in cats], fontsize=5.6)
ax.set_ylabel("Attack requests (%)"); ax.set_ylim(0, 100); ax.grid(axis="x", visible=False)
ax.legend(frameon=False, fontsize=5.4, ncol=4, loc="upper center", bbox_to_anchor=(.5, 1.13), handlelength=1, columnspacing=.7)
fig.tight_layout(pad=.4); save(fig, "fig4_suricata_vs_cloudids")

# ================= Fig 5: cost per rule set =================
cost = collections.defaultdict(list)
for r in REPS:
    for x in csv.DictReader(open(f"{V3}/offline/{r}/offline_cost.csv")): cost[x["name"]].append(x)
cc = ["R2017", "C1", "MID", "C2", "C3N"]
mets = [("load_s", "Rule load time (s)"), ("peak_mem_mib", "Peak memory (MiB)"), ("run_s", "Processing time (s)")]
fig, axs = plt.subplots(1, 3, figsize=(3.5, 2.05)); NUM["fig5"] = {}
for ax, (k, t) in zip(axs, mets):
    xs_ = [int(cost[c][0]["rules_loaded"]) / 1000 for c in cc]
    ms = [med([float(x[k]) for x in cost[c]]) for c in cc]
    ax.plot(xs_, [m for m, _, _ in ms], color=COL["C1"], lw=1, zorder=1)
    for c, xx, (m, lo, hi) in zip(cc, xs_, ms):
        ax.plot([xx], [m], color=COL[c], marker=MK[c], ms=3.5, mec="white", mew=.4, ls="")
        NUM["fig5"].setdefault(c, {})[k] = round(m, 1)
    ax.set_title(t, fontsize=6.2, pad=2); ax.set_xlabel("Rules (thousand)", fontsize=5.8)
    ax.set_ylim(0, max(m for m, _, _ in ms) * 1.15); ax.tick_params(labelsize=5.4)
for c in cc: NUM["fig5"][c]["rules"] = int(cost[c][0]["rules_loaded"])
fig.legend(handles=[plt.Line2D([], [], color=COL[c], marker=MK[c], ls="", ms=3.5, label=LAB[c]) for c in cc],
           frameon=False, fontsize=5.2, loc="lower center", ncol=3, handletextpad=.1, columnspacing=.8)
fig.tight_layout(pad=.3, w_pad=.6, rect=(0, .16, 1, 1)); save(fig, "fig5_cost")

# ================= Fig 6: indicator test (URLhaus malicious, Tranco popular) =================
groups = [("urlhaus_before", "URLhaus, listed\nbefore 16 Nov", "attack"), ("urlhaus_after", "URLhaus, listed\nafter 16 Nov", "attack"),
          ("tranco", "Tranco top sites\n(false alarms)", "benign")]
ic = ["C2", "C3N", "C4"]; w = .26
fig, ax = plt.subplots(figsize=(3.5, 2.1)); NUM["fig6"] = {}
for j, c in enumerate(ic):
    for i, (cat, _, lab) in enumerate(groups):
        per = [(cnt([x for x in R[r][c] if x["category"] == cat], lambda x: x["alerted_strict"] == "1"),
                len([x for x in R[r][c] if x["category"] == cat])) for r in REPS]
        m, lo, hi = med([100 * a / nn for a, nn in per]); na = st.median(a for a, _ in per); nn = per[0][1]
        xx = i + (j - 1) * w
        ax.bar(xx, m, w * .92, color=COL[c], label=(LAB[c] if c != "C2" else "ET-2026 (= + OTX Nov)") if i == 0 else None)
        ax.annotate(f"{na:g}/{nn}", (xx, m), textcoords="offset points", xytext=(0, 2), ha="center", fontsize=4.8)
        NUM["fig6"].setdefault(cat, {})[c] = [na, nn]
ax.set_xticks(range(len(groups))); ax.set_xticklabels([g[1] for g in groups], fontsize=5.8)
ax.set_ylabel("Requests with a strict alert (%)"); ax.grid(axis="x", visible=False)
ax.set_ylim(0, max(6, ax.get_ylim()[1] * 1.15))
ax.legend(frameon=False, fontsize=5.6, loc="upper right")
fig.tight_layout(pad=.4); save(fig, "fig6_indicators")

# ================= Fig 7: vulnerable app vs Juice Shop =================
vc = ["R2017", "C1", "MID", "C2", "C3N", "C4"]; VUL, JUI = "#257de0", "#b8b8b3"
fig, ax = plt.subplots(figsize=(3.5, 2.0)); NUM["fig7"] = {}
for i, c in enumerate(vc):
    rows = load("vuln", c)
    v = cnt(rows, lambda x: x["target"] == "vulnerable" and x["alerted"] == "1")
    j = cnt(rows, lambda x: x["target"] == "juice" and x["alerted"] == "1")
    nv = cnt(rows, lambda x: x["target"] == "vulnerable"); nj = cnt(rows, lambda x: x["target"] == "juice")
    for xx, val, nn, col, lab in [(i - .19, v, nv, VUL, "Vulnerable app"), (i + .19, j, nj, JUI, "Juice Shop (not vulnerable)")]:
        ax.bar(xx, 100 * val / nn, .36, color=col, label=lab if i == 0 else None)
        ax.annotate(str(val), (xx, 100 * val / nn), textcoords="offset points", xytext=(0, 2), ha="center", fontsize=5)
    NUM["fig7"][c] = {"vulnerable": [v, nv], "juice": [j, nj]}
ax.set_xticks(range(len(vc))); ax.set_xticklabels([LAB[c].replace(" + ", "\n+ ") for c in vc], fontsize=5.4)
ax.set_ylabel("CVE runs with an alert (%)"); ax.set_ylim(0, 100); ax.grid(axis="x", visible=False)
ax.legend(frameon=False, fontsize=5.6, loc="upper left", ncol=2)
fig.tight_layout(pad=.4); save(fig, "fig7_vulnerable_vs_juice")

json.dump(NUM, open(f"{OUT}/v3_fig_numbers.json", "w", encoding="utf-8"), indent=1, ensure_ascii=False)
print("ok", sorted(f for f in os.listdir(OUT) if f.endswith(".png")))
