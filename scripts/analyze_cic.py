#!/usr/bin/env python3
"""Flow-level detection and false alarms on CIC-IDS2017 for one Suricata run.
usage: analyze_cic.py <labels.json> <eve.json> <name> <out_prefix> [day_filter_csv ...]
A labeled flow is 'detected' if at least one alert has the same 5-tuple.
Strict = ignore informational/policy alerts (ET INFO, ET POLICY, ...).
"""
import json, sys, collections
labels = json.load(open(sys.argv[1])); eve, name, out = sys.argv[2:5]
PROTO = {"TCP": "6", "UDP": "17", "ICMP": "1"}
INFO = ("ET INFO", "ET POLICY", "ET HUNTING", "GPL INFO", "SURICATA", "ET USER_AGENTS")
flows_any, flows_strict, unl = set(), set(), 0
sig = collections.Counter()
for l in open(eve):
    e = json.loads(l)
    if e.get("event_type") != "alert":
        continue
    k = f"{e.get('src_ip')}|{e.get('src_port', 0)}|{e.get('dest_ip')}|{e.get('dest_port', 0)}|{PROTO.get(e.get('proto'), '0')}"
    L = labels.get(k)
    if L is None:
        unl += 1; continue
    # store tuple in the CSV orientation found in the map
    flows_any.add(k)
    if not e["alert"]["signature"].upper().startswith(INFO):
        flows_strict.add(k); sig[(L, e["alert"]["signature"])] += 1
# each flow appears twice (both directions) in the map: count one direction
seen, tot, det, dets = set(), collections.Counter(), collections.Counter(), collections.Counter()
for k, L in labels.items():
    s, sp, d, dp, p = k.split("|")
    canon = "|".join(sorted([f"{s}|{sp}", f"{d}|{dp}"])) + "|" + p
    if canon in seen:
        continue
    seen.add(canon)
    rev = f"{d}|{dp}|{s}|{sp}|{p}"
    tot[L] += 1
    det[L] += int(k in flows_any or rev in flows_any)
    dets[L] += int(k in flows_strict or rev in flows_strict)
res = {"config": name, "alerts_on_unlabeled_tuples": unl,
       "by_label": {L: {"flows": tot[L], "any": det[L], "strict": dets[L]} for L in sorted(tot)},
       "top_strict_signatures": [[L, s, n] for (L, s), n in sig.most_common(40)]}
json.dump(res, open(out + "_cic.json", "w"), indent=1)
for L in sorted(tot):
    print(f"{name:<10} {L:<35} flows={tot[L]:>8} any={det[L]:>7} strict={dets[L]:>7}")
