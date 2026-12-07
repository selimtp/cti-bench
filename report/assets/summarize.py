import re, csv, json, sys, statistics as st
tag=sys.argv[1]; res=sys.argv[2] if len(sys.argv)>2 else "."
def parse(f):
    t=open(f"{res}/{tag}_{f}_analysis.txt").read()
    g=lambda p:re.search(p,t)
    ov=g(r"Detection rate\s*:\s*(\d+)/(\d+)"); fp=g(r"False-positive rate\s*:\s*(\d+)/(\d+)")
    cats={k:[int(a),int(b)] for k,a,b in re.findall(r"^\s{2}(xss|cmdi|sqli_uri|sqli_body|traversal|otx_domain_holdout|otx_domain)\s+(\d+)/(\d+)",t,re.M)}
    src={k:int(v) for k,v in re.findall(r"^\s{2}(local|ET|both|none)\s+(\d+)\s*$",t,re.M)}
    return dict(overall=[int(ov[1]),int(ov[2])],fp=[int(fp[1]),int(fp[2])],categories=cats,sources=src)
S={"app_layer":{},"cti":{},"benign300":{},"resources":{}}
for c in ["c1","c2","c3"]:
    a=parse(f"{c}r1"); S["app_layer"][c.upper()]=dict(categories={k:v for k,v in a["categories"].items()},overall=a["overall"],sources=a["sources"])
    b=parse(f"{c}_benign"); S["benign300"][c]=b["fp"]
for k,f in [("C2_listed","c2_cti"),("C3_listed","c3_cti")]:
    a=parse(f); S["cti"][k]=dict(detected=a["overall"],fp=a["fp"])
a=parse("c3_hold"); S["cti"]["C3_holdout"]=dict(detected=a["overall"],fp=a["fp"])
rows=list(csv.DictReader(open(f"{res}/resource_bench_v2_{tag}.csv")))
for c in ["c1","c2","c3"]:
    R={}
    rs=[r for r in rows if r["config"]==c]
    for k in ["load_time_ms","idle_mem_mib","avg_mem_mib","avg_cpu_pct","drop_pct","lat_avg_ms","lat_p95_ms"]:
        v=[float(r[k]) for r in rs]; R[k]=dict(median=st.median(v),min=min(v),max=max(v),runs=v)
    R["runs"]=len(rs); S["resources"][c.upper()]=R
json.dump(S,open(f"{res}/summary_{tag}.json","w"),indent=1); print("ok",tag)
