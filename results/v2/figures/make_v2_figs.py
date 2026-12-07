import csv, json, collections, sys, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
SRC=sys.argv[1]; OUT=sys.argv[2]; os.makedirs(OUT,exist_ok=True)
INK="#0b0b0b";MUT="#52514e"
plt.rcParams.update({"font.size":7,"axes.edgecolor":"#aaa","axes.labelcolor":INK,"text.color":INK,"xtick.color":INK,"ytick.color":MUT,
 "axes.spines.top":False,"axes.spines.right":False,"axes.grid":True,"grid.color":"#e5e5e2","grid.linewidth":.5,"axes.axisbelow":True,"axes.linewidth":.6})
cfgs=["R2017","C1","MID","C2","C3","C4"]
R={c:{r["tid"]:r for r in csv.DictReader(open(f"{SRC}/live/{c}_requests.csv"))} for c in cfgs}
T=R["C2"]; att=[t for t in T if T[t]["label"]=="attack"]; cve=[t for t in att if T[t]["category"]=="cve"]
d=lambda c,t: R[c][t]["alerted_strict"]=="1"
STY={"C1":("#2a78d6","o","-","C1 (rules of Nov 2023)"),"MID":("#1baf7a","s","--","MID (rules of Nov 2025)"),
     "C2":("#eb6834","^","-","C2 (current rules)"),"C4":("#6250d6","D",":","C4 Cloud IDS")}
summary={}
# ---------- Fig A: detection by CVE year
def bk(y):
    y=int(y); return "≤2014" if y<=2014 else "2015–17" if y<=2017 else str(y)
order=["≤2014","2015–17"]+[str(y) for y in range(2018,2027)]
B=collections.defaultdict(list)
for t in cve: B[bk(T[t]["year"])].append(t)
fig,ax=plt.subplots(figsize=(3.5,2.4),dpi=300)
x=np.arange(len(order))
for c in ["C1","MID","C2","C4"]:
    col,mk,ls,lab=STY[c]
    y=[100*sum(d(c,t) for t in B[k])/len(B[k]) for k in order]
    ax.plot(x,y,color=col,marker=mk,ls=ls,lw=1.2,ms=3.5,label=lab)
    summary[f"cve_year_{c}"]={k:[sum(d(c,t) for t in B[k]),len(B[k])] for k in order}
ax.set_xticks(x);ax.set_xticklabels([f"{k}\n({len(B[k])})" for k in order],fontsize=5.6)
ax.set_ylabel("CVE requests detected (%)");ax.set_ylim(0,100);ax.set_xlabel("CVE year (number of templates)",fontsize=6.5)
ax.legend(frameon=False,fontsize=5.8,ncol=2,loc="upper right",handlelength=2.2)
fig.tight_layout(pad=.4);fig.savefig(f"{OUT}/figA_cve_by_year.png");plt.close()
# ---------- Fig B: detection vs rule-set date (age curve)
A=json.load(open(f"{SRC}/live/age_curve.json"))
cuts=[k for k in A["cve_all"] if k!="n"]
xs=[int(c[:4])+(int(c[5:7])-1)/12 for c in cuts]
fig,ax=plt.subplots(figsize=(3.5,2.2),dpi=300)
n=A["cve_all"]["n"]
ax.plot(xs,[100*A["cve_all"][c]/n for c in cuts],color="#eb6834",lw=1.4,label="All rules")
ax.plot(xs,[100*A["cve_no_etc_passwd"][c]/n for c in cuts],color="#2a78d6",lw=1.4,ls="--",label="Without rule sid 2049400 (/etc/passwd in URI)")
real={"R2017":(2017+6/12,343),"C1":(2023+10/12,412),"MID":(2025+10/12,795),"C2":(2026+10/12,814)}
for k,(xx,v) in real.items():
    ax.scatter([xx],[100*v/n],s=14,color=INK,zorder=5)
    ax.annotate(k,(xx,100*v/n),textcoords="offset points",xytext=(-4,5),fontsize=5.8,ha="right")
ax.axvline(2023+10/12+.04,color="#999",lw=.5,ls=":")
ax.set_xlabel("Date of the rule set");ax.set_ylabel("CVE requests detected (%)");ax.set_ylim(0,45)
ax.legend(frameon=False,fontsize=5.8,loc="upper left")
fig.tight_layout(pad=.4);fig.savefig(f"{OUT}/figB_age_curve.png");plt.close()
# ---------- Fig C: Suricata C2 vs Cloud IDS overlap per category
cats=[("cve","CVE\n(2133)"),("xss","XSS\n(200)"),("sqli_uri","SQLi URL\n(150)"),("sqli_body","SQLi body\n(96)"),("traversal","Traversal\n(200)"),("cmdi","Cmd inj.\n(200)")]
parts=[("both","Both","#6b6b66"),("s","Suricata C2 only","#eb6834"),("c","Cloud IDS only","#6250d6"),("none","Neither","#e3e3de")]
fig,ax=plt.subplots(figsize=(3.5,2.3),dpi=300)
bottom=np.zeros(len(cats)); ov={}
for k,lab,col in parts:
    vals=[]
    for cat,_ in cats:
        ts=[t for t in att if T[t]["category"]==cat]
        f={"both":lambda t:d("C2",t) and d("C4",t),"s":lambda t:d("C2",t) and not d("C4",t),
           "c":lambda t:d("C4",t) and not d("C2",t),"none":lambda t:not d("C2",t) and not d("C4",t)}[k]
        cnt=sum(1 for t in ts if f(t)); vals.append(100*cnt/len(ts)); ov.setdefault(cat,{})[k]=cnt
    ax.bar(range(len(cats)),vals,.62,bottom=bottom,color=col,edgecolor="white",linewidth=.8,label=lab)
    bottom+=np.array(vals)
summary["overlap"]=ov
ax.set_xticks(range(len(cats)));ax.set_xticklabels([c[1] for c in cats],fontsize=5.8)
ax.set_ylabel("Attack requests (%)");ax.set_ylim(0,100);ax.grid(axis="x",visible=False)
ax.legend(frameon=False,fontsize=5.6,ncol=4,loc="upper center",bbox_to_anchor=(.5,1.14),handlelength=1,columnspacing=.8)
fig.tight_layout(pad=.4);fig.savefig(f"{OUT}/figC_suricata_vs_cloudids.png");plt.close()
# ---------- Fig D: cost per rule set
C=list(csv.DictReader(open(f"{SRC}/live/offline_cost.csv")))
names=[r["name"] for r in C]; rules=[int(r["rules_loaded"])/1000 for r in C]
mets=[("load_s","Rule load time (s)"),("peak_mem_mib","Peak memory (MiB)"),("run_s","Processing time (s)")]
fig,axs=plt.subplots(1,3,figsize=(3.5,1.7),dpi=300)
for ax,(k,t) in zip(axs,mets):
    v=[float(r[k]) for r in C]
    ax.plot(rules,v,color="#2a78d6",marker="o",ms=3,lw=1)
    for xx,yy,nm in zip(rules,v,names):
        if nm!="C3": ax.annotate(nm,(xx,yy),textcoords="offset points",xytext=(2,-7),fontsize=4.6,color=MUT)
    ax.set_title(t,fontsize=6.3,pad=2);ax.set_xlabel("Rules (thousand)",fontsize=5.8);ax.set_ylim(0,max(v)*1.2)
    ax.tick_params(labelsize=5.5)
fig.tight_layout(pad=.3,w_pad=.6);fig.savefig(f"{OUT}/figD_cost.png");plt.close()
# ---------- summary numbers
for c in cfgs:
    s={"cve":[sum(d(c,t) for t in cve),len(cve)]}
    for cat in ["xss","sqli_uri","sqli_body","traversal","cmdi"]:
        ts=[t for t in att if T[t]["category"]==cat]; s[cat]=[sum(d(c,t) for t in ts),len(ts)]
    ben=[t for t in T if T[t]["label"]=="benign"]; s["benign_fp"]=[sum(d(c,t) for t in ben),len(ben)]
    s["cve_specific"]=sum(R[c][t]["cve_specific"]=="1" for t in cve)
    summary[c]=s
u=[t for t in cve if d("C2",t) or d("C4",t)]; summary["cve_union_C2_C4"]=len(u)
json.dump(summary,open(f"{OUT}/v2_summary.json","w"),indent=1,ensure_ascii=False)
for c in cfgs: print(c,summary[c])
print("union",len(u)); print(summary["overlap"])
