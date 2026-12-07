import json, sys, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
# usage: make_figs.py out_dir summary_local.json [summary_gcp.json]
out=sys.argv[1]; os.makedirs(out,exist_ok=True)
ENV={}
for p in sys.argv[2:]:
    ENV[os.path.basename(p).split("_")[1].split(".")[0]]=json.load(open(p))
envs=list(ENV); ENAME={"local":"Local (WSL2)","gcp":"GCP VM"}
BASE=ENV[envs[0]]   # detection figures use the first (local) environment
COL={"C1":"#2a78d6","C2":"#eb6834","C3":"#1baf7a"}; HAT={"C1":"","C2":"////","C3":"..."}
INK="#0b0b0b";MUT="#52514e";cfgs=["C1","C2","C3"]
plt.rcParams.update({"font.size":7,"axes.edgecolor":"#aaa","axes.labelcolor":INK,"text.color":INK,"xtick.color":INK,"ytick.color":MUT,
 "axes.spines.top":False,"axes.spines.right":False,"axes.grid":True,"grid.color":"#e5e5e2","grid.linewidth":.5,"axes.axisbelow":True,"hatch.linewidth":.5,"axes.linewidth":.6})
def bar(ax,x,h,c,w,**k): return ax.bar(x,h,w,color=COL[c],edgecolor="white",linewidth=.8,hatch=HAT[c],**k)
A=BASE["app_layer"]
# ---- Fig 1 (file fig1): counts per category
cats=[("xss","XSS"),("sqli_uri","SQLi\n(URL)"),("sqli_body","SQLi\n(body)"),("cmdi","Command\ninjection"),("traversal","Path\ntraversal")]
fig,ax=plt.subplots(figsize=(3.5,2.5),dpi=300)
w=.27;x=np.arange(len(cats))
for j,(k,nm) in enumerate(cats):
    n=A["C1"]["categories"][k][1]
    ax.bar(x[j],n,.9,color="#ececE8",edgecolor="#bbb",linewidth=.5,zorder=1,label="All requests in category" if j==0 else None)
for i,c in enumerate(cfgs):
    for j,(k,_) in enumerate(cats):
        d,n=A[c]["categories"][k]
        ax.bar(x[j]+(i-1)*w,d,w,color=COL[c],edgecolor="white",linewidth=.8,hatch=HAT[c],zorder=2,label=c if j==0 else None)
        ax.text(x[j]+(i-1)*w,d+.12,str(d),ha="center",fontsize=7,zorder=3)
ax.set_xticks(x);ax.set_xticklabels([f"{nm}\n(n={A['C1']['categories'][k][1]})" for k,nm in cats],fontsize=6.3)
ax.set_ylabel("Requests detected");ax.set_ylim(0,9.6);ax.set_yticks(range(0,9,2))
h,l=ax.get_legend_handles_labels();order=[l.index(z) for z in ["C1","C2","C3","All requests in category"]]
ax.legend([h[o] for o in order],[l[o] for o in order],frameon=False,ncol=4,loc="upper left",fontsize=5.6,handlelength=1.1,columnspacing=.8,handletextpad=.4)
ax.grid(axis="x",visible=False)
fig.tight_layout(pad=.4);fig.savefig(f"{out}/fig1_detection_by_category.png");plt.close()
# ---- Fig 2
fig,ax=plt.subplots(figsize=(3.5,1.9),dpi=300)
parts=[("local","Local rules only","#2a78d6"),("both","Local + ET","#6250d6"),("ET","ET only","#eb6834"),("none","Not detected","#cfcfca")]
left=np.zeros(3)
for k,l,col in parts:
    v=np.array([A[c]["sources"][k] for c in cfgs])
    ax.barh(range(3),v,left=left,color=col,edgecolor="white",linewidth=1.2,label=l,height=.6)
    for i,val in enumerate(v):
        if val: ax.text(left[i]+val/2,i,str(val),ha="center",va="center",fontsize=7,color=INK if k=="none" else "white")
    left+=v
ax.set_yticks(range(3));ax.set_yticklabels(cfgs);ax.invert_yaxis();ax.set_xlim(0,33);ax.set_xlabel("Attack requests (n = 33)")
ax.legend(frameon=False,ncol=4,fontsize=5.8,loc="upper center",bbox_to_anchor=(.45,1.2),handlelength=.9,columnspacing=.7,handletextpad=.4)
ax.grid(axis="y",visible=False)
fig.tight_layout(pad=.4);fig.savefig(f"{out}/fig2_detecting_ruleset.png");plt.close()
# ---- Fig 3
T=BASE["cti"]
sc=[("C2_listed","C2\nlisted\ndomains","C2"),("C3_listed","C3\nlisted\ndomains","C3"),("C3_holdout","C3\nnot-loaded\ndomains","C3")]
fig,ax=plt.subplots(figsize=(3.5,2.1),dpi=300)
for i,(k,l,c) in enumerate(sc):
    d,n=T[k]["detected"];bar(ax,i,100*d/n,c,.5)
    ax.text(i,100*d/n+3,f"{d}/{n}",ha="center",fontsize=7)
ax.set_xticks(range(3));ax.set_xticklabels([s[1] for s in sc],fontsize=6.5)
ax.set_ylabel("Domain requests detected (%)");ax.set_ylim(0,115);ax.grid(axis="x",visible=False)
fig.tight_layout(pad=.4);fig.savefig(f"{out}/fig3_cti_scenarios.png");plt.close()
# ---- Fig 4 resources: bar = median, dots = single runs
mets=[("load_time_ms","Rule load time (s)",1e-3,"{:.1f}"),("idle_mem_mib","Idle memory (MiB)",1,"{:.0f}"),("avg_cpu_pct","Average CPU (% of one core)",1,"{:.1f}"),("drop_pct","Packet drop (%)",1,"{:.2f}")]
fig,axs=plt.subplots(2,2,figsize=(3.5,3.7),dpi=300)
for ax,(k,t,f,fmt) in zip(axs.flat,mets):
    top=max(max(ENV[e]["resources"][c][k]["runs"])*f for e in envs for c in cfgs) or 1
    xt=[];xl=[]
    for e,name in enumerate(envs):
        R=ENV[name]["resources"]
        for i,c in enumerate(cfgs):
            runs=[v*f for v in R[c][k]["runs"]];med=R[c][k]["median"]*f;pos=e*4+i
            bar(ax,pos,med,c,.7)
            ax.text(pos,med+top*.03,fmt.format(med),ha="center",fontsize=6)
            xt.append(pos);xl.append(c)
    ax.set_ylim(0,top*1.22);ax.set_xticks(xt);ax.set_xticklabels(xl,fontsize=6.3);ax.set_title(t,fontsize=7,pad=3);ax.grid(axis="x",visible=False)
    if len(envs)>1:
        for e,name in enumerate(envs): ax.text(e*4+1,-top*.30,ENAME.get(name,name),ha="center",fontsize=6,color=MUT,clip_on=False)
fig.tight_layout(pad=.4,h_pad=1.0 if len(envs)==1 else 2.2);fig.savefig(f"{out}/fig4_resource_cost.png");plt.close()
print("ok",envs)
