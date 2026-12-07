import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
fig,ax=plt.subplots(figsize=(3.3,4.6),dpi=300); ax.set_xlim(0,10);ax.set_ylim(0,14);ax.axis("off")
INK="#0b0b0b"
def box(x,y,w,h,t,fc="white",ec=INK,fs=6.2,lw=.8,ls="-"):
    ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle="round,pad=0.02,rounding_size=.25",fc=fc,ec=ec,lw=lw,ls=ls))
    if t: ax.text(x+w/2,y+h/2,t,ha="center",va="center",fontsize=fs,linespacing=1.25)
def arr(x1,y1,x2,y2,st="-|>",ls="-"):
    ax.add_patch(FancyArrowPatch((x1,y1),(x2,y2),arrowstyle=st,mutation_scale=7,lw=.8,color=INK,ls=ls))
box(0.2,6.5,9.6,7.3,"",fc="#f7f7f5",ec="#888",ls="--")
ax.text(5,13.35,"One GCP VM (e2-standard-2), private network",ha="center",fontsize=5.8,color="#444")
box(0.7,10.9,8.6,1.8,"Traffic generator container\nPython scripts: labeled attacks,\nbenign requests, OTX-domain requests",fc="#eef3fb",fs=5.8)
arr(2.7,10.9,2.7,9.8)
box(0.7,7.0,3.8,2.8,"OWASP\nJuice Shop\ncontainer",fc="#fdeee7")
box(5.5,7.0,3.8,2.8,"Suricata\ncontainer\n(IDS mode;\nrules of C1,\nC2 or C3)",fc="#e6f6ef",fs=5.9)
arr(4.5,8.4,5.5,8.4,st="<|-|>",ls=":")
arr(7.4,7.0,7.4,5.7)
box(2.6,4.6,5.6,1.1,"EVE JSON alert log")
arr(5.4,4.6,5.4,3.7)
box(2.6,2.6,5.6,1.1,"Analysis scripts\n(match alerts to request labels)",fs=5.9)
arr(5.4,2.6,5.4,1.9)
box(0.3,0.1,9.4,1.8,"Metrics: detection rate, false positives,\nupdate delay, CPU, memory, packet drop",fs=5.9)
fig.savefig("fig_arch.png",bbox_inches="tight",pad_inches=.03)
