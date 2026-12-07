import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
fig,ax=plt.subplots(figsize=(3.4,5.2),dpi=300); ax.set_xlim(0,10); ax.set_ylim(0,16); ax.axis("off")
INK="#0b0b0b"; GR="#444"
def box(x,y,w,h,t,fc="white",ec=INK,fs=5.6,ls="-",lw=.8,bold=False):
    ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle="round,pad=0.02,rounding_size=.22",fc=fc,ec=ec,lw=lw,ls=ls))
    if t: ax.text(x+w/2,y+h/2,t,ha="center",va="center",fontsize=fs,linespacing=1.22,fontweight="bold" if bold else "normal")
def arr(x1,y1,x2,y2,st="-|>",ls="-",c=INK):
    ax.add_patch(FancyArrowPatch((x1,y1),(x2,y2),arrowstyle=st,mutation_scale=6.5,lw=.75,color=c,ls=ls))
def lab(x,y,t,fs=4.9,c=GR,ha="center"): ax.text(x,y,t,ha=ha,va="center",fontsize=fs,color=c,linespacing=1.15)
# VPC frame
box(.15,6.05,9.7,9.75,"",fc="#f6f6f3",ec="#888",ls="--")
lab(5,15.45,"GCP VPC 10.10.0.0/24 (Terraform) – no public IPs, SSH via IAP, Cloud NAT",4.8)
# generator
box(.45,11.1,4.25,3.95,"",fc="#eef3fb")
lab(2.57,14.7,"Generator VM (e2-standard-2)",5.3,INK)
box(.7,12.85,3.75,1.45,"Traffic scripts: payloads,\nCVE probes, indicator\ndomains, benign requests",fs=4.7)
box(2.65,11.35,1.8,1.2,"Tag proxy\n(ID, port,\ntime log)",fs=4.6)
box(.7,11.35,1.8,1.2,"tcpdump\n(pcap of\neach run)",fs=4.6)
arr(3.55,12.85,3.55,12.55)
# target
box(5.3,11.1,4.25,3.95,"",fc="#fdeee7")
lab(7.42,14.7,"Target VM (e2-standard-4)",5.3,INK)
box(5.55,12.85,3.75,1.45,"OWASP Juice Shop :80",fs=5.0)
box(5.55,11.35,3.75,1.2,"11 Vulhub apps behind\nHAProxy (Host header)",fs=4.7)
arr(4.45,11.95,5.3,12.7)
# mirroring / cloud ids
box(5.3,8.55,4.25,1.7,"Packet Mirroring\n→ Google Cloud IDS\n(Palo Alto engine)",fc="#ece8fb",fs=5.0)
arr(7.42,11.1,7.42,10.25)
box(5.3,6.45,4.25,1.4,"Cloud Logging\n(threat log)",fs=5.0)
arr(7.42,8.55,7.42,7.85)
# bucket
box(.45,8.55,4.25,1.7,"Cloud Storage bucket\n(pcaps, proxy logs)",fs=5.0)
arr(1.6,11.35,1.6,10.25)
# offline analysis outside VPC frame
box(.45,3.2,4.25,2.35,"Suricata 8.0.7 offline on\nthe same pcap × 6 rule sets\n(ET-2017 … ET-2026 + OTX)",fc="#e6f6ef",fs=5.0)
arr(2.57,8.55,2.57,5.55)
box(2.4,0.35,5.2,2.0,"Matcher: alert ↔ request\nby (source port, time)\n→ detection, false alarms, cost",fs=5.0)
arr(2.57,3.2,3.9,2.35); arr(7.42,6.45,6.1,2.35)
lab(8.3,4.6,"Cloud IDS\nalerts",4.6); lab(1.2,6.9,"",4.6)
fig.savefig("fig_final_arch.png",bbox_inches="tight",pad_inches=.03)
