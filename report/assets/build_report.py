import copy, json, os, sys
import docx
from docx.shared import Pt, Inches, Emu
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from PIL import Image

OUT=sys.argv[1]; FIG=sys.argv[2]
L=json.load(open("summary_local.json"))
G=json.load(open("summary_gcp.json")) if os.path.exists("summary_gcp.json") else None
d=docx.Document("base.docx"); P=list(d.paragraphs)
def find(prefix):
    for p in P:
        if p.text.strip().startswith(prefix): return p
    raise KeyError(prefix)
def rewrite(p,parts,size=None):
    """parts: str or list of (text,bold). Removes all runs and writes new ones."""
    if isinstance(parts,str): parts=[(parts,False)]
    for r in list(p._p.findall(qn('w:r'))): p._p.remove(r)
    for t,b in parts:
        r=p.add_run(t)
        if b: r.bold=True
        if size: r.font.size=Pt(size)
B=lambda t:(t,True); N=lambda t:(t,False)

# ---------------- existing text: I -> we, facts matched to the real lab ----------------
rewrite(find("Abstract"),[("Abstract—",True),("Cloud-Delivered Security Services (CDSS) improve network protection with continuously updated threat intelligence instead of a fixed local rule set [1]. Our goal is to measure how much that actually helps in a controlled laboratory. The laboratory is a web application that is vulnerable on purpose, watched by Suricata, an open source intrusion detection system [2]. We compare three configurations: a minimal local rule set, the same set plus Emerging Threats rules, and a third that adds indicators from a threat exchange. The same attacks and the same traffic run against all three. Adding the Emerging Threats rules raised the detection of our attack set from 21% to 36% with no false alarms in 300 benign requests, but it made rule loading about five times slower and idle memory about seven times larger. The indicator rules detected only the indicators that we loaded.",True)])
d.paragraphs[8].runs[0].italic=True if False else None
rewrite(find("What I want"),"What we want to build is a scaled down equivalent of that idea, using open tools: Suricata [2], its update utility [3] and a community threat exchange such as AlienVault OTX [4]. This will not catch a genuinely unknown attack, and we do not claim this. What it should shorten is the gap between the moment a threat becomes publicly known and the moment our own sensor can recognize it. We want to measure how much the gap narrows and how much it costs in system resources.")
rewrite([p for p in P if "STUDY: CTI-BENCH" in p.text][0],[B("III. OUR STUDY: CTI-BENCH")])
rewrite(find("My laboratory"),"Our laboratory runs in Docker containers. We first built and tested everything on a local Windows computer with WSL2. Then we repeated the main tests on Google Cloud Platform (GCP), on one virtual machine (e2-standard-2) in a private network without a public IP address. We created this machine with Terraform, so the whole setup can be easily rebuilt, and we connect to it through Identity-Aware Proxy.")
rewrite(find("The first virtual machine"),"The virtual machine runs three containers. The first one is OWASP Juice Shop [5], a Node.js web application that is vulnerable on purpose. The second one is Suricata in Intrusion Detection System (IDS) mode, which shares the network of the Juice Shop container and watches its traffic. The third one is a traffic generator that sends labeled requests to the application. Suricata writes its alerts to EVE JSON logs. Before each test, we load the rules of the configuration under test: Emerging Threats rules come from suricata-update [3] and OTX indicators come from the OTX API [4].")
rewrite(find("The second virtual machine"),"Figure 1 shows this architecture and the data flow. To save time and cloud cost, we test and debug everything locally with Docker Compose before we run it on GCP.")
rewrite(find("To measure the impact"),[N("To measure the impact of Cloud-Delivered Security Services, we compare three configurations. "),B("C1"),N(" is a minimal local rule set written by hand: three rules for SQL injection, UNION SELECT and script tags. "),B("C2"),N(" adds the Emerging Threats Open ruleset (about 53,500 rules), which suricata-update pulls by default [3]. "),B("C3"),N(" adds 500 IP and domain indicator rules that we make from the AlienVault OTX pulses we subscribe to [4]. We evaluate these configurations in three steps:")])
rewrite(find("Functional Verification"),[B("Functional Verification:"),N(" First, we check that the laboratory works. We send test requests and see that Suricata writes the expected alerts. This proves that the Docker network routing and the IDS monitoring are working.")])
rewrite(find("Live Attack Scenario"),[B("Live Attack Scenario:"),N(" Second, we test signature detection with 33 labeled attack requests against the vulnerable application: XSS (8), SQL injection in the URL (8) and in the request body (8), command injection (4) and path traversal (5). We wrote this set ourselves, and one Python script sends exactly the same requests to C1, C2 and C3. We used sqlmap only in early checks, because its traffic is hard to label.")])
rewrite(find("Threat Intelligence Scenario"),[B("Threat Intelligence Scenario:"),N(" Third, we test the OTX indicators. Our own attacks will never appear in a global feed, so we cannot use them for OTX. Instead, we send requests with the Host header set to 20 domains that are in our OTX rules (listed test) and to 20 other OTX domains that we did not load (not-loaded test). Labeled benign traffic (300 requests such as searches, product pages and failed logins) gives the baseline that makes a false positive measurable at all.")])
rewrite(find("Suricata outputs EVE"),"Suricata outputs EVE JSON logs, which we compare with the labels (each request carries an ID in its URL) to calculate the detection rate and the false-positive rate. A request counts as detected if it causes at least one alert. We also measure the rule load time, memory, CPU and packet drop while the application receives 50 requests per second for 60 seconds. We repeat every resource test three times and report the median and the minimum–maximum. The update delay is the time to fetch and convert the OTX indicators plus the time Suricata needs to load the rules.")

# ---------------- templates ----------------
T_BODY=copy.deepcopy(find("What we want")._p)
T_H1=copy.deepcopy(find("IV. EXPECTED") ._p) if any(p.text.startswith("IV. EXPECTED") for p in P) else copy.deepcopy([p for p in P if p.text.startswith("IV")][0]._p)
T_H2=copy.deepcopy(find("A. System")._p)
exp_h=[p for p in P if "EXPECTED OUTCOMES" in p.text][0]
exp_body=find("The result is a cloud")
refs_h=find("REFERENCES")
anchor=refs_h._p   # insert everything before REFERENCES

def new_par(tpl,parts,after=None,size=None,align=None,first_indent=True,keep_next=False):
    el=copy.deepcopy(tpl); 
    from docx.text.paragraph import Paragraph
    p=Paragraph(el,d.paragraphs[0]._parent); rewrite(p,parts,size=size)
    anchor.addprevious(el)
    if align is not None: p.alignment=align
    if not first_indent: p.paragraph_format.first_line_indent=Pt(0)
    if keep_next: p.paragraph_format.keep_with_next=True
    return p
def body(text): return new_par(T_BODY,text if not isinstance(text,list) else text)
def h1(t): return new_par(T_H1,[B(t)])
def h2(t): return new_par(T_H2,[B(t)])
def fig(path,cap_label,cap_text,width_in=3.2):
    p=new_par(T_BODY,"",align=WD_ALIGN_PARAGRAPH.CENTER,first_indent=False,keep_next=True)
    p.paragraph_format.space_after=Pt(2)
    p.add_run().add_picture(path,width=Inches(width_in))
    c=new_par(T_BODY,[B(cap_label+" "),N(cap_text)],size=8,first_indent=False)
    c.paragraph_format.space_after=Pt(6)
def table(label,title,header,rows,widths,bold_first_col=True,note=None,FS=7):
    c=new_par(T_BODY,[N(label+"\n"),N(title)],size=8,align=WD_ALIGN_PARAGRAPH.CENTER,first_indent=False,keep_next=True)
    c.paragraph_format.space_after=Pt(3)
    t=d.add_table(rows=1+len(rows),cols=len(header)); t.style="Table Grid"; t.alignment=1; t.autofit=False
    tblPr=t._tbl.tblPr; lay=OxmlElement("w:tblLayout"); lay.set(qn("w:type"),"fixed"); tblPr.append(lay)
    for j,wd in enumerate(widths): t.columns[j].width=Inches(wd)
    for j,h in enumerate(header):
        cell=t.rows[0].cells[j]; cell.text=""; r=cell.paragraphs[0].add_run(h); r.bold=True; r.font.size=Pt(FS)
    for i,row in enumerate(rows,1):
        for j,v in enumerate(row):
            cell=t.rows[i].cells[j]; cell.text=""; r=cell.paragraphs[0].add_run(v); r.font.size=Pt(FS)
            if j==0 and bold_first_col: r.bold=True
    for row in t.rows:
        for j,cell in enumerate(row.cells):
            cell.width=Inches(widths[j])
            pf=cell.paragraphs[0].paragraph_format; pf.space_after=Pt(1); pf.space_before=Pt(1)
            cell.paragraphs[0].alignment=WD_ALIGN_PARAGRAPH.LEFT if j==0 else WD_ALIGN_PARAGRAPH.CENTER
    anchor.addprevious(t._tbl)
    sp=new_par(T_BODY,"",size=4,first_indent=False); sp.paragraph_format.space_after=Pt(2)
    if note: pass

# ---------------- figure 1: new architecture picture (replace the old one) ----------------
pic_par=[p for p in d.tables[0].rows[0].cells[0].paragraphs if p._p.findall('.//'+qn('w:drawing'))][0]
blip=pic_par._p.find('.//'+qn('a:blip')); rid=blip.get(qn('r:embed'))
part=d.part.related_parts[rid]; part._blob=open("fig_arch.png","rb").read()
w,h=Image.open("fig_arch.png").size; cx=int(3.2*914400); cy=int(cx*h/w)
for e in pic_par._p.iter():
    if e.tag.endswith('}extent') or e.tag.endswith('}ext') and e.get('cx'): e.set('cx',str(cx)); e.set('cy',str(cy))
pic_par.alignment=WD_ALIGN_PARAGRAPH.CENTER
rewrite(find("Fig. 1."),[B("Fig. 1. "),N("System architecture and data flow of the laboratory.")],size=8)
fc=find("Fig. 1.") if False else None

# ---------------- new sections ----------------
Lr=L["resources"]; A=L["app_layer"]; T=L["cti"]
def m(c,k,f=1,dgt=1,env=Lr): return f"{env[c][k]['median']*f:.{dgt}f}"
def mm(c,k,f=1,dgt=1,env=Lr): return f"{env[c][k]['median']*f:.{dgt}f} ({env[c][k]['min']*f:.{dgt}f}–{env[c][k]['max']*f:.{dgt}f})"
pct=lambda dn:f"{dn[0]}/{dn[1]} ({100*dn[0]/dn[1]:.0f}%)"

rewrite(exp_h,[B("IV. EXPERIMENTAL RESULTS")]); exp_h._p.getparent().remove(exp_h._p); exp_body._p.getparent().remove(exp_body._p)
anchor.addprevious(exp_h._p) if False else None
h1("IV. EXPERIMENTAL RESULTS")
h2("A. Test Environment")
body("We ran the full test suite on the local computer (AMD Ryzen 7 7735HS, WSL2 with 16 virtual CPUs and 6.6 GB RAM, Docker 29.6.2). We used Suricata 8.0.7 and the Emerging Threats Open snapshot of 14 November 2026 (53,494 active rules)."+(" We repeated the suite on the GCP virtual machine (e2-standard-2: 2 vCPUs, 8 GB RAM)." if G else " The GCP results are given in Section IV-E.")+" In C2 and C3, the rule file is loaded with suricata -S, so the rule set of a configuration is fixed during a test.")
h2("B. Detection of Attacks")
TABLE_I=[["C1","3 (local)",pct(A["C1"]["overall"]),"0/300"],["C2","53,494",pct(A["C2"]["overall"]),"0/300"],["C3","53,994",pct(A["C3"]["overall"]),"0/300"]]
table("TABLE I","DETECTION AND FALSE POSITIVES (LOCAL)",["Config.","Rules","Attacks detected","False alarms (300)"],TABLE_I,[0.5,0.7,1.0,1.0])
body("Table I shows that C1 detects 7 of our 33 attack requests (21%), while C2 and C3 detect 12 (36%). So the Emerging Threats rules add 5 detections. C3 gives exactly the same result as C2, because the OTX rules look for domains and IP addresses, not for attack payloads. None of the three configurations raised an alarm for the 300 benign requests, which include search texts with special characters such as O'Brien and \"fish & chips\".")
fig(f"{FIG}/fig1_detection_by_category.png","Fig. 2.","Attack requests detected per category (numbers above the bars are the detected requests; n is the number of requests in the category).")
body("Figure 2 shows where the extra detections come from. Most of the gain is in path traversal (0 of 5 in C1 and 3 of 5 in C2 and C3) and one more SQL injection in the URL and one command injection are found. XSS (3 of 8) and SQL injection in the request body (2 of 8) do not change at all. The result also shows that even with 53,000 rules, 21 of 33 attacks stay undetected, so a large rule set does not mean full coverage.")
fig(f"{FIG}/fig2_detecting_ruleset.png","Fig. 3.","Which rule set detected the attack requests.")
body("Figure 3 separates the detections by the rules that caused them. In C2 and C3, 4 attacks are found only by our local rules, 5 only by Emerging Threats rules and 3 by both. This means that the two sources help each other: Emerging Threats does not replace the local rules, and our three simple rules still find attacks that the large rule set misses.")
h2("C. Threat Intelligence Indicators")
fig(f"{FIG}/fig3_cti_scenarios.png","Fig. 4.","Requests to malicious domains detected (20 requests per scenario).")
body("Figure 4 shows the result of the OTX test. Without the OTX rules (C2), the 20 listed domains are not detected (0 of 20). With the OTX rules (C3), all 20 are detected. But the 20 OTX domains that we did not load are not detected in C3 either (0 of 20). We built the listed test from the same indicators that we loaded, so the 20 of 20 only proves that the mechanism works. The not-loaded result is more important: an indicator rule can only find what is in the rule file. No false alarm appeared for the benign requests in this test.")
body("The time to bring OTX indicators into the sensor was 134 seconds for fetching 23 pulses and converting 500 rules (one measurement), plus about 11 seconds for Suricata to load the rules. So a new indicator reaches the sensor in about 2.5 minutes after we start the update. This is the delay of our own update path. It does not include the time between the first public report of a threat and its appearance in the OTX pulses.")
h2("D. Resource Cost")
RT=[]
for k,t,f,dg in [("load_time_ms","Rule load time (s)",1e-3,1),("idle_mem_mib","Idle memory (MiB)",1,1),("avg_mem_mib","Memory, load (MiB)",1,1),("avg_cpu_pct","Average CPU (%)",1,2),("drop_pct","Packet drop (%)",1,3),("lat_avg_ms","Latency avg (ms)",1,1),("lat_p95_ms","Latency p95 (ms)",1,1)]:
    RT.append([t]+[m(c,k,f,dg) for c in ["C1","C2","C3"]])
table("TABLE II","RESOURCE COST ON THE LOCAL COMPUTER (MEDIAN OF 3 RUNS)",["Metric","C1","C2","C3"],RT,[1.3,0.6,0.6,0.6],bold_first_col=False,FS=6.5)
body(f"Table II and Figure 5 show the cost. Moving from C1 to C2 makes the rule loading time {m('C2','load_time_ms',1e-3)} s instead of {m('C1','load_time_ms',1e-3)} s and idle memory {m('C2','idle_mem_mib')} MiB instead of {m('C1','idle_mem_mib')} MiB. The average CPU of the Suricata container doubles from {m('C1','avg_cpu_pct',1,1)}% to {m('C2','avg_cpu_pct',1,1)}% of one core. The OTX rules add almost nothing: the load time of C2 changed between 10.4 and 12.0 s from run to run, so the 0.3 s difference to C3 is inside this spread, and it needs about 1.5 MiB more memory. The request latency of the application is the same in all configurations (about 8 to 9 ms on average), which is expected because Suricata watches a copy of the traffic and does not sit in the path.")
fig(f"{FIG}/fig4_resource_cost.png","Fig. 5.","Resource cost of the three configurations (bars are medians; error bars show the minimum and maximum of 3 runs).",width_in=3.2)
body(f"The packet drop is about 0.12% in all three configurations, including C1 with only three rules, so it does not depend on the number of rules. A load of 50 requests per second is below the limit of Juice Shop itself (about 72 requests per second on this computer), so this test does not show the point where Suricata starts to lose packets.")
if G:
    h2("E. Results on GCP")
    body("GCP_PLACEHOLDER")
h2("E. Rule Age" if not G else "F. Rule Age")
body("To understand where the benefit of C2 comes from, we looked at the age of the rules. The four Emerging Threats rules that fired in our test were created in 2010 (XSS script tag, SELECT VERSION in URI, and a response-based 403 rule) and in 2023 (/etc/passwd in URI). The median age of the 7,303 web rules in the ruleset is about 16 years, and only 21 of them (0.3%) were written in the 30 days before our snapshot. So in our test, the gain of C2 comes from old, general rules and not from fresh updates.")

h1("V. DISCUSSION AND LIMITATIONS")
body("Our results give a mixed answer to the question of the project. A large community ruleset gives real extra detection: path traversal, which C1 missed completely, becomes visible. It has a clear price in load time and memory, but a small price in CPU and none in application latency. The OTX indicators are very cheap, but they are narrow: they detect exactly the indicators we put into the rule file. For that reason, their value depends on how fresh and how wide the feed is and how often we update, and our experiment does not measure this. We therefore do not claim that continuous updates improve detection by some percentage. What we can say is that the update path works, that it is fast (about 2.5 minutes), and that its cost is small.")
body("The main limitations are the following. (1) The attack set has only 33 requests and we wrote it ourselves. It is useful for comparing the three configurations, but the percentages are not general detection rates. (2) C1 is intentionally very small, so the step from C1 to C2 looks larger than the step from a real production rule set to Emerging Threats. (3) The listed OTX test is circular by design, and our rule file contains only 300 domains, so most OTX domains are not loaded. (4) Every resource number is the median of only three runs in one environment, and absolute CPU values are only meaningful relative to each other. (5) The load generator is limited by Juice Shop, so we do not know how Suricata behaves at higher traffic. (6) The update delay is the delay of our own fetch and load steps, measured once. (7) In an earlier test, one OTX request was not detected in C3 and we could not reproduce it in the final run, so we report the final run. (8) We ran Suricata in IDS mode only. We did not test blocking in inline IPS mode.")
h1("VI. CONCLUSION")
body("We built a small laboratory to measure what threat intelligence adds to an intrusion detection system and what it costs. In our tests, the Emerging Threats rules raised the detection of our attack set from 21% to 36%, with no false alarm in 300 benign requests, but they also made rule loading about five times slower and idle memory about seven times larger. The 500 OTX indicator rules did not change the detection of attacks and cost almost nothing, but they detected only the indicators that were loaded. Together, these results show that local rules, signature rules and indicator rules cover different parts of the problem. As future work, we will use a larger and independent attack set, a load generator that can reach the limit of Suricata, more threat feeds and inline IPS mode.")

d.save(OUT); print("saved",OUT)
