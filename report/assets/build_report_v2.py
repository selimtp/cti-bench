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

def rewrite(p,parts,size=None):
    if isinstance(parts,str): parts=[(parts,False)]
    for r in list(p._p.findall(qn('w:r'))): p._p.remove(r)
    for t,b in parts:
        r=p.add_run(t)
        if b: r.bold=True
        if size: r.font.size=Pt(size)
B=lambda t:(t,True); N=lambda t:(t,False)
def find(prefix):
    for p in P:
        if p.text.strip().startswith(prefix): return p
    raise KeyError(prefix)

# ---- the earlier text is kept; only "I/My" -> "we/our" ----
rewrite(find("Abstract"),[("Abstract—",True),("Cloud-Delivered Security Services (CDSS) improve network protection with continuously updated threat intelligence instead of a fixed local rule set [1]. Our goal is to measure how much that actually helps inside a controlled Google Cloud environment. The laboratory is a vulnerable on purpose web application watched by Suricata, an open source intrusion detection system [2]. Three configurations are compared: a minimal local rule set, the same set plus continuously updated Emerging Threats rules, and a third that adds indicators from a threat exchange. The same attacks and the same traffic run against all three, so detection rates, false positives, update delay and resource cost can be compared on equal terms. In our tests, the Emerging Threats rules raised the detection of our attack set from 21% to 36% with no false alarms in 300 benign requests, but they made rule loading 5 to 14 times slower and idle memory 7 to 11 times larger. The indicator rules detected only the indicators that we loaded.",True)])
rewrite(find("What I want"),"What we want to build is a scaled down equivalent of that idea, using open tools: Suricata [2], its update utility [3] and a community threat exchange such as AlienVault OTX [4]. This will not catch a genuinely unknown attack, and we do not claim this. What it should shorten is the gap between the moment a threat becomes publicly known and the moment our own sensor can recognize it. We want to measure how much the gap narrows and how much throughput cost is.")
rewrite([p for p in P if "STUDY: CTI-BENCH" in p.text][0],[B("III. OUR STUDY: CTI-BENCH")])
rewrite(find("My laboratory"),"Our laboratory is built in a Google Cloud Platform (GCP) environment. The system consists of two virtual machines running in a private cloud network. We created these machines using Terraform so that the whole setup can be easily rebuilt.")
rewrite(find("The first virtual machine"),"The first virtual machine is the Target VM. It hosts a OWASP Juice Shop [5], a Node.js web application that is vulnerable on purpose. This application runs inside a Docker container. Next to it, we mounted Suricata in Intrusion Detection System (IDS) mode to watch the application's network traffic. At the same time, Suricata pulls dynamic rule updates from external threat intelligence providers like Emerging Threats and AlienVault OTX.")
rewrite(find("The second virtual machine"),"The second virtual machine is the Traffic Generator VM. Its job is to generate normal traffic and launch real attacks against Target VM. To keep the environment secure, the lab is not open to the public internet. Firewall rules only allow traffic from the traffic generator and our IP. To save time and reduce cloud costs, we test and debug everything locally with Docker Compose before deploying to GCP. Figure 1 illustrates this architecture and the interaction between cloud components. ")
rewrite(find("To measure the impact"),[N("To measure the impact of Cloud-Delivered Security Services, we compare three different configurations. "),B("C1"),N(" is a minimal local rule set written by hand. "),B("C2"),N(" adds the Emerging Threats Open ruleset, which suricata-update pulls by default [3]. "),B("C3"),N(" adds IP and domain indicators from AlienVault OTX [4]. We evaluate these configurations in three steps:")])
rewrite(find("Functional Verification"),[B("Functional Verification:"),N(" First, we use a single, hand written local rule (C1) to check if Suricata successfully triggers an alert when normal traffic hits the target port. This proves that the Docker network routing and IDS monitoring are working.")])
rewrite(find("Live Attack Scenario"),[B("Live Attack Scenario:"),N(" Second, we test signature detection by launching real attacks against the vulnerable application. We use tools like sqlmap and OWASP ZAP to generate live application layer attacks (e.g., SQL injection). We compare how C1, C2, and C3 react to these live attacks.")])
rewrite(find("Threat Intelligence Scenario"),[B("Threat Intelligence Scenario:"),N(" Third, we test the external threat indicators. Since the traffic we generate ourselves will never appear in a global feed, we cannot test OTX (C3) with our own live attacks. For that, we replay public captures of real traffic. Labeled safe traffic supplies the baseline that makes a false positive measurable at all.")])
rewrite(find("Suricata outputs EVE"),"Suricata outputs EVE JSON logs, which we compare against labeled traffic to calculate detection and false-positive rates for each setup. We measure system overhead in these runs: the rule update delay, plus CPU, memory, and packet loss under high traffic. Every test is repeated multiple times, and we report the median score instead of single best or worst cases.")
rewrite(find("The result is a cloud"),"The result is a cloud laboratory anyone can rebuild, attack scripts included, plus a comparison of C1, C2 and C3 that states plainly what the added intelligence buys, where it stops helping and what it costs. If time allows, we will also try Suricata in inline IPS mode. Schedule: weeks 1 to 3 study and local laboratory, 4 to 6 C1 and the traffic sets, 7 to 9 C2 and C3, 10 to 11 migration to GCP and repeated runs, 12 to 14 analysis and writing.")
T_BODY=copy.deepcopy(find("What we want")._p)
T_H1=copy.deepcopy([p for p in P if p.text.startswith("IV")][0]._p)
T_H2=copy.deepcopy(find("A. System")._p)
refs_h=find("REFERENCES")
anchor=refs_h._p
from docx.text.paragraph import Paragraph
def new_par(tpl,parts,size=None,align=None,first_indent=True,keep_next=False):
    el=copy.deepcopy(tpl); p=Paragraph(el,d.paragraphs[0]._parent); rewrite(p,parts,size=size)
    anchor.addprevious(el)
    if align is not None: p.alignment=align
    if not first_indent: p.paragraph_format.first_line_indent=Pt(0)
    if keep_next: p.paragraph_format.keep_with_next=True
    return p
def body(text): return new_par(T_BODY,text)
def h1(t): return new_par(T_H1,[B(t)])
def h2(t): return new_par(T_H2,[B(t)])
def fig(path,label,text,width_in=3.2):
    p=new_par(T_BODY,"",align=WD_ALIGN_PARAGRAPH.CENTER,first_indent=False,keep_next=True)
    p.paragraph_format.space_after=Pt(2); p.add_run().add_picture(path,width=Inches(width_in))
    c=new_par(T_BODY,[B(label+" "),N(text)],size=8,first_indent=False); c.paragraph_format.space_after=Pt(6)
def table(label,title,header,rows,widths,FS=7,bold_first_col=True):
    c=new_par(T_BODY,[N(label+"\n"),N(title)],size=8,align=WD_ALIGN_PARAGRAPH.CENTER,first_indent=False,keep_next=True)
    c.paragraph_format.space_after=Pt(3)
    t=d.add_table(rows=1+len(rows),cols=len(header)); t.style="Table Grid"; t.alignment=1; t.autofit=False
    lay=OxmlElement("w:tblLayout"); lay.set(qn("w:type"),"fixed"); t._tbl.tblPr.append(lay)
    for j,wd in enumerate(widths): t.columns[j].width=Inches(wd)
    for j,h in enumerate(header):
        cell=t.rows[0].cells[j]; cell.text=""; r=cell.paragraphs[0].add_run(h); r.bold=True; r.font.size=Pt(FS)
    for i,row in enumerate(rows,1):
        for j,v in enumerate(row):
            cell=t.rows[i].cells[j]; cell.text=""; r=cell.paragraphs[0].add_run(v); r.font.size=Pt(FS)
            if j==0 and bold_first_col: r.bold=True
    for row in t.rows:
        for j,cell in enumerate(row.cells):
            cell.width=Inches(widths[j]); pf=cell.paragraphs[0].paragraph_format; pf.keep_with_next=True; pf.space_after=Pt(1); pf.space_before=Pt(1)
            cell.paragraphs[0].alignment=WD_ALIGN_PARAGRAPH.LEFT if j==0 else WD_ALIGN_PARAGRAPH.CENTER
    anchor.addprevious(t._tbl)
    sp=new_par(T_BODY,"",size=4,first_indent=False); sp.paragraph_format.space_after=Pt(2)
Lr=L["resources"]; Gr=G["resources"]; A=L["app_layer"]
mv=lambda R,c,k,f=1,dg=1: f"{R[c][k]['median']*f:.{dg}f}"
pct=lambda dn:f"{dn[0]}/{dn[1]} ({100*dn[0]/dn[1]:.0f}%)"
rewrite([p for p in P if p.text.startswith("IV")][0],[B("IV. EXPECTED OUTCOMES AND SCHEDULE")])

h1("V. PROGRESS AND CHANGES FROM THE PLAN")
body("Since the project description, we built the laboratory and ran all tests. This section shows what is finished and what changed from the plan in Section III.")
body([B("Finished: "),N("the Docker Compose laboratory with Juice Shop and Suricata; the three configurations C1, C2 and C3; a labeled test set with 33 attacks and 300 benign requests; the OTX test with domain requests; the scripts that measure detection, false positives and resource cost; and the Terraform code for GCP. We ran the complete test suite on a local computer and on a GCP virtual machine.")])
body([B("Changes: "),N("(1) We use one GCP virtual machine, not two. The traffic generator is a container next to the target, so Figure 1 shows the planned design, and the generator was not a separate VM in our runs. The VM has no public IP address, because our project does not allow external addresses, and we connect through Identity-Aware Proxy. (2) We send attacks with our own Python scripts instead of sqlmap and OWASP ZAP, because we need an ID on every request to match it with an alert. (3) We could not use public captures of real traffic for OTX. Instead, we send requests to OTX domains by setting the Host header. (4) We use 500 OTX rules (300 domains and 200 IP addresses) from the pulses we subscribe to.")])
body([B("Problems we solved: "),N("Suricata ignored our packets at first, because Docker network cards use checksum offloading, so we turned off checksum validation. The Emerging Threats HTTP rules did not fire on port 3000 until we added this port to the HTTP ports setting. Suricata cannot reload rules while it runs with a fixed rule file, so every configuration starts with a fresh container. Our first GCP run was not valid, because three test runs started at the same time and their alerts were mixed. We added a lock to the script, repeated the whole run on a clean VM, and the results in this report come from that run.")])

h1("VI. EXPERIMENTAL RESULTS")
h2("A. Test Environment")
body("We ran the full test suite in two environments. The first one is a local computer (AMD Ryzen 7 7735HS, WSL2 with 16 virtual CPUs and 6.6 GB RAM, Docker 29.6.2). The second one is the GCP virtual machine (e2-standard-2 with 2 vCPUs of an Intel Xeon 2.2 GHz, 7.8 GB RAM, Docker 29.10.0). We used Suricata 8.0.7 and the Emerging Threats Open snapshot of 14 November 2026 (53,494 active rules) in both. The resource tests send a constant load of 50 requests per second on the local computer and 38 requests per second on GCP, which is 70% of what Juice Shop can handle on that VM.")
h2("B. Detection of Attacks")
table("TABLE I","DETECTION AND FALSE ALARMS (SAME ON BOTH ENVIRONMENTS)",["Config.","Rules","Attacks detected","False alarms (300 benign)"],[["C1","3","7/33 (21%)","0"],["C2","53,494","12/33 (36%)","0"],["C3","53,994","12/33 (36%)","0"]],[0.5,0.65,1.0,1.1])
body("Table I shows that C1 detects 7 of our 33 attack requests (21%), while C2 and C3 detect 12 (36%). So the Emerging Threats rules add 5 detections. C3 gives the same result as C2, because the OTX rules look for domains and IP addresses, not for attack payloads. None of the configurations raised an alarm for the 300 benign requests, which include search texts with special characters such as O'Brien and \"fish & chips\". The GCP VM gave exactly the same detection numbers as the local computer, so the detection results are repeatable.")
fig(f"{FIG}/fig1_detection_by_category.png","Fig. 2.","Detection per attack category. A gray bar is the number of requests we sent in the category (n). A colored bar and the number above it show how many of these requests the configuration detected.")
body("Figure 2 shows where the extra detections come from. Most of the gain is in path traversal (0 of 5 in C1 and 3 of 5 in C2 and C3). One more SQL injection in the URL and one command injection are also found. XSS (3 of 8) and SQL injection in the request body (2 of 8) do not change. Even with 53,000 rules, 21 of 33 attacks stay undetected, so a large rule set does not mean full coverage.")
fig(f"{FIG}/fig2_detecting_ruleset.png","Fig. 3.","Which rules detected the 33 attack requests. The number in each part is a number of requests.")
body("Figure 3 separates the detections by the rules that caused them. In C2 and C3, 4 attacks are found only by our local rules, 5 only by Emerging Threats rules and 3 by both. So the two sources help each other: Emerging Threats does not replace the local rules, and our three simple rules still find attacks that the large rule set misses.")
h2("C. Threat Intelligence Indicators")
fig(f"{FIG}/fig3_cti_scenarios.png","Fig. 4.","Requests to malicious domains detected (20 requests per test). The label above a bar shows detected requests out of 20.")
body("Figure 4 shows the OTX test. Without the OTX rules (C2), the 20 listed domains are not detected (0 of 20). With the OTX rules (C3), all 20 are detected. But the 20 OTX domains that we did not load are not detected in C3 either (0 of 20). We made the listed test from the same indicators that we loaded, so 20 of 20 only proves that the mechanism works. The not-loaded result is more important: an indicator rule can only find what is in the rule file. No false alarm appeared in this test. The results are the same on GCP.")
body("Bringing OTX indicators into the sensor took 134 seconds for fetching 23 pulses and converting 500 rules (one measurement), plus 11 seconds (local) or 24 seconds (GCP) for Suricata to load the rules. So a new indicator reaches the sensor in about 2.5 minutes after we start the update. This is the delay of our own update path. It does not include the time between the first public report of a threat and its appearance in the OTX pulses.")
h2("D. Resource Cost")
rows=[]
for k,t,f,dg in [("load_time_ms","Rule load (s)",1e-3,1),("idle_mem_mib","Idle memory (MiB)",1,1),("avg_mem_mib","Memory, load (MiB)",1,1),("avg_cpu_pct","CPU (% of a core)",1,2),("drop_pct","Packet drop (%)",1,3)]:
    rows.append([t,"Local"]+[mv(Lr,c,k,f,dg) for c in ["C1","C2","C3"]])
    rows.append(["","GCP"]+[mv(Gr,c,k,f,dg) for c in ["C1","C2","C3"]])
table("TABLE II","RESOURCE COST, MEDIAN OF 3 RUNS",["Metric","Env.","C1","C2","C3"],rows,[1.15,0.5,0.52,0.52,0.52],FS=6.8,bold_first_col=False)
body(f"Table II and Figure 5 show the cost. On the local computer, moving from C1 to C2 makes the rule load time {mv(Lr,'C2','load_time_ms',1e-3)} s instead of {mv(Lr,'C1','load_time_ms',1e-3)} s and idle memory {mv(Lr,'C2','idle_mem_mib')} MiB instead of {mv(Lr,'C1','idle_mem_mib')} MiB. The average CPU of the Suricata container doubles from {mv(Lr,'C1','avg_cpu_pct')}% to {mv(Lr,'C2','avg_cpu_pct')}% of one core. The pattern is the same on GCP, but the numbers are different: loading takes {mv(Gr,'C2','load_time_ms',1e-3)} s instead of {mv(Gr,'C1','load_time_ms',1e-3)} s (14 times longer), idle memory is {mv(Gr,'C2','idle_mem_mib')} MiB instead of {mv(Gr,'C1','idle_mem_mib')} MiB, and CPU goes from {mv(Gr,'C1','avg_cpu_pct')}% to {mv(Gr,'C2','avg_cpu_pct')}%. The GCP VM loads the rules two times slower than the local computer, because it has two slower CPUs.")
fig(f"{FIG}/fig4_resource_cost.png","Fig. 5.","Resource cost of C1, C2 and C3 in both environments. Each bar is the median of 3 runs and the number above it is the median value. The black dots are the single runs.")
body("In Figure 5, the dots are close to the bars, so the repeated runs agree well. The OTX rules add almost nothing on top of C2. Their difference is smaller than the difference between single runs, and C3 needs only 1.6 to 3.6 MiB more idle memory. The packet drop is a special case. On the local computer, about 0.12% of the packets are dropped in all three configurations, including C1 with only three rules. On GCP, no packet was dropped in any run. So the drops do not depend on the number of rules, and they probably come from the virtual network of WSL2. We do not compare request latency, because on GCP it changes a lot between runs (the average is between 20 and 165 ms), as the load is close to the limit of Juice Shop. This load also means that our tests do not show the point where Suricata itself starts to lose packets.")
h2("E. Rule Age")
body("To understand where the benefit of C2 comes from, we looked at the age of the rules. The four Emerging Threats rules that fired in our tests were created in 2010 (XSS script tag, SELECT VERSION in URI, and a response-based 403 rule) and in 2023 (/etc/passwd in URI). The median age of the 7,303 web rules in the ruleset is about 16 years, and only 21 of them (0.3%) were written in the 30 days before our snapshot. So in our tests, the gain of C2 comes from old, general rules and not from fresh updates.")

h1("VII. DISCUSSION AND LIMITATIONS")
body("Our results give a mixed answer to the question of the project. A large community ruleset gives real extra detection: path traversal, which C1 missed completely, becomes visible. It has a clear price in rule load time and memory, and a smaller price in CPU. The OTX indicators are very cheap, but they are narrow: they detect exactly the indicators we put into the rule file. For that reason, their value depends on how fresh and how wide the feed is and how often we update, and our experiment does not measure this. We therefore do not claim that continuous updates improve detection by some percentage. What we can say is that the update path works, that it is fast (about 2.5 minutes), and that its cost is small.")
body("The main limitations are the following. (1) The attack set has only 33 requests and we wrote it ourselves. It is useful for comparing the three configurations, but the percentages are not general detection rates. (2) C1 is intentionally very small, so the step from C1 to C2 looks larger than the step from a real production rule set to Emerging Threats. (3) The listed OTX test is circular by design, and our rule file contains only 300 domains, so most OTX domains are not loaded. (4) Every resource number is the median of only three runs, and absolute CPU values are only meaningful inside one environment. (5) The load generator is limited by Juice Shop, so we do not know how Suricata behaves at higher traffic. (6) The update delay is the delay of our own fetch and load steps, measured once. (7) In an earlier test, one OTX request was not detected in C3 and we could not reproduce it in the final runs, so we report the final runs. (8) We ran Suricata in IDS mode only. We did not test blocking in inline IPS mode.")
h1("VIII. CONCLUSION")
body("We built a small laboratory to measure what threat intelligence adds to an intrusion detection system and what it costs. In our tests, the Emerging Threats rules raised the detection of our attack set from 21% to 36%, with no false alarm in 300 benign requests. The same result came from a local computer and a GCP virtual machine. The price was a rule load time 5 to 14 times longer and idle memory 7 to 11 times larger, depending on the machine. The 500 OTX indicator rules did not change the detection of attacks and cost almost nothing, but they detected only the indicators that were loaded. Together, these results show that local rules, signature rules and indicator rules cover different parts of the problem. As future work, we will use a larger and independent attack set, a load generator that can reach the limit of Suricata, more threat feeds and inline IPS mode.")
d.save(OUT); print("saved",OUT)
