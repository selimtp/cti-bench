# Builds the final paper: the v4 text (CTI-Bench_report_v3.docx == v4 content) is kept,
# the pilot is renamed, and the final study (Sections VIII-X) is added.
# usage: python build_report_final.py <in.docx> <out.docx> <figdir>
import copy, sys
import docx
from docx.shared import Pt, Inches
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.text.paragraph import Paragraph

IN, OUT, FIG = sys.argv[1:4]
d = docx.Document(IN)
P = list(d.paragraphs)

def find(prefix):
    for p in P:
        if p.text.strip().startswith(prefix):
            return p
    raise KeyError(prefix)

def rewrite(p, parts, size=None):
    if isinstance(parts, str):
        parts = [(parts, False)]
    for r in list(p._p.findall(qn('w:r'))):
        p._p.remove(r)
    for t, b in parts:
        r = p.add_run(t)
        if b: r.bold = True
        if size: r.font.size = Pt(size)

B = lambda t: (t, True)
N = lambda t: (t, False)

T_BODY = copy.deepcopy(find("What we want")._p)
T_H1 = copy.deepcopy(find("V. PROGRESS")._p)
T_H2 = copy.deepcopy(find("A. Test Environment")._p)
T_REF = copy.deepcopy(find("[11]")._p)

class Anchor:
    """Inserts new elements before (mode 'before') or after (mode 'after') an element."""
    def __init__(self, el, mode="before"):
        self.el, self.mode = el, mode
    def put(self, new):
        if self.mode == "before":
            self.el.addprevious(new)
        else:
            self.el.addnext(new); self.el = new

anchor = None
def new_par(tpl, parts, size=None, align=None, first_indent=True, keep_next=False):
    el = copy.deepcopy(tpl); p = Paragraph(el, d.paragraphs[0]._parent); rewrite(p, parts, size=size)
    anchor.put(el)
    if align is not None: p.alignment = align
    if not first_indent: p.paragraph_format.first_line_indent = Pt(0)
    if keep_next: p.paragraph_format.keep_with_next = True
    return p
def body(parts): return new_par(T_BODY, parts)
def h1(t): return new_par(T_H1, [B(t)], keep_next=True)
def h2(t): return new_par(T_H2, [B(t)], keep_next=True)
def fig(path, label, text, width_in=3.3):
    p = new_par(T_BODY, "", align=WD_ALIGN_PARAGRAPH.CENTER, first_indent=False, keep_next=True)
    p.paragraph_format.space_after = Pt(2); p.paragraph_format.space_before = Pt(6)
    p.add_run().add_picture(path, width=Inches(width_in))
    c = new_par(T_BODY, [N(label + " "), N(text)], size=8, first_indent=False)
    c.paragraph_format.space_after = Pt(8)
def table(label, title, header, rows, widths, FS=7, bold_last=False, align_first_left=True):
    c = new_par(T_BODY, [N(label)], size=8, align=WD_ALIGN_PARAGRAPH.CENTER, first_indent=False, keep_next=True)
    c.paragraph_format.space_after = Pt(0); c.paragraph_format.space_before = Pt(6)
    c2 = new_par(T_BODY, [N(title)], size=8, align=WD_ALIGN_PARAGRAPH.CENTER, first_indent=False, keep_next=True)
    c2.paragraph_format.space_after = Pt(3)
    t = d.add_table(rows=1 + len(rows), cols=len(header)); t.style = "Table Grid"; t.alignment = 1; t.autofit = False
    lay = OxmlElement("w:tblLayout"); lay.set(qn("w:type"), "fixed"); t._tbl.tblPr.append(lay)
    for j, wd in enumerate(widths): t.columns[j].width = Inches(wd)
    for j, h in enumerate(header):
        cell = t.rows[0].cells[j]; cell.text = ""; r = cell.paragraphs[0].add_run(h); r.bold = True; r.font.size = Pt(FS)
    for i, row in enumerate(rows, 1):
        for j, v in enumerate(row):
            cell = t.rows[i].cells[j]; cell.text = ""; r = cell.paragraphs[0].add_run(v); r.font.size = Pt(FS)
            if bold_last and i == len(rows): r.bold = True
    for i, row in enumerate(t.rows):
        for j, cell in enumerate(row.cells):
            cell.width = Inches(widths[j]); pf = cell.paragraphs[0].paragraph_format
            pf.keep_with_next = i < len(t.rows) - 1; pf.space_after = Pt(1); pf.space_before = Pt(1)
            pf.first_line_indent = Pt(0)
            cell.paragraphs[0].alignment = WD_ALIGN_PARAGRAPH.LEFT if (j == 0 and align_first_left) else WD_ALIGN_PARAGRAPH.CENTER
    anchor.put(t._tbl)
    sp = new_par(T_BODY, "", size=4, first_indent=False); sp.paragraph_format.space_after = Pt(4)

# ---------------------------------------------------------------- Abstract, keywords
rewrite(find("Abstract"), [B("Abstract—Cloud-Delivered Security Services (CDSS) improve network protection with continuously updated threat intelligence instead of a fixed local rule set [1]. We measure what this updating adds to an intrusion detection system and what it costs, in a laboratory on Google Cloud. A traffic generator sends about 10,000 labeled requests (payload attacks, 2,133 CVE probes, malicious and popular domains, and normal requests) to a web application, three times. The same traffic is checked by Suricata [2] with Emerging Threats rule sets of four ages (2017, 2023, 2025 and 2026), with old and fresh AlienVault OTX indicators, and live by Google Cloud IDS. A rule set frozen in 2023 detected 498 of 3,979 attacks, while the current one detected 946. Most of this gain came from one generic rule and from new CVE rules. Fresh OTX indicators added only 28 detections of 1,000 malicious domains, with one false alarm in 1,000 popular sites, but they made peak memory 1.6 times larger. Cloud IDS detected a similar total (982) with twice as many CVE-specific detections, but it costs 10 to 20 times more per month than a self-managed sensor. A test with 11 really vulnerable applications showed that current rules alert almost the same whether the target is vulnerable or not. So regular rule updates give most of the value, while indicator feeds and a managed service add smaller and more expensive parts.")])
rewrite(find("Keywords"), [B("Keywords—cloud delivered security services, intrusion detection, Suricata, threat intelligence, rule age, Google Cloud IDS")])

# ---------------------------------------------------------------- Related works: one added paragraph
anchor = Anchor(find("In short")._p, "after")
body("For the final study, we also used six more papers. Sharafaldin et al. [12] built the CIC-IDS2017 dataset, which we replay to test old attacks, and Engelen et al. [13] showed that some of its labels and flows are wrong, so we read our results on it with care. Li et al. [14] compared open and commercial threat intelligence feeds and found that they share few indicators and have limited coverage. Bouwman et al. [15] found that commercial feeds barely overlap with open feeds, even for the same threat actors. These studies judge the feeds themselves, not inside an IDS. Modi et al. [16] surveyed where an IDS can be placed in a cloud, and Tounsi and Rais [17] surveyed technical threat intelligence such as indicators of compromise. Table VII in Section IX compares all these studies with our work.")

# ---------------------------------------------------------------- pilot renamed
rewrite(find("VI. EXPERIMENTAL RESULTS"), [B("VI. PILOT STUDY RESULTS")])
anchor = Anchor(find("VI. PILOT STUDY")._p, "after")
body("This section is the pilot study of our progress report. It used the three configurations of Section III: C1 (three hand-written rules), C2 (Emerging Threats) and C3 (C2 with 500 OTX rules). Its limitations, listed in Section VII, shaped the final study in Sections VIII and IX.")
rewrite(find("VII. DISCUSSION AND LIMITATIONS"), [B("VII. DISCUSSION AND LIMITATIONS OF THE PILOT")])

# ---------------------------------------------------------------- remove old conclusion
old_h = find("VIII. CONCLUSION"); old_b = find("We built a small laboratory")
refs_h = find("REFERENCES")
old_h._p.getparent().remove(old_h._p); old_b._p.getparent().remove(old_b._p)
anchor = Anchor(refs_h._p, "before")

# ================================================================= VIII. FINAL STUDY
h1("VIII. FINAL STUDY DESIGN")
body("After the pilot, we changed the laboratory so that each limitation in Section VII is answered by a change in the design. We use a separate generator VM (limitation 8), a large attack set from public sources (limitation 1), the same rule set at different ages instead of the minimal C1 (limitation 2), indicators that we did not choose ourselves (limitation 3) and three repetitions of the whole traffic (limitation 4). We also added a commercial cloud IDS on the same traffic, and a test with really vulnerable applications, because the pilot target, Juice Shop, is not vulnerable to most CVE probes.")

h2("A. Laboratory")
body("We now use the two virtual machines of Fig. 1, both created with Terraform in the europe-west4 region of GCP. The target VM (e2-standard-4, 4 vCPUs, 16 GB RAM) runs Juice Shop [5] on port 80. The generator VM (e2-standard-2) sends all traffic. The VMs have no public IP address. They reach the internet through Cloud NAT, and we connect to them through Identity-Aware Proxy. In addition, Packet Mirroring copies the traffic of the target to a Google Cloud IDS endpoint [18], which uses the threat engine of Palo Alto Networks. This gives us a commercial, continuously updated service, which is the CDSS idea [1], on exactly the same traffic as Suricata.")

h2("B. Traffic")
body("One run sends about 10,000 requests: (a) 846 payload attacks from SecLists [23] in five categories: XSS (200), SQL injection in the URL (150) and in the request body (96), path traversal (200) and command injection (200); (b) 2,133 CVE probes, which are all nuclei templates [19] that need one HTTP request, for CVEs from 2000 to 2026; (c) 1,000 requests to malicious domains from URLhaus [20], with the domain in the Host header: 323 domains listed before 16 November, when we made the old OTX rules, and 677 domains listed after this date; (d) 6,000 benign requests: 5,000 normal Juice Shop requests and 1,000 requests to the most popular domains of the Tranco list [21], which measure the false alarms of indicator rules. We ran this traffic three times.")
body("As in the pilot, every request goes through a small proxy. It opens one TCP connection per request and logs the request ID, the source port and the time, so every alert can be matched to exactly one request. We also replayed the Monday (benign) and Thursday (web attacks) captures of CIC-IDS2017 [12] to test old attacks and false alarms on a large amount of real normal traffic.")

h2("C. Configurations")
body("In the pilot, C1 was very small on purpose, so the step from C1 to C2 was larger than a real update. In the final study we compare the same rule set at different ages instead. We took the Emerging Threats Open snapshot of 14 November 2026 [25] and kept only the rules created before a date (Table III). For example, ET-2023 is a sensor that was installed in November 2023 and never updated, and ET-2017 has the age of the CIC-IDS2017 traffic. ET-2026 is the same snapshot as C2 of the pilot, and ET-2026 + OTX (Nov) is the pilot's C3. ET-2026 + OTX (Dec) adds fresh indicators: on 5 December we downloaded 3,000 OTX pulses and converted all 80,099 domains and 14,799 IPv4 addresses into 94,898 rules, without the 500-rule limit of the pilot. Cloud IDS is our seventh configuration.")
table("TABLE III", "CONFIGURATIONS OF THE FINAL STUDY", ["Name", "Content", "Rules"], [
    ["ET-2017", "ET rules created before 6 Jul 2017", "15,189"],
    ["ET-2023", "ET rules created before 14 Nov 2023", "33,962"],
    ["ET-2025", "ET rules created before 14 Nov 2025", "46,639"],
    ["ET-2026", "Full ET snapshot, 14 Nov 2026 (pilot C2)", "53,492"],
    ["ET-2026 + OTX (Nov)", "ET-2026 + 500 OTX rules of 16 Nov (pilot C3)", "53,992"],
    ["ET-2026 + OTX (Dec)", "ET-2026 + 94,898 OTX rules of 5 Dec", "148,390"],
    ["Cloud IDS", "Google Cloud IDS, Palo Alto engine, live", "–"],
], [1.05, 1.75, 0.55])

h2("D. Vulnerable Applications")
body("Juice Shop is not vulnerable to most CVE probes, so a rule that looks at the answer of the server may not fire. To test this, we ran 11 vulnerable applications from Vulhub [22] on the target VM: Elasticsearch, Drupal, Jenkins, Apache Flink, Nacos, Apache Druid, aiohttp, Langflow, Next.js, Gotenberg and nginx-ui. An HAProxy server in front of them sends each request to the right application by its Host header. We sent the nuclei template of the CVE of each application three times to the vulnerable application and three times to Juice Shop, so each target received 33 probes. Nuclei confirmed that the exploit worked on 9 of the 11 applications (not on Elasticsearch and Drupal).")

h2("E. Measurement")
body("The generator captures all traffic of a run into a pcap file (54 MB). We then run Suricata 8.0.7 with each rule set offline on the same pcap, so all rule sets see exactly the same packets. For each rule set we measure the rule load time, the time to process the pcap and the peak memory. Cloud IDS can only inspect live traffic, so we take its alerts from its threat log of the live runs and match them by source port and time in the same way. A request counts as detected if it has a strict alert, which means an alert that is not only informational: we ignore the ET INFO, POLICY and HUNTING categories and similar ones. A CVE probe counts as CVE-specific when the alert names the CVE of the probe. We report the median of the three runs, and the minimum and maximum when they are different.")

# ================================================================= IX. RESULTS
h1("IX. TEST RESULTS AND DISCUSSION")
h2("A. Detection and Rule Age")
table("TABLE IV", "DETECTION, MEDIAN OF 3 RUNS (STRICT ALERTS)",
      ["Config.", "Attacks (3,979)", "CVE probes (2,133)", "CVE-specific", "False alarms (6,000)"], [
    ["ET-2017", "410 (10.3%)", "343", "7", "0"],
    ["ET-2023", "498 (12.5%)", "412", "58", "0"],
    ["ET-2025", "927 (23.3%)", "795", "116", "0"],
    ["ET-2026", "946 (23.8%)", "814", "135", "0"],
    ["+ OTX (Nov)", "946 (23.8%)", "814", "135", "0"],
    ["+ OTX (Dec)", "974 (24.5%)", "814", "135", "1"],
    ["Cloud IDS", "982 (24.7%)", "787", "272", "0"],
], [0.75, 0.75, 0.68, 0.58, 0.64], FS=6.8)
body("Table IV shows the main result: the age of the rules matters most. ET-2017 detects 410 attacks (10.3%) and ET-2023 detects 498 (12.5%), while ET-2025 detects 927 (23.3%) and the current ET-2026 detects 946 (23.8%). So a sensor that was not updated for three years finds only about half of what an updated sensor finds. The large step is between ET-2023 and ET-2025: the detected CVE probes rise from 412 to 795, and path traversal from 9 to 45 of 200. One more year of updates (ET-2025 to ET-2026) adds only 19 CVE detections, but almost all of them come from rules for new CVEs of 2025 and 2026. The 500 old OTX rules change nothing for attacks, as in the pilot. No ET configuration raised a strict alert for the 5,000 normal requests; only informational alerts appeared, on 6 to 10 requests.")
fig(f"{FIG}/fig1_detection_by_category.png", "Fig. 6.", "Detection per attack category, median of 3 runs. A line next to a marker shows the minimum and maximum of the runs. ET-2026 + OTX (Nov) gives the same result as ET-2026 and is not shown.")
body("Fig. 6 shows where the configurations differ. All Suricata rule sets detect the same 48 of 200 XSS attacks, and no configuration detects any of our command injections. Cloud IDS is clearly better on SQL injection (50 against 15 of 150 in the URL, 28 against 4 of 96 in the body) and on XSS (67 against 48 of 200). For path traversal it is only a little better (50 against 45 of 200).")

h2("B. CVE Probes by Year and Rule Age")
fig(f"{FIG}/fig2_cve_by_year.png", "Fig. 7.", "Detected CVE probes by the year of the CVE, median of 3 runs. The number under a year is the number of templates.")
body("Fig. 7 breaks the CVE probes down by the year of the CVE. For CVEs of 2014 and older, the newer rule sets detect 83% of the probes, against 24% for ET-2023. This difference does not come from new CVE rules: one generic rule, \"/etc/passwd in URI\" (sid 2049400, created on 29 November 2023), fires on all probes that try to read this file. For new CVEs, the detection falls for every configuration. Only 15.6% of the probes for 2026 CVEs are detected by ET-2026, 10.7% by ET-2025 and 6.3% by ET-2023. So a sensor that is not updated becomes blind to the newest vulnerabilities first.")
fig(f"{FIG}/fig3_rule_age_curve.png", "Fig. 8.", "Detected CVE probes against the date of the rule set, in monthly steps, computed on a preliminary run with the same 2,133 templates. The dashed line leaves out sid 2049400.")
body("Fig. 8 shows the CVE probes against the date of the rule set. The curve is almost flat from 2017 to 2023 and jumps in late 2023. Without sid 2049400, the jump disappears and the curve rises slowly to 25%. In the first run, 281 of the 383 new detections between ET-2023 and ET-2025 come only from this one rule. So, as the pilot suggested (Section VI-E), a large part of the benefit of updates comes from a few general rules. The rest comes from many small CVE-specific rules, which are the only protection against new CVEs.")

h2("C. Suricata Versus Cloud IDS")
fig(f"{FIG}/fig4_suricata_vs_cloudids.png", "Fig. 9.", "Attack requests detected by both engines, by only one of them or by neither (Suricata ET-2026 and Cloud IDS, median of 3 runs).")
body("Cloud IDS detected 982 attacks (980 to 999 in the three runs), which is close to ET-2026 (946). But the two engines detect different requests (Fig. 9). Of the CVE probes, 20.6% are detected by both, 17.5% only by Suricata and 16.3% only by Cloud IDS. Together they detect 54.4%, against 38.2% for Suricata alone. Cloud IDS names the CVE of the probe in 272 cases, twice as often as ET-2026 (135). Suricata is better on old CVEs (Fig. 7), again because of the generic /etc/passwd rule, and on the malicious domains, where Cloud IDS detected only 2 to 3 requests. Cloud IDS raised no false alarm in the median run (0 to 2).")

h2("D. Vulnerable Target Versus Juice Shop")
fig(f"{FIG}/fig7_vulnerable_vs_juice.png", "Fig. 10.", "CVE probes with an alert when the same template is sent to the vulnerable application and to Juice Shop (33 probes each: 11 applications, 3 runs). The number above a bar is the number of probes.")
body("Fig. 10 compares the same probe sent to a vulnerable application and to Juice Shop. With ET-2026, 27 of the 33 probes to the vulnerable applications and 24 of the 33 probes to Juice Shop raised an alert. So for current rules the result hardly depends on the target. The reason is that most rules look only at the request: 95.6% (5,245 of 5,487) of the ET HTTP CVE rules in our snapshot are request-side rules. Old rules are different. ET-2017 alerts on 15 probes to the vulnerable applications and on none to Juice Shop, because the rules that fire look at the answer of the server, and only a vulnerable application gives this answer. Cloud IDS is in between (24 against 14). For our main test this means that Juice Shop makes the old rule sets look a little weaker than they are, but it does not change the result for current rules.")

h2("E. Fresh Threat Indicators")
fig(f"{FIG}/fig6_indicators.png", "Fig. 11.", "Requests to malicious URLhaus domains and to popular Tranco domains with a strict alert, median of 3 runs. ET-2026 + OTX (Nov) gives the same result as ET-2026.")
body("Fig. 11 shows the indicator test. The fresh OTX rules raise the detection of malicious domains listed before 16 November from 3 to 18 of 323, and of domains listed after this date from 17 to 30 of 677. Even with 94,898 indicator rules, more than 94% of the malicious domains are not detected. A separate check gives the same picture: of the 1,075 domains that URLhaus listed in the last 30 days, only 29 (2.7%) were in the fresh OTX data, and none were in the old 500 rules. The false alarms stay low in this test: 1 of the 1,000 popular Tranco domains raised a strict alert, and 18 of the top 20,000 Tranco domains are in the fresh OTX data. The pilot showed that indicator rules find only what is in the rule file. This test shows that, with an open feed, only a small part of what is really malicious is in the file, which agrees with Griffioen et al. [9] and Li et al. [14]. Bringing the fresh indicators into the sensor took about 5 minutes (284 s to download and convert, 26 s to load).")

h2("F. Old Attacks and Normal Traffic: CIC-IDS2017")
body("All rule sets detect exactly the same Thursday web attacks of CIC-IDS2017: 8 of 12 SQL injection flows, 16 of 625 XSS flows and 3 of 1,363 brute force flows. So rule updates add nothing for attacks that were already known in 2017. On the 249,213 benign Monday flows, the signature alerts stay almost the same (171 to 173), but the indicator-type alerts rise from 3 (ET-2017) to 6,095 (ET-2023 and newer). Almost all of them come from one JA3 rule (\"ET JA3 Hash - [Abuse.ch] Possible Adware\") and appear on 2.4% of the benign flows. So on real normal traffic, the price of indicator intelligence is false alarms. Some \"benign\" Thursday flows also carry port scan alerts, which matches the label errors that Engelen et al. [13] reported.")

h2("G. Resource Cost")
table("TABLE V", "RESOURCE COST ON THE SAME PCAP, MEDIAN OF 3 RUNS",
      ["Config.", "Rules", "Load (s)", "Processing (s)", "Peak memory (MiB)"], [
    ["ET-2017", "15,189", "6.4", "20.7", "412"],
    ["ET-2023", "33,962", "11.6", "38.1", "602"],
    ["ET-2025", "46,639", "14.6", "45.2", "724"],
    ["ET-2026", "53,492", "16.2", "48.2", "760"],
    ["+ OTX (Nov)", "53,992", "16.3", "48.5", "764"],
    ["+ OTX (Dec)", "148,390", "26.3", "68.3", "1,180"],
], [0.75, 0.62, 0.55, 0.72, 0.76], FS=6.8)
fig(f"{FIG}/fig5_cost.png", "Fig. 12.", "Rule load time, peak memory and processing time against the number of rules, median of 3 runs. A vertical line shows the minimum and maximum of the runs.")
body("Table V and Fig. 12 show the cost of the rule sets on the same pcap. The load time, the processing time and the memory grow almost linearly with the number of rules. ET-2026 needs 16.2 s to load and 760 MiB of memory, and the step from ET-2023 costs only 4.6 s and 158 MiB more. The fresh indicators raise the cost to 26.3 s and 1,180 MiB, which is 1.6 times the memory of ET-2026, for 28 more detections. The 500 old OTX rules add almost nothing, as in the pilot.")

h2("H. Cloud Cost")
table("TABLE VI", "ESTIMATED CLOUD COST OF THE LABORATORY",
      ["Resource", "Used", "Cost (USD)"], [
    ["Target VM (e2-standard-4)", "27.0 h", "3.99"],
    ["Generator VM (e2-standard-2)", "25.6 h", "1.89"],
    ["Pilot VM (e2-standard-2)", "1.4 h", "0.10"],
    ["Boot disks (140 GB)", "3.3 days", "0.67"],
    ["Cloud IDS endpoint", "5.2 h", "7.77"],
    ["Cloud IDS inspection", "< 0.3 GB", "0.02"],
    ["Cloud NAT gateway", "79.3 h", "0.62"],
    ["Cloud NAT data", "≈ 40 GB", "≈ 1.80"],
    ["Storage bucket, logging", "–", "< 0.05"],
    ["Total", "", "≈ 16.9"],
], [1.75, 0.8, 0.8], FS=6.8, bold_last=True)
body("Table VI estimates the cost of the whole laboratory from the lifetime of each resource in the GCP audit log and the public list prices [24]. The laboratory cost about 17 USD. Cloud IDS was on for only 5.2 of 79 hours, but it is 46% of the bill, because one endpoint costs 1.50 USD per hour. For one month (730 hours), a Suricata sensor on an e2-standard-2 VM costs about 54 USD (108 USD on an e2-standard-4 VM), while one Cloud IDS endpoint costs about 1,095 USD plus 0.07 USD per GB of inspected traffic. So the managed service is 10 to 20 times more expensive, before any traffic charge.")

h2("I. Comparison with Related Work")
Y, M = "✓", "–"
table("TABLE VII", "SCOPE OF RELATED WORK AND THIS WORK",
      ["Study", "IDS test", "Live attacks", "Rule ages", "CTI feeds", "Cloud IDS", "Cost"], [
    ["[6] 2012", Y, Y, M, M, M, Y],
    ["[7] 2022", Y, M, Y, M, M, M],
    ["[8] 2024", Y, M, Y, M, M, M],
    ["[9] 2020", M, M, M, Y, M, M],
    ["[10] 2022 (review)", M, M, M, M, Y, M],
    ["[11] 2026", Y, M, M, M, M, Y],
    ["[14] 2019", M, M, M, Y, M, M],
    ["[15] 2020", M, M, M, Y, M, M],
    ["[16] 2013 (survey)", M, M, M, M, Y, M],
    ["[17] 2018 (survey)", M, M, M, Y, M, M],
    ["This work", Y, Y, Y, Y, Y, Y],
], [0.86, 0.4, 0.5, 0.4, 0.4, 0.4, 0.37], FS=6.8, bold_last=True)
body("Table VII compares the scope of the earlier studies with our work. Earlier studies covered one or two of these questions at a time: IDS performance with a static rule set [6], [11], rule changes in offline data [7], [8], the quality of threat intelligence feeds without an IDS [9], [14], [15], and cloud security as a review or survey [10], [16], [17]. Our study is the only one in this table that tests rule sets of different ages, indicator feeds inside the IDS and a commercial cloud IDS on the same live traffic, and that also reports the resource and cloud cost.")

h2("J. Discussion")
body("Our project question was what continuously updated threat intelligence adds to an IDS and what it costs. Our results separate three kinds of intelligence.")
body([B("Rule updates"), N(" give the largest value. A rule set frozen for three years loses about half of the detections, and it is almost blind to the newest CVEs. The value does not grow smoothly: a few general rules give big steps, and most updates add a few CVE-specific rules. Their cost is modest, because the step from ET-2023 to ET-2026 adds only 4.6 s of load time and 158 MiB of memory. The pilot found that the gain of C2 came from old, general rules. The final study shows that this is only partly true: general rules give the biggest steps, but new CVE-specific rules are needed for new vulnerabilities.")])
body([B("Indicator feeds"), N(" give little value with an open feed. Fresh OTX indicators found 28 more of 1,000 malicious domains, but they needed 1.6 times more memory, and on real normal traffic (CIC-IDS2017) indicator-type rules created thousands of false alarms. Their value depends on how fresh and how complete the feed is, and an open feed covers only a few percent of current threats.")])
body([B("A managed service"), N(" (Cloud IDS) is not clearly better in total, but it is different. It finds more SQL injection and twice as many CVE-specific attacks, and together with Suricata it detects 54% of the CVE probes instead of 38%. Its price is 10 to 20 times higher.")])
body("For a small organization, our results suggest keeping an open IDS updated regularly, adding indicator feeds only with enough memory and a plan for false alarms, and using a managed service as a second layer when the budget allows it.")

h2("K. Limitations")
body("(1) Our old rule sets are made by a date filter on the current file, so rules that were deleted since then are missing and changed rules are in their new form. A real old file could give slightly different results. (2) Most nuclei templates check a vulnerability without a full exploit, so real attacks can look different. (3) Suricata ran offline on the captured traffic, while Cloud IDS ran live. Both saw the same packets, but we did not test packet loss under high load. (4) We tested one cloud region and one main target application, and we used Cloud IDS with its default settings. (5) The indicator tests put the domain in the Host header; they do not use real DNS lookups or connections to malicious servers. (6) No configuration detected our command injection payloads, so this part of our attack set may not be realistic. (7) Our cloud costs are estimates from list prices, not the invoice. (8) As in the pilot, we did not test blocking in inline IPS mode.")

# ================================================================= X. CONCLUSION
h1("X. CONCLUSION")
body("We built a cloud laboratory to measure what continuously updated threat intelligence adds to an intrusion detection system and what it costs. In a pilot study, the Emerging Threats rules raised the detection of 33 attacks from 21% to 36%, and 500 OTX indicators found only the indicators that we loaded. In the final study, we sent about 10,000 labeled requests three times and checked the same traffic with Suricata rule sets of four ages, with old and fresh OTX indicators, and with Google Cloud IDS. A rule set frozen in 2023 detected 498 of 3,979 attacks and the current one 946, and the newest CVEs were found almost only by recent rules. Fresh indicators added 28 detections of 1,000 malicious domains, but they needed 1.6 times more memory and created false alarms on normal traffic. Cloud IDS detected a similar total (982), found twice as many CVE-specific attacks and complemented Suricata well, but it costs 10 to 20 times more per month. Our answer is that regular rule updates give most of the value of continuously updated intelligence at a low cost, while open indicator feeds and managed services add smaller and more expensive parts. As future work, we want to use real old rule files instead of a date filter, test inline IPS mode and high traffic, and compare commercial indicator feeds.")

# ================================================================= references
anchor = Anchor(find("[11]")._p, "after")
REFS = [
 "[12]\tI. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, “Toward generating a new intrusion detection dataset and intrusion traffic characterization,” in Proc. 4th Int. Conf. Information Systems Security and Privacy (ICISSP), 2018, pp. 108–116, doi: 10.5220/0006639801080116.",
 "[13]\tG. Engelen, V. Rimmer, and W. Joosen, “Troubleshooting an intrusion detection dataset: the CICIDS2017 case study,” in Proc. IEEE Security and Privacy Workshops (SPW), 2021, pp. 7–12.",
 "[14]\tV. G. Li, M. Dunn, P. Pearce, D. McCoy, G. M. Voelker, S. Savage, and K. Levchenko, “Reading the tea leaves: A comparative analysis of threat intelligence,” in Proc. 28th USENIX Security Symposium, 2019, pp. 851–867.",
 "[15]\tX. Bouwman, H. Griffioen, J. Egbers, C. Doerr, B. Klievink, and M. van Eeten, “A different cup of TI? The added value of commercial threat intelligence,” in Proc. 29th USENIX Security Symposium, 2020, pp. 433–450.",
 "[16]\tC. Modi, D. Patel, B. Borisaniya, H. Patel, A. Patel, and M. Rajarajan, “A survey of intrusion detection techniques in Cloud,” Journal of Network and Computer Applications, vol. 36, no. 1, pp. 42–57, 2013, doi: 10.1016/j.jnca.2012.05.003.",
 "[17]\tW. Tounsi and H. Rais, “A survey on technical threat intelligence in the age of sophisticated cyber attacks,” Computers & Security, vol. 72, pp. 212–233, 2018, doi: 10.1016/j.cose.2017.09.001.",
 "[18]\tGoogle Cloud, “Cloud IDS overview.” Accessed: Dec. 6, 2026. [Online]. Available: https://cloud.google.com/intrusion-detection-system/docs/overview",
 "[19]\tProjectDiscovery, “Nuclei” and “Nuclei templates.” Accessed: Dec. 6, 2026. [Online]. Available: https://github.com/projectdiscovery/nuclei-templates",
 "[20]\tabuse.ch, “URLhaus.” Accessed: Dec. 6, 2026. [Online]. Available: https://urlhaus.abuse.ch",
 "[21]\tV. Le Pochat, T. Van Goethem, S. Tajalizadehkhoob, M. Korczyński, and W. Joosen, “Tranco: A research-oriented top sites ranking hardened against manipulation,” in Proc. Network and Distributed System Security Symposium (NDSS), 2019, doi: 10.14722/ndss.2019.23386.",
 "[22]\tVulhub, “Pre-built vulnerable environments based on docker-compose.” Accessed: Dec. 6, 2026. [Online]. Available: https://github.com/vulhub/vulhub",
 "[23]\tD. Miessler, J. Haddix, and contributors, “SecLists.” Accessed: Dec. 6, 2026. [Online]. Available: https://github.com/danielmiessler/SecLists",
 "[24]\tGoogle Cloud, “Cloud IDS pricing” and “Cloud NAT pricing.” Accessed: Dec. 6, 2026. [Online]. Available: https://cloud.google.com/intrusion-detection-system/pricing",
 "[25]\tProofpoint, “Emerging Threats Open ruleset.” Accessed: Nov. 14, 2026. [Online]. Available: https://rules.emergingthreats.net/open/",
]
for r in REFS:
    new_par(T_REF, r, size=8)

d.save(OUT); print("saved", OUT)
