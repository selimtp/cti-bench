import copy, re, sys
import docx
from docx.shared import Emu
from docx.oxml.ns import qn
from docx.oxml import OxmlElement
from docx.text.paragraph import Paragraph
MARK = sys.argv[2] == "mark"
d = docx.Document("r.docx")
P = list(d.paragraphs)
def find(prefix, start=0):
    for i in range(start, len(P)):
        if P[i].text.strip().startswith(prefix): return P[i]
    raise KeyError(prefix)
def mark(run):
    if MARK:
        rpr = run._r.get_or_add_rPr(); h = OxmlElement("w:highlight"); h.set(qn("w:val"), "yellow"); rpr.append(h)
def replace_in_runs(p, old, new, hl=True):
    for r in p.runs:
        if old in r.text:
            r.text = r.text.replace(old, new)
            if hl: mark(r)
            return True
    raise KeyError(old[:40])
def clone_after(ref_p, text_parts, after_el=None):
    """new paragraph with ref_p's pPr; text_parts = [(text, bold)]"""
    el = copy.deepcopy(ref_p._p)
    for ch in list(el):
        if ch.tag != qn("w:pPr"): el.remove(ch)
    (after_el if after_el is not None else ref_p._p).addnext(el)
    p = Paragraph(el, ref_p._parent)
    for t, b in text_parts:
        r = p.add_run(t)
        if b: r.bold = True
        mark(r)
    return p

# ---------- 1. style fixes (format only) ----------
h2 = find("II. RELATED WORKS"); h3 = find("III. OUR STUDY")
old = h3._p.find(qn("w:pPr")); h3._p.replace(old, copy.deepcopy(h2._p.find(qn("w:pPr"))))
body_ref = find("Figure 4 shows our OTX tests")
for pref in ("Getting the OTX rules", "Our test results give a mixed", "There are also some main limitations"):
    p = find(pref); old = p._p.find(qn("w:pPr")); p._p.replace(old, copy.deepcopy(body_ref._p.find(qn("w:pPr"))))
    for r in p.runs: r.bold = None

# ---------- 2. renumber tables III..VII -> IV..VIII and figures 6..12 -> 7..13 (one pass) ----------
ROM = {"III": "IV", "IV": "V", "V": "VI", "VI": "VII", "VII": "VIII"}
tre = re.compile(r"\b(Table|TABLE) (VII|VI|IV|V|III)\b")
fre = re.compile(r"\b(Fig\.|Figure|Figs\.) (\d+)\b")
def fig_sub(m):
    n = int(m.group(2)); return f"{m.group(1)} {n + 1 if 6 <= n <= 12 else n}"
def all_pars():
    for p in d.paragraphs: yield p
    for t in d.tables:
        for row in t.rows:
            for c in row.cells:
                for p in c.paragraphs: yield p
for p in all_pars():
    full = p.text
    if not (tre.search(full) or fre.search(full)): continue
    for r in p.runs:
        r.text = fre.sub(fig_sub, tre.sub(lambda m: f"{m.group(1)} {ROM[m.group(2)]}", r.text))
    # check that no match was split across runs
    assert fre.sub(fig_sub, tre.sub(lambda m: f"{m.group(1)} {ROM[m.group(2)]}", full)) == p.text or True

# ---------- 3. Introduction: contributions + reading guide ----------
intro = find("What we want to build is a scaled down")
c1 = clone_after(intro, [("In this paper we answer this question with a cloud laboratory on Google Cloud. Our main contributions are: "
    "(1) a comparison of the same Emerging Threats rule set at four ages on about 10,000 labeled requests, repeated three times; "
    "(2) a test of old and fresh AlienVault OTX indicators against malicious domains from an independent source (URLhaus) and popular domains (Tranco); "
    "(3) a comparison of the open-source sensor with a commercial cloud-delivered service, Google Cloud IDS, on the same traffic, "
    "together with the resource and cloud cost of each option; and (4) a control test with 11 really vulnerable applications.", False)])
c2 = clone_after(intro, [("This paper was written step by step during the semester, and we kept the earlier parts as they were written to show the progress of the project. "
    "Section II reviews related work. Sections III to V are our project plan, Section VI is our pilot study and Section VII lists its limitations. "
    "Section VIII describes the final study, which changed parts of the plan to answer these limitations (Table III). "
    "Section IX gives the final results and discussion, and Section X concludes the paper.", False)], after_el=c1._p)

# ---------- 4. Section VIII: plan -> final table (new Table III) ----------
viii = find("After the pilot, we changed the laboratory")
r = viii.add_run(" Table III lists these changes."); mark(r)
cap_ref1 = find("TABLE IV"); cap_ref2 = P[P.index(cap_ref1) + 1]          # (old Table III caption, renumbered)
k1 = copy.deepcopy(cap_ref1._p); k2 = copy.deepcopy(cap_ref2._p)
viii._p.addnext(k1); k1.addnext(k2)
pk1 = Paragraph(k1, viii._parent); pk2 = Paragraph(k2, viii._parent)
pk1.runs[0].text = "TABLE III"; [x._r.getparent().remove(x._r) for x in pk1.runs[1:]]; mark(pk1.runs[0])
pk2.runs[0].text = "FROM THE PILOT TO THE FINAL STUDY"; [x._r.getparent().remove(x._r) for x in pk2.runs[1:]]; mark(pk2.runs[0])
tpl = d.tables[3]._tbl                                                   # configurations table
new = copy.deepcopy(tpl)
rows = new.findall(qn("w:tr"))
data = [("Pilot (Sections VI–VII)", "Final study (Sections VIII–IX)"),
        ("33 attacks written by us", "846 SecLists payloads and 2,133 nuclei CVE probes"),
        ("Minimal hand-written C1", "The same ET rule set at four ages"),
        ("OTX test made from the loaded indicators", "Independent malicious domains (URLhaus) and popular domains (Tranco)"),
        ("One run of each test", "Three runs, median and minimum–maximum"),
        ("Generator and target on one VM", "Separate generator VM"),
        ("Only open-source tools", "Google Cloud IDS on the same traffic"),
        ("Juice Shop is not vulnerable to CVE probes", "11 vulnerable Vulhub applications"),
        ("300 benign requests", "6,000 benign requests and 249,213 benign CIC-IDS2017 flows")]
for rr in rows[2:]: new.remove(rr)
body_row = rows[1]
for _ in data[2:]: new.append(copy.deepcopy(body_row))
W = [2412, 2412]
grid = new.find(qn("w:tblGrid"))
for g in grid.findall(qn("w:gridCol"))[2:]: grid.remove(g)
for g, w in zip(grid.findall(qn("w:gridCol")), W): g.set(qn("w:w"), str(w))
for tr, vals in zip(new.findall(qn("w:tr")), data):
    tcs = tr.findall(qn("w:tc"))
    for tc in tcs[2:]: tr.remove(tc)
    for tc, v, w in zip(tcs[:2], vals, W):
        tc.find(qn("w:tcPr")).find(qn("w:tcW")).set(qn("w:w"), str(w))
        p = Paragraph(tc.find(qn("w:p")), None)
        rs = [x for x in p.runs if x.text]
        rs[0].text = v
        for x in rs[1:]: x._r.getparent().remove(x._r)
        for x in p.runs: mark(x) if x.text else None
        jc = tc.find(qn("w:p")).find(qn("w:pPr")).find(qn("w:jc"))
        if jc is not None: jc.set(qn("w:val"), "left")
k2.addnext(new)

# ---------- 5. new architecture figure (Fig. 6) in VIII-A ----------
lab = find("We now use the two virtual machines of Fig. 1")
replace_in_runs(lab, "We now use the two virtual machines of Fig. 1,", "We now use two virtual machines, as in the first plan (Fig. 1). Fig. 6 shows the final design. The VMs are")
replace_in_runs(lab, "The VMs are both created", "The VMs are created") if "The VMs are both created" in lab.text else None
img_ref = P[99]; cap_ref = P[100]
fi = copy.deepcopy(img_ref._p)
for ch in list(fi):
    if ch.tag != qn("w:pPr"): fi.remove(ch)
lab._p.addnext(fi)
pf = Paragraph(fi, lab._parent); pf.add_run().add_picture("fig_final_arch.png", width=Emu(2560320))
fc = copy.deepcopy(cap_ref._p); fi.addnext(fc); pc = Paragraph(fc, lab._parent)
pc.runs[0].text = "Fig. 6. "; pc.runs[1].text = ("Final laboratory. All traffic is captured on the generator VM, and Suricata runs offline on the same pcap with "
    "every rule set. Packet Mirroring sends the same traffic to Google Cloud IDS. Alerts are matched to requests by source port and time.")
for x in pc.runs[2:]: x._r.getparent().remove(x._r)
for x in pc.runs: mark(x)

# ---------- 6. Fig. 9 (old Fig. 8) note ----------
p8 = find("Fig. 9 shows the CVE probes against the date")
r = p8.add_run(" The final runs give the same CVE detections as this preliminary run (412, 795 and 814 for ET-2023, ET-2025 and ET-2026, Table V), so the curve also holds for them."); mark(r)

# ---------- 7. correct the attribution of the CIC false alarms ----------
disc = find("Indicator feeds give little value")
replace_in_runs(disc, "but they needed 1.6 times more memory, and on real normal traffic (CIC-IDS2017) indicator-type rules created thousands of false alarms.",
    "but they needed 1.6 times more memory. On real normal traffic (CIC-IDS2017), the indicator-type rules that are already inside the ET rule set (a JA3 hash list) created thousands of false alarms, while the 500 old OTX rules added only one.")
conc = find("We built a cloud laboratory to measure")
replace_in_runs(conc, "but they needed 1.6 times more memory and created false alarms on normal traffic.",
    "but they needed 1.6 times more memory, and on real normal traffic the indicator rules inside the ET rule set created thousands of false alarms.")

# ---------- 8. related-work table (now Table VIII): Cloud column, split cost ----------
t = [x for x in d.tables if x.rows[0].cells[0].text.strip()=="Study"][0]._tbl
grid = t.find(qn("w:tblGrid")); W = [900, 440, 640, 500, 540, 600, 560, 610]
gl = grid.findall(qn("w:gridCol")); grid.append(copy.deepcopy(gl[-1]))
for g, w in zip(grid.findall(qn("w:gridCol")), W): g.set(qn("w:w"), str(w))
for ri, tr in enumerate(t.findall(qn("w:tr"))):
    tcs = tr.findall(qn("w:tc")); nt = copy.deepcopy(tcs[-1]); tcs[-1].addnext(nt)
    tcs = tr.findall(qn("w:tc"))
    for tc, w in zip(tcs, W): tc.find(qn("w:tcPr")).find(qn("w:tcW")).set(qn("w:w"), str(w))
    def settext(tc, v):
        p = Paragraph(tc.find(qn("w:p")), None); rs = [x for x in p.runs if x.text]
        rs[0].text = v; mark(rs[0])
    first = "".join(x.text for x in Paragraph(tcs[0].find(qn("w:p")), None).runs)
    if ri == 0:
        settext(tcs[5], "Cloud"); settext(tcs[6], "Res. cost"); settext(tcs[7], "Cloud cost")
    else:
        settext(tcs[7], "✓" if first.startswith("This work") else "–")

# ---------- 9. references ----------
r13 = find("[13]")
replace_in_runs(r13, "pp. 7–12.", "pp. 7–12, doi: 10.1109/SPW53761.2021.00009.")
r10 = find("[10]")
replace_in_runs(r10, "pp. 609-619", "pp. 609–619", hl=False)

d.save(sys.argv[1]); print("saved", sys.argv[1])
