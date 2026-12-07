# CTI-Bench final paper – tables (draft, 6 Dec 2026)

## TABLE III. Comparison with related work (scope, not numbers)

| Ref. | Year | Focus | IDS engine | Traffic | Rule / intelligence source | Main metrics | Environment |
|---|---|---|---|---|---|---|---|
| [6] Albin & Rowe | 2012 | Suricata vs Snort performance | Suricata, Snort | Live campus network | One static rule set | Throughput, CPU, memory, drops | Physical servers (48-core) |
| [7] Asad & Gashi | 2022 | Rule diversity over time | Snort, Suricata | Offline | Rule set versions over time | Alert agreement / diversity | Offline analysis |
| [8] Asad et al. | 2024 | Diversity with labelled data | Snort, Suricata | Offline, labelled datasets | Rule set versions | TPR, TNR | Offline analysis |
| [9] Griffioen et al. | 2020 | Quality of 24 open CTI feeds (14 months) | – (no IDS) | NetFlow, external view | Open CTI feeds | Timeliness, overlap | Measurement study |
| [10] van der Walt & Venter | 2022 | Research gaps of SASE | – | – | – | – | Literature review |
| [11] Suleiman | 2026 | Alert usefulness, resource use | Snort, Suricata | Offline, enterprise attack workloads | Static rules | Alert usefulness, divergence, CPU, memory | Virtual testbed |
| [12] Sharafaldin et al. | 2018 | CIC-IDS2017 dataset | – (ML classifiers) | Generated testbed traffic, labelled flows | – | Dataset features, classifier accuracy | Lab testbed |
| [13] Engelen et al. | 2021 | Errors in CIC-IDS2017 | – | Dataset re-analysis | – | Labelling / flow errors | Offline analysis |
| [14] Li et al. | 2019 | Comparing threat intelligence feeds | – (no IDS) | Feed contents | Open and commercial feeds | Volume, overlap, timeliness, coverage, accuracy | Measurement study |
| [15] Bouwman et al. | 2020 | Added value of commercial TI | – (no IDS) | Feed contents + interviews | Commercial vs open feeds | Overlap, timeliness, user value | Measurement + interviews |
| [16] Modi et al. | 2013 | IDS techniques in the cloud | Various | – | – | Placement, taxonomy | Survey |
| [17] Tounsi & Rais | 2018 | Technical threat intelligence | – | – | IOCs, feeds | – | Survey |
| **This work** | 2026 | Value and cost of continuously updated intelligence | Suricata 8.0.7 + Google Cloud IDS (Palo Alto engine) | Live attacks in the cloud + offline replay of the same captures + CIC-IDS2017 | Dated ET snapshots (2017, 2023, 2025, 2026), OTX indicators (old, fresh), commercial cloud IDS | Detection per category and CVE year, false alarms, indicator coverage (URLhaus, Tranco), load time, memory, processing time, cloud cost | GCP, two VMs, Terraform, 3 runs |

Short text for the paper: none of the studies combines (a) rule sets of different ages, (b) indicator feeds loaded into the IDS,
(c) a commercial cloud IDS on the same traffic, and (d) resource and cloud cost. [7], [8] look at rule changes but offline and without cost;
[9], [14], [15] judge feeds without an IDS; [6], [11] measure cost with static rules.

Check before submitting: cells for [7], [14], [15] are from our notes/abstracts; confirm "Traffic" and "Main metrics" against the papers.

---

## TABLE IV. Cloud cost of the laboratory (estimate)

Resource lifetimes from the GCP audit log (exact); prices are public list prices for europe-west4 (USD, Dec 2026), not the invoice.

| Resource | Type | Used | Unit price | Cost (USD) |
|---|---|---|---|---|
| Target VM | e2-standard-4 (4 vCPU, 16 GB) | 27.0 h | 0.1475 /h | 3.99 |
| Generator VM | e2-standard-2 (2 vCPU, 8 GB) | 25.6 h | 0.0738 /h ¹ | 1.89 |
| Pilot VM (Nov, single VM) | e2-standard-2 | 1.4 h | 0.0738 /h ¹ | 0.10 |
| Boot disks | 120 GB + 20 GB, standard PD ² | 79.3 h (3.3 days) | 0.044 /GB-month | 0.67 |
| Cloud IDS endpoint | 1 endpoint | 5.2 h (1.3 h + 3.9 h) | 1.50 /h | 7.77 |
| Cloud IDS inspection | mirrored traffic | < 0.3 GB | 0.07 /GB | 0.02 |
| Cloud NAT | gateway (2 VMs) + 1 IP | 79.3 h | 0.0028 + 0.005 /h | 0.62 |
| Cloud NAT data | images, CIC-IDS2017 (20 GB), updates | ≈ 40 GB ³ | 0.045 /GB | ≈ 1.80 |
| Storage bucket, logging | < 1 GB, a few days; logs in free tier | – | – | < 0.05 |
| **Total** | | | | **≈ 16.9** |

¹ e2-standard-2 = half of e2-standard-4 (E2 prices are per vCPU + per GB memory). ² Terraform default boot disk type assumed.
³ Rough estimate from download sizes (vulhub images ≈ 12 GB, CIC pcaps 20 GB, Suricata/Juice Shop images, apt).

Cloud IDS was on for only 5.2 of 79 hours, but it is **46% of the bill**.

### Running it for a month (730 h), list prices

| Option | What it is | Cost / month (USD) |
|---|---|---|
| Suricata sensor | e2-standard-2 VM (ET-2026 + fresh OTX needs ≈ 1.2 GB memory) | ≈ 54 |
| Suricata sensor, larger | e2-standard-4 VM | ≈ 108 |
| Google Cloud IDS | 1 endpoint, before traffic | 1,095 + 0.07 per GB inspected |

So the managed, continuously updated service (Cloud IDS) costs about 10–20 times more than a self-run Suricata sensor with
open rules, before any traffic charge. In our tests it found more SQL injection and more CVE-specific attacks
(Fig. 1, Fig. 4), but its total detection was close to ET-2026 (982 vs 946 of 3,979 attacks).

Sources: Cloud IDS pricing https://cloud.google.com/intrusion-detection-system/pricing ;
Cloud NAT pricing https://cloud.google.com/nat/pricing ; e2-standard-4 europe-west4 https://calculator.holori.com/gcp/vm/e2-standard-4/europe-west4?os=Linux ;
pd-standard https://gcloud-compute.com/pd-standard.html . Confirm the total in GCP Billing → Reports (project cti-bench-514918).
