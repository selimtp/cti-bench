# CTI-Bench

Term project for CME 4461 Network Security (Dokuz Eylül University, 2026).

**Question:** what does continuously updated threat intelligence (the idea behind Cloud-Delivered Security
Services) add to an intrusion detection system, and what does it cost?

We send about 10,000 labeled requests (payload attacks, 2,133 nuclei CVE probes, URLhaus and Tranco domains,
normal traffic) to OWASP Juice Shop in a Google Cloud lab, three times. The captured traffic is replayed offline
through Suricata 8.0.7 with Emerging Threats rule sets of four ages (2017, 2023, 2025, 2026) and with old and
fresh AlienVault OTX indicators. Google Cloud IDS (Palo Alto engine) inspects the same traffic live through
Packet Mirroring. A second test sends the same CVE probes to 11 vulnerable Vulhub applications.

## Main results (median of 3 runs)

| Configuration | Rules | Attacks detected (of 3,979) | Peak memory |
|---|---|---|---|
| ET-2017 | 15,189 | 410 | 412 MiB |
| ET-2023 | 33,962 | 498 | 602 MiB |
| ET-2025 | 46,639 | 927 | 724 MiB |
| ET-2026 | 53,492 | 946 | 760 MiB |
| ET-2026 + fresh OTX | 148,390 | 974 | 1,180 MiB |
| Google Cloud IDS | – | 982 | – |

Regular rule updates give most of the value; open indicator feeds add little and cost memory; Cloud IDS
finds more CVE-specific attacks but costs 10–20 times more per month. Details: `results/v3/summary_v3.md`.

## Layout

| Path | Content |
|---|---|
| `gcp2/main.tf` | Terraform for the final lab (target VM, generator VM, Cloud NAT, Cloud IDS + Packet Mirroring) |
| `gcp/main.tf` | Terraform for the single-VM pilot |
| `docker-compose*.yml`, `rules/` | Local pilot lab: Juice Shop + Suricata (C1 local rules, C2 ET, C3 ET + OTX) |
| `scripts/` | Traffic generators, tagging proxy (`tagproxy.py`), offline replay (`run_offline.sh`), rule-age snapshots (`ruleset_snapshot.py`), OTX/URLhaus fetchers, analysis (`analyze_v2.py`, `v3_summary.py`) |
| `data/` | Attack set (from SecLists), selected nuclei templates, vulnerable app list |
| `results/` | Summaries, per-run cost and detection summaries, figures (`results/v3/figures/make_v3_figs.py`) |
| `report/assets/` | Scripts that build the report and its figures |
| `README_v2.md`, `README_v3.md` | Step-by-step run instructions of the final experiments |

Not in the repository (large or private): packet captures, rule set files, CIC-IDS2017 data, Terraform state.
API keys are read from environment variables (`OTX_API_KEY`, `URLHAUS_AUTH_KEY`).

## Quick start (local pilot)

```bash
docker compose -f docker-compose.c2.yml up -d     # Juice Shop + Suricata with ET rules
bash scripts/smoke.sh                              # a few attacks; alerts in logs/fast.log
```
Rule files are expected in `suricata-lib/rules/` (download with suricata-update).

## Offline replay

```bash
bash scripts/run_offline.sh <capture.pcap> <out_dir> ET-2017=<R2017.rules> ET-2026=<C2.rules>
```
Prints rules loaded, load time, processing time, peak memory and alert count per rule set.
