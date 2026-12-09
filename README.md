# Mini-SOAR: Network Vulnerability Management & Auto-Remediation Platform

FYDP, BS Computer Science, Iqra University (Batch Fall 2026).
Team: Muhammad Abdullah Jafri, Muhammad Taha Yousuf, Muhammad Shaheer Khan.
Supervisor: Prof Dr. Muhammad Naseem.

This branch (`FYP-1-Eval`) is the **FYP-1 evaluation build**. It contains the work the
proposal schedules up to the end of January 2027: **milestones 1 to 5, up to ML risk scoring**.

| # | Milestone (proposal schedule) | Deliverable | Where to see it |
|---|---|---|---|
| 1 | Requirements & Literature Review | Requirement Document, Literature Review Summary | separate documents |
| 2 | Architecture, Lab Setup & Database Design | Architecture & ER diagram, VirtualBox lab | `supabase/schema.sql`, lab 192.168.103.0/24 |
| 3 | Scanner Engine (Scapy, Nmap, Nuclei, NetExec, default credentials) | Scanner module with allow-list safety | `scanner/`, dashboard Assets + Vulnerabilities |
| 4 | Offline Intelligence & CVE Matching | CVE matching engine, data sync scripts, CVE watch-list | `intel/`, dashboard Vulnerabilities |
| 5 | ML Risk Scoring | Risk engine | `ml/`, `docs/ml/`, risk score and grade on every page |

Milestones 6 to 11 (remediation, Patch Prioritization, monitoring, full dashboard, reports)
are FYP-2. Their code is present in `soar/` and `reports/` because the API imports it, but
the FYP-1 build does not run it: the `soar` worker is not started and the scan does not open
tickets (`LATER_MILESTONES = False` in `scanner/engine.py`).

## Safety

- Scans only inside the authorized lab `192.168.103.0/24`. The engine refuses to run unless
  `AUTHORIZED_LAB_ONLY=true` and every target is inside `ALLOWED_RANGES` (`common/allowlist.py`).
- Nuclei runs only non-intrusive templates; NetExec runs only read-only checks.
- One scan at a time (file lock). Every action goes to a hash-chained audit log.
- Keys live only in `.env` (not in git). `.env.example` lists the settings.

## Folder structure

| Folder / file | What it does |
|---|---|
| `scanner/` | Discovery (Scapy ARP / Nmap), port + version + OS scan (Nmap), Nuclei and NetExec checks, default-credential check, TLS check, `engine.py` runs one scan, `uplink.py` sends results to Supabase |
| `intel/` | Offline intelligence in SQLite: sync scripts for NVD, EPSS and CISA KEV, and the CVE matcher (`match.py`) |
| `ml/` | ML risk engine: dataset builder from real data (`real_dataset.py`), PyTorch model (`kev_model.py`), training (`train_kev.py`), metrics, graphs, live risk score (`risk_score.py`), mapping for findings without a CVE (`finding_map.py`) |
| `data/model/` | The trained model (`kev_mlp.pt`) and its settings (`kev_meta.json`) |
| `docs/ml/` | ML evidence: dataset card, results (round 1 and round 2), graphs |
| `api/` | FastAPI backend for the dashboard (login required on every endpoint except health) |
| `common/` | Shared code: settings, allow-list, login check, audit log, database client, file locks |
| `dashboard/` | Next.js web dashboard: Overview, Assets, Vulnerabilities, Settings |
| `supabase/` | Database design: `schema.sql` (all tables + row-level security) and migrations |
| `tests/` | Automated tests (pytest); no real network, no real database |
| `soar/`, `reports/`, `syslog/` | FYP-2 modules (not run in this build) |
| `run.bat`, `start.ps1`, `start-native.ps1` | Windows launcher (native mode, no Docker) |
| `run.sh`, `start.sh`, `docker-compose.yml`, `scanner/Dockerfile` | Kali Linux launcher with Docker |
| `setup-fyp1.ps1` | One-time set-up of this folder next to the main project folder |
| `requirements*.txt` | Python packages |

## Run on Windows (native mode)

Install once: Python 3.11, Nmap for Windows with Npcap, Node.js 20 LTS. Copy `.env.example`
to `.env` and fill it (`NETWORK_MODE=native`). Guide: `docs/WINDOWS_NATIVE.md`.

```powershell
.\run.bat update                  # first time: install packages, build dashboard, sync CVE data
.\run.bat start                   # start the API and the dashboard
.\run.bat scan 192.168.103.105    # scan one lab host (no ip = whole authorized scope)
.\run.bat test                    # automated tests
.\run.bat stop                    # stop everything
```

Dashboard: http://localhost:3000 (sign in with a Supabase user).

If this folder sits next to the main project folder, `setup-fyp1.ps1` links `.venv`, `tools`,
`data` and `audit` to it and copies `.env`, so nothing is installed or trained again:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup-fyp1.ps1
```

Only one folder may run at a time (same ports 3000 / 8000, same data and database).

## Run on Kali Linux (Docker)

```bash
cp .env.example .env && nano .env
chmod +x run.sh && ./run.sh
```

## ML model in short

Trained on real public data: NVD (CVE details), EPSS snapshots on 1 March 2022 to 2026, and
CISA KEV (label: added to KEV within 12 months). Time split: train 2022 to 2024, validate 2025,
test March to November 2026. On the unseen 2026 test the final score (model + EPSS) is clearly
better than CVSS alone and the Shimizu rule, and on par with EPSS alone. Details and graphs:
`docs/ml/`. Retrain with `.\run.bat train`.
