# Mini-SOAR: Network Vulnerability Management & Auto-Remediation Platform

FYDP, BS Computer Science, Iqra University (Batch Fall 2026).
Team: Muhammad Abdullah Jafri, Muhammad Taha Yousuf, Muhammad Shaheer Khan.
Supervisor: Prof Dr. Muhammad Naseem.

This branch is the **FYP-1 evaluation build**: the work the proposal schedules up to the end of
January 2027, **milestones 1 to 5, up to ML risk scoring**. Automatic fixing (remediation) and the
milestones after it are FYP-2 and are not part of this build.

| # | Milestone (proposal schedule) | Deliverable | Where to see it |
|---|---|---|---|
| 1 | Requirements & Literature Review | Requirement Document, Literature Review Summary | separate documents |
| 2 | Architecture, Lab Setup & Database Design | Architecture & ER diagram, VirtualBox lab | `supabase/schema.sql`, lab 192.168.56.0/24 |
| 3 | Scanner Engine (Scapy, Nmap, Nuclei, NetExec, default credentials) | Scanner module with allow-list safety | `scanner/`, dashboard Assets + Vulnerabilities |
| 4 | Offline Intelligence & CVE Matching | CVE matching engine, data sync scripts, CVE watch-list | `intel/`, dashboard Vulnerabilities |
| 5 | ML Risk Scoring | Risk engine | `ml/`, `docs/ml/`, risk score and grade on every page |

## How one scan works

A scan is started from the dashboard (the Run scan button at the top) or with `.\run.bat scan`.
`scanner/engine.py` runs these 7 steps; the dashboard shows each one live.

| Step | File | What happens |
|---|---|---|
| 1. Find machines | `scanner/discovery.py` | ARP sweep (Scapy), then `nmap -sn`; only addresses inside the allowed network |
| 2. Scan ports | `scanner/port_scan.py` | Nmap: open ports, software versions, operating system |
| 3. Match and score | `intel/match.py`, `ml/risk_score.py` | Known CVEs for each software version (offline database), then a 0-100 risk score |
| 4. Try default logins | `scanner/default_creds.py` | A short list of factory usernames and passwords (SSH, FTP, web login) |
| 5. Check settings | `scanner/tls_check.py`, `scanner/nuclei_scan.py` | TLS certificates and Nuclei templates (non-intrusive only) |
| 6. Check file sharing | `scanner/netexec_check.py` | NetExec, read-only SMB / RDP / WinRM checks |
| 7. Save results | `scanner/uplink.py` | Results to Supabase (dashboard) and an encrypted copy on this PC |

## Safety

- Scans only inside the authorized lab `192.168.56.0/24`. The engine refuses to run unless
  `AUTHORIZED_LAB_ONLY=true` and every target is inside `ALLOWED_RANGES` (`common/allowlist.py`).
- Nuclei runs only non-intrusive templates; NetExec runs only read-only checks.
- One scan at a time (file lock). Every action goes to a hash-chained audit log (`common/audit.py`).
- Keys live only in `.env` (not in git). `.env.example` lists every setting.

## Folder structure

| Folder / file | What it does |
|---|---|
| `scanner/` | The scan itself: discovery, port scan, default logins, TLS, Nuclei, NetExec. `engine.py` runs one scan, `progress.py` reports the live steps, `uplink.py` saves the results, `cli.py` is the command line, `clear_results.py` deletes old results |
| `intel/` | Offline CVE database (SQLite): sync scripts for NVD (`sync_nvd.py`, `sync_cpe.py`), EPSS (`sync_epss.py`) and CISA KEV (`sync_kev.py`), the CVE matcher (`match.py`) and the "what an attacker can do" line (`impact.py`) |
| `ml/` | ML risk engine: dataset from real data (`real_dataset.py`), PyTorch model (`kev_model.py`), training (`train_kev.py`), metrics, graphs (`plots.py`), model inputs (`features.py`), live risk score (`risk_score.py`), findings without a CVE (`finding_map.py`) |
| `data/model/` | The trained model (`kev_mlp.pt`) and its settings (`kev_meta.json`) |
| `docs/` | `WINDOWS_NATIVE.md` (install guide) and `ml/` (dataset card, results, graphs) |
| `api/` | FastAPI backend for the dashboard (`main.py`): start a scan, scan progress, approve a device, mark alerts read, audit check, PDF report. Every endpoint except `/health` needs a login |
| `common/` | Shared code: settings (`config.py`), allowed network (`allowlist.py`, `scope_store.py`), login check (`auth.py`), audit log, encryption, database client, file lock, alerts (`notify.py`) |
| `reports/` | PDF report (`pdf_report.py`) and the MITRE ATT&CK mapping it uses (`mitre_mapping.py`) |
| `dashboard/` | Next.js web dashboard. Pages in `app/`: Overview, Assets, Vulnerabilities, Alerts, Settings. Shared parts in `components/`, helpers in `lib/` |
| `supabase/` | Database design: `schema.sql` (all tables + row-level security) and `migrations/` for older databases |
| `tests/` | Automated tests (pytest); no real network, no real database |
| `run.bat`, `start.ps1`, `start-native.ps1` | Windows launcher (`run.bat` is the one to use) |
| `docker-compose.windows.yml` | Windows with Docker Desktop instead of native mode |
| `run.sh`, `start.sh`, `docker-compose.yml`, `scanner/Dockerfile`, `dashboard/Dockerfile` | Kali Linux launcher with Docker |
| `requirements.txt`, `requirements-dev.txt` | Python packages (the second adds pytest) |

Folders made on your PC while it runs (not in git): `.venv/`, `tools/` (Nuclei, NetExec),
`data/` (CVE database, scan lock), `audit/`, `logs/`, `reports/out/`.

## Run on Windows (native mode)

Install once: Python 3.11, Nmap for Windows with Npcap, Node.js 20 LTS. Copy `.env.example`
to `.env` and fill it (`NETWORK_MODE=native`). Guide: `docs/WINDOWS_NATIVE.md`.

```powershell
.\run.bat update                  # first time: install packages, build dashboard, sync CVE data
.\run.bat                         # start the API and the dashboard
.\run.bat scan 192.168.56.101     # scan one lab host (no ip = whole authorized network)
.\run.bat clear-results           # delete previous scan results (asks first)
.\run.bat test                    # automated tests
.\run.bat stop                    # stop everything
```

Dashboard: http://localhost:3000 (sign in with a Supabase user).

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
