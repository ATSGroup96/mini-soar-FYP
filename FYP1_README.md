# Mini-SOAR — FYP-1 Evaluation build

Branch `FYP-1-Eval`. This is the part of the project the proposal promised by the
FYP-1 evaluation (end of January): **milestones 1–5, up to ML risk scoring**.

| # | Milestone (proposal schedule) | Deliverable | Where to see it |
|---|---|---|---|
| 1 | Requirements & Literature Review | Requirement Document, Literature Review Summary | documents (separate) |
| 2 | Architecture, Lab Setup & Database Design | Architecture & ER diagram, VirtualBox lab | `supabase/schema.sql`, lab 192.168.103.0/24 |
| 3 | Scanner Engine (Scapy, Nmap, Nuclei, NetExec, Default Credentials) | Scanner module with allowlist safety | Assets + Vulnerabilities pages, Settings → Network scope (read-only) |
| 4 | Offline Intelligence & CVE Matching | CVE matching engine & data sync scripts, CVE watch-list | Vulnerabilities page, `intel/` |
| 5 | ML Risk Scoring | Risk engine | risk score + grade on Overview, Assets, Vulnerabilities |

What is **not shown** in this build (FYP-2 work, still in branch `Feature_Test_Abdullah`):
Patch Prioritization, Fix Impact Preview, Topology, Tickets, Remediation (SSH fixes,
rollback, TOTP 2FA), rogue-device and change detection, TLS checker, Audit page,
PDF reports, push alerts (milestones 6-9). A risk-trend graph is not in the proposal and is left out.
The engine code is the same; only the dashboard is simpler (4 pages: Overview, Assets,
Vulnerabilities, Settings).

## One-time set-up (no download, no install, no training)

```powershell
cd "F:\University\MINI SOAR TAHA"
git clone --branch FYP-1-Eval "mini-soar-FYP" "mini-soar-FYP1-Eval"
cd "mini-soar-FYP1-Eval"
git remote set-url origin https://github.com/ATSGroup96/mini-soar-FYP
powershell -ExecutionPolicy Bypass -File .\setup-fyp1.ps1
```

`setup-fyp1.ps1` links `.venv`, `tools`, `data` (CVE database + trained model),
`audit` and `dashboard\node_modules` to the main folder and copies `.env`.

## Run

```powershell
# in the MAIN folder first (only one may run):
.\run.bat stop
# in this folder:
.\run.bat start          # first time also builds this dashboard (a few minutes)
.\run.bat scan 192.168.103.105
.\run.bat test
.\run.bat stop
```

Rules: only one folder runs at a time (same ports 3000 / 8000, same data and Supabase).
Scans only inside 192.168.103.0/24.
