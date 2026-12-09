# Mini-SOAR — Change log

Every change made to the project, newest first, in simple words. Each entry says
**what changed**, **which files**, **why**, and **what it means for you**.

---

## v17 — ML on real data (7-9 Dec 2026)

**What changed:** the ML risk model no longer learns from made-up data. It learns from real
public data and is tested on a year it never saw. Full details: `docs/ml/README.md`.

- **Data** (`intel/`, `ml/real_dataset.py`): full NVD download (439,899 CVEs), CWE per CVE, EPSS
  of past dates (`python -m intel.sync_epss --date ...`, table `epss_history`). Dataset: 803,823
  rows; label = CISA added the CVE to KEV within 12 months. A leak was found and removed (before
  2016 almost only KEV-listed CVEs have a CVSS v3 score); the dataset card checks it every time.
- **Model** (`ml/kev_model.py`, `ml/train_kev.py`, `ml/metrics.py`): small PyTorch network,
  settings chosen on validation only, 5 seeds, baselines EPSS / CVSS / Shimizu [3] / logistic
  regression, bootstrap 95 % ranges. Round 1 (test 2025) lost to EPSS and is kept in
  `docs/ml/results_round1.md`. Round 2 (train 2022-2024, validation 2025, unseen test Mar-Nov
  2026): the final score (10 % model + 90 % EPSS) is clearly better than CVSS-only and the
  Shimizu rule and on par with EPSS alone.
- **Graphs** (`ml/plots.py`): 8 PNGs in `docs/ml/` and `ML_Graphs/`.
- **Live score** (`ml/risk_score.py`): exploit points per band = real attack rate of 2025
  (top 1 % 25, 1-5 % 5.6, 5-10 % 2.8, rest 1.5); confirmed KEV findings at least 80 (F), all
  others at most 79; exact reasons. Old synthetic model removed (`ml/train.py`,
  `ml/bootstrap_data.py`, `ml/model.py`).
- **Tickets** (`soar/ticketing.py`): rule in `needs_ticket()`; one-time
  `python -m soar.ticketing recheck [--apply]` closed 15 tickets below the rule (none deleted).
- **Demo** (`python -m ml.demo_score [CVE ...]`): read-only live check on real CVEs.
- **Tests:** 551 passed, 2 skipped. Test noise fixed (fake SSH server EOFError, short test JWT key).

**What it means for you:** risk scores are data-driven and explainable; grade F now means
"attacked in the wild". `run.bat update` no longer trains anything; `run.bat train` retrains on
real data (about 20 minutes, needs the full NVD + EPSS snapshots).

---

## v16 — Dashboard redesign (30 Nov 2026)

UI only: no API call, table, permission or workflow changed. `tsc --noEmit` 0 errors.

- **Day / Night themes.** Day (light, default) is readable on a projector; Night is the old dark look,
  redone. Toggle in the top bar, remembered per browser. All text meets WCAG AA contrast.
- **Navigation follows the loop.** Sidebar groups pages by Discover, Assess, Prioritize, Fix, Prove;
  the header shows "Step n of 5", a one-line purpose and a "How this page works" guide
  (`dashboard/lib/nav.ts` is the single place for these texts). Phone: the sidebar is a drawer.
- **Plain language.** `block_port` is "Block port 23/tcp", `dry_run` is "Awaiting approval", etc.;
  CVSS, EPSS, KEV, ML risk, CRS/CCS/CVS, SLA, 2FA have hover explanations.
- **Overview:** grade with a sentence, "Needs attention" list linking to each job, trend chart with
  separate axes for risk (0-100) and finding count (the old chart mixed them on one axis).
- **Tickets:** To do / Overdue / Closed tabs, search, deadline under the status, a labelled fix form.
- **Remediation:** the safety gate shown as four steps, a progress stepper per fix, filter for
  "Waiting for approval".
- **Vulnerabilities:** host:port column, "why this score" as bars, 100 rows at a time.
- **Patch prioritization:** fixed overlapping tables (components / dependencies / checks are tabs),
  ours vs baseline as a switch, labelled preview form.
- **Topology:** visual legend, more spacing, "Devices by risk" list.
- **Fonts:** Segoe UI, Bahnschrift and Cascadia Mono, all built into Windows: no download, the build
  works offline.

---

## v15 — Fixes from the module-by-module test (30 Nov 2026)

**In one line:** every problem the module-by-module test found is fixed, each with a test.
511 tests pass (1 skipped: PyTorch). Nothing in the proposal's scope was removed.

### A. Scanning (proposal: Scapy + Nmap discovery, port/service scan)

| # | Problem | Fix | Files |
|---|---|---|---|
| 1 | The port list (34 ports) missed ports other checks need: WinRM 5985/5986 (NetExec), LDAP/Kerberos 88/389/636/3268/3269 (dependency rule), the vsftpd backdoor 6200, Redis 6379, MongoDB 27017, TLS 465/587/990/5061/8443/9443. Those checks could never fire | 50 ports now; a test fails if any later check uses a port the scan does not look at | `scanner/port_scan.py` |
| 2 | On Windows (your mode) the Scapy ARP sweep was switched off | Scapy now sends on the adapter that routes to the lab (`conf.route`), so the VirtualBox adapter is used, not Wi-Fi. Any Scapy/Npcap error falls back to `nmap -sn` as before | `scanner/discovery.py` |
| 3 | "Run scan" waited for the whole scan in one HTTP request (minutes; the browser or a proxy can give up) | `POST /scan` starts the scan in the background and answers at once (`202`); `GET /scan/status` says running / done / failed. The top bar polls every 3 s and also notices a scan started from the CLI. Still one scan at a time (`409`) | `api/main.py`, `scanner/engine.py`, `dashboard/components/Topbar.tsx`, `dashboard/lib/api.ts` |
| 4 | `.0` and `.255` of a range counted as in scope | Network and broadcast addresses are never "in scope" (a /31 or /32 still is) | `common/allowlist.py` |

### B. CVE matching and tickets

| # | Problem | Fix | Files |
|---|---|---|---|
| 1 | nmap's version ranges were read as one exact version: Samba "3.X - 4.X" as 3, PostgreSQL "8.3.0 - 8.3.7" as 8.3. 41 Samba CVEs were wrongly "confirmed" | A host version can be a range or wildcard. CVE covers all of it → confirmed; part of it → unconfirmed; none → not listed. The "other branch" rule uses the newest version in the range | `intel/match.py` |
| 2 | distccd (port 3632) never got its CVE: nmap says "distccd v1" (a protocol version), and NVD files CVE-2004-2687 under Samba's CPE ("samba ≤ 2.18.3"), so no product lookup could find it | distccd is matched by name to CVE-2004-2687 (version unknown → unconfirmed); "v1" is not read as a version. Samba 3/4 still does not get it | `intel/match.py` |
| 3 | The same CVE on 139 and 445 (one Samba) made two tickets | One ticket per host + program + CVE, listing all ports ("on netbios-ssn:139, netbios-ssn:445"). It closes only when every port is fixed. The same CVE in two different programs (Terrapin in OpenSSH and ProFTPD) stays two tickets | `soar/ticketing.py` |
| 4 | A CVE on CISA KEV but with an unconfirmed version got no ticket (e.g. CVE-2020-1472, CVE-2021-40438) | It gets a ticket tagged "[KEV] [unconfirmed]" with "check the version on the host" | `soar/ticketing.py` |
| 5 | A Nuclei hit and a matcher hit for the same CVE on the same port collided on the database's unique key; the second write failed silently | The second report is merged into the first row (a Nuclei hit makes it "version-confirmed" and adds its evidence) | `scanner/uplink.py` |
| 6 | README said vsftpd CVE-2011-2523 has a KEV badge. It is not on CISA KEV | README corrected | `README.md` |
| 7 | No warning when KEV/EPSS data is old | Settings → Engine status shows "Threat feeds out of date" after 7 days | `intel/cli.py`, `dashboard/app/settings/page.tsx` |

### C. ML explanations and patch prioritization

| # | Problem | Fix | Files |
|---|---|---|---|
| 1 | An unconfirmed CVE showed "Vulnerable version confirmed (-12)" | Yes/no features are worded by their value: "Vulnerable version NOT confirmed", "Not on CISA KEV", "No default credential on this service" … | `ml/features.py`, `ml/risk_score.py` |
| 2 | The Patch Prioritization page recalculated every ranking on each visit (about 6.5 s on one host) | Kept until the data changes (new scan, admin edit) or 10 min pass | `soar/prioritization_store.py` |
| 3 | "Lock default account on :21" was offered for anonymous FTP (there is no account to lock) | Not offered for anonymous/ftp logins; the login name comes from the default-credential ticket (no password is stored) | `soar/prioritization.py`, `soar/prioritization_store.py` |

### D. Remediation, monitoring, workflow

| # | Problem | Fix | Files |
|---|---|---|---|
| 1 | With `FORCE_DRY_RUN=true` the worker marked the fix "succeeded" (nothing ran) and a rollback was marked "rolled_back" | Status **failed** with "Not executed: FORCE_DRY_RUN kill switch is on", ticket back to **open**, notification. Rollback is refused while the kill switch is on (checked before the TOTP code is used) | `soar/worker.py`, `soar/remediation.py`, `soar/approval.py` |
| 2 | A rogue device could never be marked authorized (no API or button) | `POST /assets/authorize` (admin, audit-logged) + **Authorize / Revoke** button on the Assets page | `api/main.py`, `dashboard/app/assets/page.tsx` |
| 3 | A different machine on a known IP was not noticed | MAC change detection: "Device hardware changed" alert, "MAC changed" in Recent changes, and the device must be authorized again | `scanner/uplink.py`, migration 007, `dashboard/app/dashboard/page.tsx` |
| 4 | SLA escalation ran only during a scan | The worker also runs it every 5 minutes | `soar/worker.py` |

### E. Report, audit, API

| # | Problem | Fix | Files |
|---|---|---|---|
| 1 | PDF: heading printed "ATT&CK;", no ports, no confidence, duplicates for 139/445, and nothing about prioritization or fixes | Findings grouped (Host, Ports, Version confirmed/unconfirmed columns, distinct counts); new sections: default credentials + TLS problems, patch prioritization (top 10, ours vs baseline, prediction accuracy), remediation history | `reports/pdf_report.py` |
| 2 | Deleting the newest audit entries left a valid-looking chain | `audit/head.json` anchor (count + newest hash) and a comparison with the cloud copy in `/audit/verify` | `common/audit.py`, `api/main.py` |
| 3 | Public `/health` showed scope, model and tool details to anyone on the LAN | `/health` = ok / authorized / cloud only. Details moved to `GET /status` (login needed); Settings and the top bar use it | `api/main.py`, dashboard |
| 4 | `start.sh` cut the scope printout at 8 lines; `APScheduler` was installed but never used | `head -10`; APScheduler removed from `requirements.txt` | `start.sh`, `requirements.txt` |

### Real data (the 18 Nov Metasploitable scan, run through the new code)

| | Before v15 | After v15 |
|---|---|---|
| CVE rows / distinct CVEs | 482 / 410 | 735 / 539 |
| Version-confirmed rows | 283 | 188 |
| Samba (each of 139, 445): confirmed / unconfirmed | 41 / 30 | 1 / 194 |
| PostgreSQL: confirmed / unconfirmed | 21 / 41 | 6 / 60 |
| KEV CVEs found (distinct) | 4 | 5 (adds CVE-2017-7494 SambaCry, unconfirmed) |
| distccd :3632 CVE-2004-2687 (EPSS 0.87) | not found | found (unconfirmed) |
| Tickets / of which CVE tickets | 51 / 32 (8 duplicates) | 38 / 19 (no duplicates; 4 "[KEV] [unconfirmed]") |
| "Lock default account on :21" (anonymous FTP) | offered | not offered |
| Ranking: dangerous fixes in top 5, ours vs baseline | 4 vs 2 | 3 vs 1 (first dangerous fix: rank 1 vs 2) |
| Prioritization page, second load | recalculated | from cache (0.1 s) |

More CVEs are now listed, but almost all of the new ones are marked **unconfirmed**: nmap only
says "Samba 3.X - 4.X", so every 3.x/4.x Samba CVE *may* apply. Before, 41 of them were wrongly
shown as confirmed. Our ranking has one dangerous fix fewer in its top 5 because those false
"confirmed" Samba CVEs no longer push Samba up, and the distcc remote-execution hole (now
found, ranks 2 and 3) is not counted as "dangerous" by the test (it is not on KEV). It still
beats the baseline. (Sandbox run without PyTorch: the expert formula with the trained model's
feature averages.)

### What you need to do

1. Supabase SQL editor: run `supabase/migrations/007_v15_fixes.sql` (after 006).
2. `.\run.bat update` (refreshes KEV/EPSS and the CVEs), then `.\run.bat test`.
3. Restart (`.\run.bat stop`, `.\run.bat`), sign in, run ONE scan, then `docs/LAB_CHECKLIST.md`
   rows 1.6–1.10, 3.4, 5.8, 8.5, 8.6.

---

## v14 — Aligned with the final FYDP proposal + security fixes (20 Nov 2026)

**In one line:** the project now matches the final proposal. Nuclei and NetExec are added, the
honeypot is removed, and the "digital twin" is renamed Patch Prioritization + Fix Impact
Preview. Three security holes are closed and two bugs from the real logs are fixed.

### A. New scan tools (proposal: Scapy + Nmap + **Nuclei** + **NetExec**)

| # | What | Files |
|---|---|---|
| 1 | **Nuclei** runs on each host's open services. It looks for misconfigurations, exposed panels and default logins. It is non-intrusive by construction: only safe tags run, dos/fuzz/intrusive/osint/brute-force templates are excluded, there are no out-of-band callbacks (`-ni`), no redirects (`-dr`) and no update check. Targets are built from the host's own IP, and any result for another host is dropped | `scanner/nuclei_scan.py` |
| 2 | **NetExec** runs read-only checks: SMBv1, SMB signing, null session, anonymous readable/writable shares, RDP without NLA, WinRM over HTTP. Commands come from fixed templates, and an allow-list refuses everything else (`-M`, `-x`, `--sam`, `--lsa`, file transfer, any real login) | `scanner/netexec_check.py` |
| 3 | **One finding format.** CVE matches, Nuclei and NetExec results go into one table (`source`, `finding_key`, `title`, `evidence`). When Nuclei confirms a CVE the version matcher already found, the existing row becomes "version-confirmed" | `ml/finding_map.py`, `scanner/uplink.py`, migration 006 |
| 4 | **ML mapping for findings without a CVE.** They get a CVSS-equivalent from their severity (or the template's own CVSS), real EPSS/KEV when they name a CVE, and "confirmed" status. Same 10 features, no retraining | `ml/finding_map.py` |
| 5 | Tickets for tool findings of severity medium or higher, with a suggested playbook. They appear in Patch Prioritization (port components), the PDF report (findings by tool) and the MITRE mapping (T1557.001, T1135, T1039, T1210 …) | `soar/ticketing.py`, `reports/` |
| 6 | Install: the Docker image includes both tools. On Windows, `run.bat update` downloads them into `tools\`. `SCAN_NUCLEI` / `SCAN_NETEXEC` in `.env` switch them on or off. Settings → Engine status shows whether they are installed. A missing or crashing tool never stops a scan | `scanner/Dockerfile`, `start-native.ps1`, `.env.example` |

### B. Removed / renamed (proposal changes)

| # | What | Files |
|---|---|---|
| 1 | **Honeypot removed**: code, dashboard page, compose services, launchers, AbuseIPDB/OTX settings, tests, and the `honeypot_events` table. `run.bat stop` still stops a honeypot left running by an older version | many |
| 2 | **"Digital twin" → Patch Prioritization + Fix Impact Preview.** The proposal says "adapts the method of [6] … without building a digital twin". `soar/prioritization.py`, `soar/prioritization_store.py`, the new **Patch Prioritization** page, and API `/prioritization`, `/fix-preview`, `/topology`. In the database: `assets.importance`, `component_dependencies`, `remediations.fix_prediction` / `fix_check` | `soar/`, `api/main.py`, `dashboard/` |
| 3 | **Fix Impact Preview = the ranking's numbers.** It uses the same functions as the ranking (a test proves the drop is identical). It is shown on the **approval card** before approving, stored again **at approval** (proposal: "when a fix is approved, its predicted effect is stored") and checked by the next scan | `soar/prioritization.py`, `soar/approval.py`, `dashboard/app/remediation` |
| 4 | Attack-path ranking and the old what-if (`attack_path.py`, `digital_twin.py`) are removed; they are not in the proposal. The **Topology** page now shows hosts → components → dependencies, coloured by risk, and updates **in real time** while a scan runs | `dashboard/app/topology`, `TopologyGraph.tsx` |
| 5 | Automatic **network** dependency rule: every other host on the subnet depends on a directory server (LDAP/Kerberos, e.g. a domain controller) | `soar/prioritization.py` |
| 6 | The preview explains when risk goes **up**. CVS is an average (as in [6]), so removing only a mild finding raises it; the ranking never suggests such a fix | `soar/prioritization.py` |

### C. Security fixes (found in the code review)

| # | Hole | Fix |
|---|---|---|
| 1 | **Any viewer could make himself admin**: the `profiles` update policy allowed changing `role` | Trigger `protect_profile_columns`: only an admin may change a role; 2FA columns only through the API (migration 006) |
| 2 | **2FA bypass**: an admin's browser could set a remediation to `approved` + `totp_verified` directly, and the worker ran it with no code | No browser insert/update on `remediations`; only the API (service key) writes them (migration 006) |
| 3 | **The API had no login check**: it trusted `admin_user_id` in the body, so anyone on the LAN could start scans, reject fixes, change importance, or **enrol 2FA for an admin who had none yet** | Every endpoint except `/health` needs the dashboard login (`Authorization: Bearer`, checked with Supabase or `SUPABASE_JWT_SECRET`). The role comes from the token. Viewer < analyst < admin (`common/auth.py`). The PDF is downloaded with the token |
| 4 | A TOTP code could be used again within ~90 s | Each code works once (`profiles.totp_last_step`) |

### D. Bugs from the real logs / data

| # | Bug | Fix |
|---|---|---|
| 1 | Topology page: **36 × HTTP 500** in `logs/api.log` ("Server disconnected"). One Supabase HTTP/2 connection was shared by API threads, and the twin made 2 queries per host | One client per thread. Loading uses 3 paged queries in total (`common/db.py`) |
| 2 | The ML input "rogue_asset" was **always 0** during a scan, because the rogue flag was set after scoring | `engine._mark_rogue()` runs before scoring |
| 3 | Selects without paging stopped at 1000 rows | `common/db.fetch_all()` in ticketing, report, network risk and prioritization |

**Tests:** 485 passed, 1 skipped (PyTorch training). Changes from v13:
- 32 honeypot tests removed
- what-if / attack-path tests moved to Fix Impact Preview tests
- new: `tests/test_tools.py` (25), plus login, role and replay tests in `test_api.py`, and auth/paging tests in `test_common_core.py`

**Not run here:** the real Nuclei / NetExec binaries, the PowerShell launcher, the Next.js
build, and real Supabase (migration 006 has not been run against a live database).

**To apply:**
1. Supabase SQL Editor → run `supabase/migrations/006_proposal_alignment.sql`
2. `.\run.bat stop`, then `.\run.bat update` (downloads Nuclei + NetExec, rebuilds the dashboard, scans)
3. `.\run.bat test`
4. Sign out of the dashboard and sign in again (the API now checks the login)

---

## v13 — Dependency-based digital twin, adapted from Jiang et al. (2024) (18 Nov 2026)

**In one line:** the digital twin is now a model of components (OS + each service) and their
dependencies. It computes component risk CRS = criticality × vulnerability score, ranks fixes by
virtual patching, compares itself with the paper's own CVSS-only formula, and checks its
predictions against the real re-scan after each fix (twin accuracy). Full method:
`docs/DIGITAL_TWIN.md`.

| # | What changed | Files | What it means for you |
|---|---|---|---|
| 1 | New twin model: components, dependency rules (embedding, data, interaction, network), CCS, CVS, CRS, fix ranking, paper baseline, prediction check | `soar/twin_model.py` (new) | The research-backed core. All weights are in one place at the top of the file |
| 2 | Loading the network for the twin, storing predictions, checking them after a scan | `soar/twin_store.py` (new); `api/main.py` `_load_hosts` now uses it (same result as before) | — |
| 3 | A fix request now stores the twin's prediction (`twin_prediction`) | `soar/approval.py` | If migration 005 isn't run yet, the request still works, just without a prediction |
| 4 | Every scan checks the predictions of verified fixes (`twin_checked` in the scan summary) | `scanner/engine.py` | A twin error can never break a scan |
| 5 | API: `GET /twin`, `POST /twin/criticality`, `POST /twin/dependency`, `POST /twin/dependency/remove`; `/whatif` also returns `twin` | `api/main.py`, `dashboard/lib/api.ts` | Changes need an admin account; all are in the audit log |
| 6 | Dashboard: Digital twin panel on Topology (patch priority, components, dependencies, baseline comparison, accuracy); "Importance" column on Assets; twin rows in the what-if box | `dashboard/components/TwinPanel.tsx` (new), `dashboard/app/topology/page.tsx`, `dashboard/app/assets/page.tsx` | — |
| 7 | Database: `assets.criticality`, table `twin_dependencies`, `remediations.twin_prediction` / `twin_result` | `supabase/migrations/005_digital_twin.sql` (new), `supabase/schema.sql` | **Run 005 once in the Supabase SQL Editor** |
| 8 | 47 new tests, including the full chain scan → prediction → fix → re-scan → accuracy | `tests/test_twin.py` (new) | — |
| 9 | Method, formulas, paper mapping, limitations; smoke-test steps 6.2–6.11 | `docs/DIGITAL_TWIN.md` (new), `docs/LAB_CHECKLIST.md` | Use them for the report and the viva |

**What stays the same:** scanner, CVE matching, the per-finding ML risk and the A–F grade, tickets,
the old what-if numbers, remediation, 2FA, honeypot, audit log, reports.

**Found by the tests while building it:** a prediction made for one fix looked wrong when two
fixes were applied before the same re-scan. Predictions for the same host are now checked
together.

**To apply:** run `005_digital_twin.sql` in Supabase, then `.\run.bat stop`, `.\run.bat update`,
`.\run.bat test`.

---

## v12 — Correct CVE matches per service, watchlist tickets, dashboard stop, audit out of git (18 Nov 2026)

**In one line:** found by running the whole pipeline on the real Metasploitable scan: OpenSSH,
telnet and rexec no longer get Linux-kernel CVEs, a watched CVE always gets a ticket,
`run.bat stop` really stops the dashboard in dev mode, and the audit trail stays out of git.

| # | What was wrong | What changed | Files |
|---|---|---|---|
| A | nmap lists two CPEs for some services (the program and the operating system, e.g. `cpe:/a:openbsd:openssh:4.7p1` and `cpe:/o:linux:linux_kernel`). python-nmap keeps only the last one, so OpenSSH (22), telnet (23) and rexec (512) were looked up as "linux kernel": **13 wrong CVEs** (Ruby, Apache, Samba CVEs that only *run on* Linux) and the real OpenSSH CVEs were never downloaded (1 in the database). | The scanner reads all CPEs from nmap's XML and keeps the program's one. The matcher never lets an OS/hardware CPE replace the product name (it uses the name, e.g. "OpenSSH"). NVD rows marked `vulnerable: false` ("runs on" platforms) are no longer stored. | `scanner/port_scan.py`, `intel/match.py`, `intel/sync_nvd.py` |
| C | A watched CVE whose version match was only a "maybe" raised an alert but got **no ticket**, although the Vulnerabilities page promises one. | It now gets a ticket tagged `[unconfirmed]`, with "check the version on the host before fixing" in the description. Unwatched unconfirmed matches still get no ticket (as before). | `soar/ticketing.py`, `dashboard/app/vulnerabilities/page.tsx` |
| D | In dev mode the dashboard was started through `npm.cmd`, so the saved PID was a `cmd` window. `run.bat stop` skipped it, and the next start failed with "port 3000 already in use" (seen in `logs\dashboard.err.log`). | Next.js is started with `node` directly (the PID is the dashboard). Before a start and on `stop`, a leftover dashboard from the old launcher (a node.exe running from this project's dashboard folder) is stopped once. | `start-native.ps1` |
| E | `audit/audit_chain.jsonl` (emails, IPs, honeypot usernames/passwords) was committed to git; `.gitignore` only covered `audit/*.log`. | `audit/` added to `.gitignore`. **You must also untrack it once** (below). | `.gitignore` |

**Effect on the real Metasploitable data** (same scan, same CVE database): 529 → 517 CVEs.
The 13 wrong matches on ports 22 / 23 / 512 are gone, and 1 real OpenSSH CVE (CVE-2023-48795) is
now found. CVE tickets (34) and the grade (F) are unchanged. More OpenSSH CVEs arrive after
`.\run.bat update`, because the scanner now reports OpenSSH's own CPE and the sync fetches it.

**Tests:** 436 test cases (15 new), 435 passed, 1 skipped (training, needs PyTorch). The new
tests fail on the v11 code and pass on v12. Real-data flow: 57 of 57 checks passed.
**Not run here:** the PowerShell change (no PowerShell in the test sandbox; checked by review and
a bracket/quote parse).

**To apply:**
1. `.\run.bat stop`, then `.\run.bat update` (re-downloads CVE data for the lab software without
   the platform rows, fetches OpenSSH CVEs, scans).
2. `.\run.bat test`
3. Take the audit trail out of git (it stays on your disk), then commit:
   ```
   git rm -r --cached audit
   git commit -m "Stop tracking the local audit trail"
   ```
   The old copies stay in the GitHub history. The repo is private; if you want them removed from
   history too, ask before doing it (it rewrites history for the whole team).

---

## v11 — IP on CVE tickets, push package clash fixed (16 Nov 2026)

**In one line:** CVE ticket titles now show which machine they are on, and the push
package no longer fights with the rest of the project over the `cryptography` version.

| # | What changed | Files | Why / what it means for you |
|---|---|---|---|
| 1 | CVE ticket titles end with the host IP, like the other tickets: `CVE-2007-2446 on netbios-ssn:445 (192.168.56.101)` | `soar/ticketing.py`, `tests/test_soar_flow.py` | With more than one target you can see at a glance which host a CVE ticket belongs to. Only **new** tickets get the new title; existing ones keep their old title (no duplicates are created, tickets are matched by vulnerability, not by title). |
| 2 | `requirements-push.txt` now pins `py-vapid==1.9.2` and `cryptography==42.0.8` | `requirements-push.txt` | The newest `py-vapid` (1.9.6) needs `cryptography` 46+, but the project pins 42.0.8. pip kept swapping versions and printed a dependency error on `run.bat test`. The older `py-vapid` works with 42.0.8, so nothing else changes. Push is still optional. |

**To apply:** `.\run.bat stop`, `.\run.bat update`, `.\run.bat test`.

---

## v10 — Tested, fixed, and brought in line with the proposal (15 Nov 2026)

**In one line:** the project now has an automated test suite (421 test cases), eight
real bugs found by it are fixed, and the five proposal features that were missing or
half-done are finished.

### A. Bugs found by the tests and fixed

| # | What was wrong | Files | What it means for you |
|---|---|---|---|
| 1 | **A failed scan closed tickets.** When nmap timed out on a host it came back with "0 open ports", and the system believed everything was fixed (13 Nov: 46 CVE tickets + 20 host tickets closed). | `scanner/port_scan.py`, `scanner/engine.py`, `scanner/uplink.py`, `soar/ticketing.py` | A host whose port scan failed or timed out is now marked `scan_ok = false`. Nothing is closed, resolved or re-graded for it, and you get a notification "Scan of a host did not finish". The per-host timeout is now 300 s (`SCAN_HOST_TIMEOUT` in `.env`). |
| 2 | **The SSH honeypot recorded nothing.** Its server class was not a real paramiko server, so every login attempt crashed the connection before the password was seen. | `honeypot/ssh_honeypot.py` | Fake SSH now records every username + password and always refuses. Proven with a real SSH client in the tests. |
| 3 | **HTTP default-password check never fired.** A normal "200 OK" was always skipped. | `scanner/default_creds.py` | It now first checks that the page really asks for a password (401 + Basic), then tries the 7 default pairs. A public website is never reported. |
| 4 | **CVE matching: "fixed in 2.2.8" still matched 2.2.8.** "Before version X" was treated like "up to and including X". | `intel/match.py`, `intel/sync_nvd.py`, `intel/db_init.py` | No more false positives on the fixed version. |
| 5 | **CVE matching missed OpenSSH 4.7p1 and similar.** "4.7p1" was read as 4.7.1. Letter versions (OpenSSL 1.0.2g vs 1.0.2k) were not ordered. | `intel/match.py` | `4.7p1` is 4.7; `1.0.2g` < `1.0.2h` < `1.0.2k`. |
| 6 | **Unknown version = "confirmed".** A service with no version was reported as a confirmed match (and got tickets). | `intel/match.py` | It is now "version-unconfirmed" (shown, no ticket), as the design said. |
| 7 | **PDF report: MITRE mapping was almost empty** (services were never passed to it) and remediated findings were counted as open. | `reports/pdf_report.py` | The report now maps default passwords, telnet, FTP, SSH, databases, KEV and rogue devices to ATT&CK, counts only open findings, and has an Assets table with grades. |
| 8 | **Score reasons doubled** every time a host was scored again. | `ml/risk_score.py` | Reasons are rebuilt each time. |

### B. Proposal features that were missing or half-done

| # | Feature (proposal) | What was added | Files |
|---|---|---|---|
| 1 | **Risk-trend tracking** | After every scan one risk point per host and one for the whole network is saved. The Overview chart now shows real risk (0-100) and open findings over time. | `scanner/uplink.py`, table `risk_history`, `dashboard/app/dashboard/page.tsx` |
| 2 | **CVE watchlist** | Add / remove CVE IDs on the Vulnerabilities page. A watched CVE found by a scan raises an alert and always gets a ticket. | `dashboard/app/vulnerabilities/page.tsx`, `intel/match.py`, `scanner/uplink.py`, `soar/ticketing.py` |
| 3 | **PWA push notifications** | The engine now really sends a web push for medium / high / critical notifications to every subscribed browser. Needs VAPID keys (`python -m common.webpush gen-keys`). | `common/webpush.py`, `common/notify.py` (new) |
| 4 | **Change detection** | New device, port opened, port closed (was the only one before), port reopened, software version changed. Shown in "Recent changes" on the Overview page. | `scanner/uplink.py`, table `asset_changes` |
| 5 | **HMAC-signed results** | The signature was written but never checked. Stored scan bundles are now verified when read back; the Audit page and `scanner.cli verify-bundles` show the result. | `scanner/uplink.py`, `common/crypto.py`, `api/main.py` |
| 6 | **Tests + test results** | `tests/` (14 files), `docs/TEST_RESULTS.md`, `docs/LAB_CHECKLIST.md`. | new |

### C. Other improvements

* **Honeypot:** any touch from inside the lab now raises an alert (reputation `internal`);
  private addresses are never sent to AbuseIPDB / OTX; one alert per source every 5 minutes
  (every attempt is still stored); the HTTP decoy also records HEAD/PUT/DELETE/OPTIONS and
  cannot be crashed by a wrong or huge Content-Length.
* **2FA:** replacing an existing 2FA setup now needs a current code (before, anyone who could
  reach the API could replace an admin's second factor). Lost phone: `run.bat totp-reset <email>`.
* **Launcher:** `run.bat update` now also downloads CISA KEV + EPSS, trains the ML model if it
  is missing, and fetches CVEs for software seen for the first time (then scans once more).
  New commands: `run.bat test`, `run.bat train`, `run.bat totp-reset <email>`.
* **Settings page:** new "Engine status" card (trained model or formula, CVE / KEV / EPSS counts,
  push ready or not), so the demo never claims more than is true.
* **One notification helper** (`common/notify.py`) replaces four copies of the same code.
* `.env.example` added (every setting explained, no values).

### D. What you must do once

1. **Supabase → SQL Editor:** run `supabase/migrations/004_trend_changes.sql`
   (tables `risk_history` and `asset_changes`). Until then scans still work; the trend chart
   and the changes list stay empty.
2. `.\run.bat update` (installs the optional `pywebpush` package, downloads KEV + EPSS, trains the model, scans).
3. `.\run.bat test` and write the result into `docs/TEST_RESULTS.md`.
4. Optional push: `.venv\Scripts\python -m common.webpush gen-keys`, put the three lines in
   `.env`, restart, then Settings → "Enable push on this device".
5. Go through `docs/LAB_CHECKLIST.md` on the live lab.

### E. Honest limits (say them in the viva)

* The test suite proves the logic and the protocols (real SSH, HTTP and TLS on loopback). It does
  **not** replace the live-lab checklist: real nmap + Npcap, real Metasploitable and real
  Supabase were not available where the tests were written.
* Web push was tested with a stand-in for the `pywebpush` package, not with a real browser.
* The PowerShell launcher changes could not be run here (no PowerShell).
* The API still trusts the `admin_user_id` sent by the browser for approvals (the 2FA code is the
  real gate). Checking the Supabase login token in the API is future work.

---

## v9 — Windows without Docker, full scan ("native" mode) (13 Nov 2026)

**In one line:** with `NETWORK_MODE=native` the whole project runs directly on Windows
(Python + Nmap/Npcap + Node.js), no Docker, and the scan is as complete as on Kali.

**Why:** in v8 (Docker Desktop) the engine sat inside a box behind Windows' NAT, so ARP,
MAC addresses, SYN scan and nmap OS detection were not possible. The Windows PC itself is on
the VirtualBox Host-only network, so running the engine directly on Windows removes that limit.

| # | File | What changed | Why |
|---|---|---|---|
| 1 | `common/netmode.py` | New mode `native`; `nmap_scanner()` also finds `nmap.exe` (PATH, `NMAP_PATH`, Program Files) | python-nmap only looked for Linux paths |
| 2 | `common/filelock.py` (new) | One lock helper for Linux (`fcntl`) and Windows (`msvcrt`) | "One scan at a time" and the audit chain lock did nothing on Windows |
| 3 | `common/audit.py`, `scanner/engine.py` | Use the new lock | Same safety on both systems |
| 4 | `common/scope_store.py` | Reads Windows adapters with PowerShell `Get-NetIPAddress` (skips loopback, 169.254.x.x, WSL/Hyper-V) | The engine's own IPs are always denied and shown on Settings |
| 5 | `scanner/discovery.py`, `scanner/port_scan.py` | Windows: discovery by `nmap -sn` (ARP + MAC via Npcap) instead of scapy; nmap found via the new helper | scapy would send on the Wi-Fi adapter |
| 6 | `common/svc.py` (new) | Runs a service with all its output in `logs\<name>.log` | No Docker to collect logs |
| 7 | `start-native.ps1` (new), `start.ps1` | `start.ps1` hands over to `start-native.ps1` when `.env` says `native`: asks for Administrator, checks Python/Nmap/Npcap/Node, creates `.venv`, builds the dashboard, starts api/soar/honeypot/dashboard in the background, `stop`/`logs`/`scan`/`enroll`/`check` | Same commands as before (`run.bat ...`) |
| 8 | `.env.example`, `docs/WINDOWS_NATIVE.md` (new), `.gitignore` (`logs/`) | New setting explained, full guide | |

**Proposal impact:** none removed; on Windows the scan is now equal to the Kali scan.
**Tested here:** Python compiles; lock (2 processes, busy + wait), audit chain with 6 parallel
writers (180 entries intact), Windows adapter parsing, mode switch; both PowerShell scripts parse
(PowerShell 7) and the mode hand-over works. **Not yet tested:** a real Windows PC (Npcap, nmap.exe,
Administrator window, dashboard build with npm on Windows).

---

## v8 — Run the whole engine on Windows (12 Nov 2026)

**In one line:** Mini-SOAR now runs on Windows with Docker Desktop. Kali is no longer
needed; VirtualBox only runs the lab targets (Metasploitable).

**Why:** using Kali for the engine was slow and hard (terminal, internet, copying files).
On Windows the dashboard, scans and fixes all run on one machine.

**The problem we had to solve:** on Kali the engine was plugged straight into the lab
network ("host networking"). Docker Desktop on Windows cannot do that: containers reach the
lab through Windows (NAT), and only normal TCP connections pass. ARP, SYN scans and nmap OS
detection need raw packets, so they do not work there.

| # | File | What changed | Why |
|---|---|---|---|
| 1 | `docker-compose.windows.yml` (new) | Windows version of the Docker setup: no host networking, API published on port 8000, `data/` and `audit/` stored in Docker volumes (`minisoar-data`, `minisoar-audit`), `secrets/` mounted read-only, `NETWORK_MODE=nat` forced | Docker Desktop has no host networking; SQLite and the audit file lock are not reliable on a Windows folder |
| 2 | `common/netmode.py` (new) | Two settings: `NETWORK_MODE` (`host` = Kali/Linux, `nat` = Windows) and `ENGINE_HOST_IPS` (this PC's lab IP, e.g. `192.168.103.1/24`) | The code needs to know where it runs |
| 3 | `scanner/discovery.py` | In `nat` mode: no ARP sweep; live hosts found by trying TCP connections on common ports (21, 22, 23, 25, 80, 139, 445, 3389 …) | ARP cannot pass through Windows NAT |
| 4 | `scanner/port_scan.py` | In `nat` mode: `-sT` connect scan instead of `-sS`, no `-O`; new helper guesses the OS from service banners/CPEs (e.g. "Linux - Ubuntu (from service banners)") | Raw SYN packets and OS fingerprinting need raw sockets |
| 5 | `common/scope_store.py` | Uses `ENGINE_HOST_IPS` for the "Networks the engine is connected to" buttons and always adds it to the never-touch list | Inside a Docker Desktop container, `ip addr` only shows Docker's own network |
| 6 | `start.ps1` (new) | Windows launcher: `start`, `scan [ip]`, `update`, `enroll <ip> [admin]`, `check <ip>`, `logs [service]`, `stop`; creates the engine SSH key with Python (paramiko) inside the image if missing | Same as `start.sh` on Kali |
| 7 | `run.bat` (replaced) | Now only runs `start.ps1` with the right PowerShell policy | Avoid "script is disabled" errors; the old `run.bat` used the Kali setup |
| 8 | `.gitattributes` (new) | Linux line endings for all files except `.ps1` / `.bat` | Windows Git otherwise changes line endings and breaks scripts inside the Linux containers |
| 9 | `.env.example`, `README.md`, `docs/WINDOWS_ENGINE.md` (new), `CLAUDE.md` | New settings explained; Windows quick start; full step-by-step guide | For you and the team |

**New `.env` lines on Windows**
```
NETWORK_MODE=nat
ENGINE_HOST_IPS=192.168.103.1/24
DENY_HOSTS=192.168.103.1
NEXT_PUBLIC_API_URL=auto
```

**What stays exactly the same:** CVE matching (NVD/EPSS/KEV), ML risk score and grade,
tickets and SLA, digital twin, attack paths, approved fixes with 2FA, verify, rollback,
TLS checks, change detection, audit log, dashboard and reports.

**What is weaker on Windows (say this honestly in the viva)**

| | Kali (host mode) | Windows (nat mode) |
|---|---|---|
| Host discovery | ARP + ping | TCP connect on common ports |
| Port scan | SYN (`-sS`) | connect (`-sT`), a bit slower, same ports |
| OS detection | nmap `-O` | guessed from service banners |
| MAC address | yes | no |
| Rogue-device detection | IP + MAC | IP only |
| Honeypot source IP | real attacker IP | may show Docker's gateway IP |

**Proposal impact:** none of the promised features is removed. "OS detection" is still
there (banner-based on Windows) and Scapy is still used in the Linux mode. The Kali way
(`./start.sh`, `docker-compose.yml`) still works unchanged, so both modes can be shown.

**Tested:** Python compiles; NAT-mode logic (scope, never-touch list, OS guess) tested with
sample data. **Not yet tested:** Docker Desktop on the real Windows PC and the PowerShell
script (to be confirmed on the first `run.bat update`).

---

## v7 — One-command target setup ("enroll") (2 Nov 2026)

**In one line:** preparing Metasploitable (or any Linux target) for auto-fix is now one command.

- `soar/enroll.py` (new), `start.sh enroll|check`, API `GET /targets/{ip}/check`, Assets page **Test** button.
- Asks the target admin password once (hidden, never stored), creates the `soar` user, installs
  the engine key, writes only the needed sudo rules (checked with `visudo`, backup kept), locks
  the password, clears the account expiry, then tests key login + sudo.
- Replaced the hard manual steps (vi/visudo, ssh-copy-id with legacy options, `chage`).

## v6 — Network scope from the dashboard (2 Nov 2026)

- **Settings → Network scope:** admin + 2FA sets allowed ranges, never-touch IPs and a written
  authorization note. Table `scope_config` (migration `003_dashboard_scope.sql`).
- Limits only `.env` can change: `AUTHORIZED_LAB_ONLY` master switch, private ranges only,
  /22 or smaller. The engine's own IPs are always denied. Every change is in the audit log.
- `start.sh scan` scans the whole authorized scope; `NEXT_PUBLIC_API_URL=auto` finds the API by itself.

## v5 — Digital twin explained (2 Nov 2026)

- What-if now also shows total exposure, open ports, critical/KEV/default-password counts,
  attack paths and the worst findings left, plus a note when the grade does not change
  (host risk = its single worst finding) or a fix matches nothing (port already closed).
- `stop_service 23` is treated as a port; the target IP is trimmed; a 404 lists scanned hosts.

## v4 — Review fixes (31 Oct 2026)

- Worker: refused plans fail once; auto-rollback only after a command really ran.
- Approval rules: only a dry-run can be approved, only a succeeded fix can be rolled back.
- Rogue alert only on first sight; host-level tickets close on re-scan; audit log file lock;
  one scan at a time (API returns 409 while busy).

## v3 — Windows targets (31 Oct 2026)

- Windows playbooks over OpenSSH/PowerShell: firewall rule, stop service, disable user, each
  with rollback and verification (not yet tested on a real Windows VM).
- Tickets for exposed risky ports (RDP, SMB, databases, backdoor ports).

## v2 — Accuracy and safety (27 Oct 2026)

- No duplicate services/CVEs across scans; closed ports and fixed CVEs detected on re-scan.
- Branch-aware CVE matching ("unconfirmed"), NVD vendor aliases, TLS checks for old servers.
- Suggested playbook on every ticket; protected port 22 / root / management account;
  verification after every fix; automatic and 2FA-protected manual rollback; multi-fix what-if.
