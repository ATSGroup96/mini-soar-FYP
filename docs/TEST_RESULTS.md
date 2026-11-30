# Mini-SOAR — Test results

Automated test suite in `tests/` (pytest). Run it on the project PC with:

```
.\run.bat test
```

(or `.venv\Scripts\python -m pip install -r requirements-dev.txt` once, then
`.venv\Scripts\python -m pytest`).

## Result of the last full run

| | |
|---|---|
| Date | 30 Nov 2026 (v15) |
| Where | Development sandbox (Linux, Python 3.13) with the project's own paramiko 3.4.0, FastAPI 0.111 and pyotp 2.9; not the project PC |
| Total test cases | 512 |
| Passed | 511 |
| Failed | 0 |
| Skipped | 1 (ML training: needs PyTorch, which the sandbox does not have) |

**What v15 changed in the tests:**
- new: `tests/test_v15_fixes.py` (23 cases), one per problem found by the module-by-module test
- the fake Supabase now refuses duplicate (asset, CVE, service) rows like the real database
- `/scan` tests now check the background job (`202` at once, then `/scan/status`), `/health`
  is minimal and `/status` needs a login
- kill-switch tests: the row ends "failed / not executed", rollback is refused

Also checked in v15 (outside pytest): the dashboard type check (`tsc --noEmit`, 0 errors, on
the project PC) and the real Metasploitable scan data from 18 Nov run through the new matcher,
ticketing, ranking and PDF report (see `docs/CHANGELOG.md` v15, "Real data").

**What v14 changed in the tests:**
- 32 honeypot tests removed (feature removed)
- the what-if and attack-path tests were rewritten as Fix Impact Preview tests
- new: 25 Nuclei/NetExec tests (`tests/test_tools.py`)
- new: tests for the API login and roles, TOTP replay, the automatic network rule, the live
  topology, paged Supabase reads, one client per thread, and the rogue flag before scoring

**Still to do:** run `.\run.bat test` on the project PC after v15 and note the result here.
The real Nuclei / NetExec binaries are never run by the tests (they are switched off in
`tests/conftest.py`). Their live behaviour is checked with `docs/LAB_CHECKLIST.md` §7.

## How the tests are kept safe

* The real `.env` is never read (python-dotenv is switched off for the tests).
* The real Supabase project is never contacted: an in-memory stand-in is used.
* A network guard lets a test connect only to this machine (127.0.0.1).
* Every test runs in its own empty temporary folder.

## What is real and what is a stand-in

| Part | In the tests |
|---|---|
| Engine code (scanner, intel, ml, soar, api, reports, common) | the real code |
| SSH (fixes, verify, enroll, default-password check) | real SSH protocol over loopback (paramiko client <-> test server) |
| HTTP (API, HTTP default-password check) | real HTTP over loopback |
| TLS check | real TLS handshake with a generated certificate |
| nmap | stand-in that returns nmap-shaped results (incl. a timed-out host) |
| Supabase | in-memory stand-in with the same tables, defaults and unique keys |
| NVD / EPSS / KEV / web push | stand-ins returning feed-shaped data |
| Nuclei / NetExec binaries | `subprocess.run` replaced by output in the tools' documented formats |
| Dashboard login (Supabase JWT) | token `t-<user id>` accepted by a stand-in check; the real check is unit-tested with PyJWT |

So the tests prove the logic and the protocols. They do not prove the live lab
(real nmap + Npcap, real Metasploitable, real Supabase): see `docs/LAB_CHECKLIST.md`.

## Summary by area

| Area | File | What it covers | Cases | Pass | Fail | Skip |
|---|---|---|---|---|---|---|
| Report | `tests/test_analysis.py` | MITRE ATT&CK mapping, PDF report | 6 | 6 | 0 | 0 |
| API gateway | `tests/test_api.py` | Every endpoint over HTTP with login + roles, background scan job, /health vs /status, 2FA enrolment (self only), TOTP replay, audit verify | 26 | 26 | 0 | 0 |
| Core security | `tests/test_common_core.py` | AES-256-GCM, HMAC signing, audit hash chain, file lock, network modes, syslog, API login check, paged reads, one client per thread | 36 | 36 | 0 | 0 |
| Safety guard | `tests/test_common_scope.py` | Authorization gate, allowlist, never-touch list, dashboard scope rules | 32 | 32 | 0 | 0 |
| End to end | `tests/test_engine_e2e.py` | Scan -> tickets -> approve -> fix -> re-scan -> closed; CLI; rogue flag before scoring | 14 | 14 | 0 | 0 |
| CVE intelligence | `tests/test_intel.py` | NVD/EPSS/KEV sync, version matching, watchlist | 51 | 51 | 0 | 0 |
| ML risk scoring | `tests/test_ml.py` | Features, expert formula, explanations, grades, training | 33 | 32 | 0 | 1 |
| Notifications + hygiene | `tests/test_notify_push.py` | Notifications, web push, launcher helpers, no secrets in code | 19 | 19 | 0 | 0 |
| Patch prioritization | `tests/test_prioritization.py` | Components, dependency rules (incl. automatic network rule), CCS/CVS/CRS, ranking, paper baseline, Fix Impact Preview = ranking numbers, prediction check, API, live topology | 63 | 63 | 0 | 0 |
| Scanner | `tests/test_scanner.py` | Discovery, port scan per mode, failed/timed-out scans, default passwords, TLS | 38 | 38 | 0 | 0 |
| Tickets + approval | `tests/test_soar_flow.py` | Tickets, SLA, admin + 2FA gates (code used once), worker, verify, rollback | 39 | 39 | 0 | 0 |
| Fix plans | `tests/test_soar_plan.py` | Suggested fixes, Linux + Windows commands, safety refusals, dry-run, kill switch | 55 | 55 | 0 | 0 |
| Real SSH | `tests/test_ssh_live.py` | Engine SSH code against a real loopback SSH server: fixes, verify, enroll | 27 | 27 | 0 | 0 |
| Nuclei + NetExec | `tests/test_tools.py` | Non-intrusive Nuclei command + parsing, NetExec read-only allow-list + parsing, scope, one finding format, ML mapping, tickets, prioritization, re-scan | 25 | 25 | 0 | 0 |
| Upload + detection | `tests/test_uplink.py` | Encrypted bundles, rogue devices, change detection, re-scan verification, risk trend | 25 | 25 | 0 | 0 |
| v15 fixes | `tests/test_v15_fixes.py` | Ports list, Scapy on Windows, scope edges, version ranges, distcc, one ticket per CVE on 2 ports, KEV-unconfirmed tickets, ML wording, ranking cache, anonymous FTP, kill switch, device authorize, MAC change, SLA timer, audit truncation, report sections, CVE row merge | 23 | 23 | 0 | 0 |

## Test cases

### Report (`tests/test_analysis.py`)

- [pass] mitre mapping from services and findings
- [pass] mitre clean host maps nothing
- [pass] mitre coverage is deduplicated
- [pass] report is built without cloud
- [pass] report contains findings grade and mitre
- [pass] report counts only open findings

### API gateway (`tests/test_api.py`)

- [pass] health offline
- [pass] status needs login and has engine details
- [pass] health reports cloud
- [pass] get scope
- [pass] set scope needs dashboard mode
- [pass] set scope admin 2fa and validation
- [pass] scan endpoint runs engine in background
- [pass] scan wait flag blocks until done
- [pass] scan busy and errors
- [pass] scan needs analyst role
- [pass] full remediation flow
- [pass] a totp code works only once
- [pass] viewer cannot request a fix
- [pass] request errors are 400
- [pass] reject and rollback guards
- [pass] totp enroll first time
- [pass] totp enroll is only for yourself
- [pass] totp cannot be replaced without current code
- [pass] totp reset cli
- [pass] matched step accepts neighbours only
- [pass] actions need cloud
- [pass] audit verify includes bundles
- [pass] audit verify detects tampering
- [pass] report pdf download
- [pass] target check
- [pass] health stays public

### Core security (`tests/test_common_core.py`)

- [pass] encrypt decrypt roundtrip
- [pass] encrypt uses fresh nonce
- [pass] tampered ciphertext is rejected
- [pass] json roundtrip
- [pass] wrong key length is refused
- [pass] signature verifies
- [pass] signature fails when body changes
- [pass] signature fails with other key
- [pass] old signature is a replay
- [pass] signing needs a key
- [pass] chain links and verifies
- [pass] empty chain is ok
- [pass] edited entry is detected
- [pass] deleted entry is detected
- [pass] audit is mirrored to cloud
- [pass] audit survives cloud failure
- [pass] chain stays intact with parallel writers
- [pass] non blocking lock reports busy
- [pass] network mode names[-host]
- [pass] network mode names[host-host]
- [pass] network mode names[nat-nat]
- [pass] network mode names[docker-desktop-nat]
- [pass] network mode names[windows-nat]
- [pass] network mode names[native-native]
- [pass] network mode names[windows-native-native]
- [pass] network mode names[NATIVE-native]
- [pass] network mode names[something-else-host]
- [pass] engine host interfaces parsing
- [pass] nmap scanner uses nmap path
- [pass] syslog sends udp packet
- [pass] syslog never raises when siem is down
- [pass] fetch all reads every page
- [pass] each thread gets its own client
- [pass] local jwt check
- [pass] remote check asks supabase
- [pass] require roles and header

### Safety guard (`tests/test_common_scope.py`)

- [pass] settings are read from env
- [pass] bad aes key becomes empty
- [pass] gate passes with lab switch and ranges
- [pass] gate refuses without master switch
- [pass] gate refuses without ranges
- [pass] is in scope[192.168.56.101-True]
- [pass] is in scope[192.168.56.1-False]
- [pass] is in scope[192.168.57.5-False]
- [pass] is in scope[8.8.8.8-False]
- [pass] is in scope[not-an-ip-False]
- [pass] is in scope[-False]
- [pass] assert in scope raises outside
- [pass] filter targets drops and audits
- [pass] filter targets needs authorization
- [pass] expand scope lists hosts without denied
- [pass] engine own ip is always denied
- [pass] engine host ips setting is denied
- [pass] validate accepts private 24
- [pass] validate rejects[ranges0-deny0-private]
- [pass] validate rejects[ranges1-deny1-too big]
- [pass] validate rejects[ranges2-deny2-not a valid network]
- [pass] validate rejects[ranges3-deny3-at least one]
- [pass] validate rejects[ranges4-deny4-deny list]
- [pass] validate rejects[ranges5-deny5-IPv4]
- [pass] validate respects ceiling
- [pass] dashboard scope overrides env
- [pass] dashboard scope needs authorized flag
- [pass] dashboard cannot beat env master switch
- [pass] dashboard row with oversized range is ignored
- [pass] falls back to env when cloud is down
- [pass] save scope needs a note when authorizing
- [pass] windows adapter parsing skips virtual and loopback

### End to end (`tests/test_engine_e2e.py`)

- [pass] scan offline runs the whole pipeline
- [pass] scan refuses without authorization
- [pass] out of scope target is never scanned
- [pass] second scan is refused while one runs
- [pass] scan to fix to closed ticket
- [pass] timed out scan closes nothing end to end
- [pass] new port between scans is reported
- [pass] cli show scope
- [pass] cli show scope fails closed
- [pass] cli scan and verify commands
- [pass] cli discover
- [pass] cli scan refused without authorization
- [pass] rogue flag is known before the risk score
- [pass] mark rogue offline does nothing

### CVE intelligence (`tests/test_intel.py`)

- [pass] init db is repeatable
- [pass] store parses nvd record
- [pass] store twice does not duplicate
- [pass] severity bands[9.8-critical]
- [pass] severity bands[9.0-critical]
- [pass] severity bands[8.9-high]
- [pass] severity bands[7.0-high]
- [pass] severity bands[4.0-medium]
- [pass] severity bands[0.1-low]
- [pass] severity bands[0-info]
- [pass] severity bands[None-None]
- [pass] exact version match with epss and kev
- [pass] other exact version does not match
- [pass] version inside range
- [pass] version after fix is not matched
- [pass] older branch is only unconfirmed
- [pass] end excluding bound is respected
- [pass] portable suffix is same version
- [pass] letter suffix ordering
- [pass] unknown version gives unconfirmed candidates
- [pass] unknown product gives nothing
- [pass] product name normalisation
- [pass] watchlist hit is marked
- [pass] match host prefers cpe and sorts kev first
- [pass] match host reads cloud watchlist
- [pass] service identity[svc0-expected0]
- [pass] service identity[svc1-expected1]
- [pass] service identity[svc2-expected2]
- [pass] service identity[svc3-expected3]
- [pass] service identity[svc4-expected4]
- [pass] service identity[svc5-expected5]
- [pass] service identity[svc6-expected6]
- [pass] service identity[svc7-expected7]
- [pass] os cpe does not turn a service into the kernel
- [pass] platform only rows are not stored
- [pass] match host without database rows is empty
- [pass] kev sync
- [pass] epss sync skips comment and header
- [pass] epss sync tries second source
- [pass] epss sync fails clearly when all sources down
- [pass] cpe to match string[cpe:/a:apache:http server:2.2.8-cpe:2.3:a:apache:http server]
- [pass] cpe to match string[cpe:2.3:a:vsftpd:vsftpd:2.3.4:*:*:*:*:*:*:*-cpe:2.3:a:vsftpd:vsftpd]
- [pass] cpe to match string[cpe:/o:linux:linux kernel:2.6-None]
- [pass] cpe to match string[cpe:/h:cisco:router-None]
- [pass] cpe to match string[-None]
- [pass] cpe to match string[garbage-None]
- [pass] vendor alias candidates
- [pass] sync cpe uses alias when first name has no cves
- [pass] sync cpe reads cpes from scans
- [pass] sync cpe without scans does nothing
- [pass] cli stats and init

### ML risk scoring (`tests/test_ml.py`)

- [pass] feature vector layout
- [pass] features handle missing values
- [pass] exposure is capped
- [pass] service criticality[ssh-0.9]
- [pass] service criticality[RDP-1.0]
- [pass] service criticality[telnet-0.95]
- [pass] service criticality[http-0.5]
- [pass] service criticality[unknown-thing-0.3]
- [pass] service criticality[None-0.3]
- [pass] oracle known value
- [pass] oracle is deterministic and bounded
- [pass] exploit signals raise the score
- [pass] unconfirmed version is discounted
- [pass] kev low cvss outranks high cvss no exploit
- [pass] training data is reproducible
- [pass] grades[0-A]
- [pass] grades[19.9-A]
- [pass] grades[20-B]
- [pass] grades[39.9-B]
- [pass] grades[40-C]
- [pass] grades[59.9-C]
- [pass] grades[60-D]
- [pass] grades[79.9-D]
- [pass] grades[80-F]
- [pass] grades[100-F]
- [pass] score vector falls back to formula without model
- [pass] score host sets host risk to worst finding
- [pass] score host keeps watchlist reason
- [pass] rescoring does not pile up reasons
- [pass] host with only default password still has risk
- [pass] clean host is grade a
- [skip] training learns the formula
- [pass] model status reports fallback

### Notifications + hygiene (`tests/test_notify_push.py`)

- [pass] notify stores a row
- [pass] notify never raises
- [pass] unknown level becomes info
- [pass] push is skipped when not configured
- [pass] push goes to every subscription
- [pass] low level notifications are not pushed
- [pass] dead subscription is removed and errors do not stop others
- [pass] generated vapid keys have the right shape
- [pass] gen keys command
- [pass] sync lab runs all feeds and survives one failure
- [pass] intel status counts
- [pass] train if missing skips existing model
- [pass] train without torch says so
- [pass] service runner writes log
- [pass] every python file compiles
- [pass] no secret is committed in source
- [pass] env example lists every setting without values
- [pass] schema and migration define the new tables
- [pass] requirements pin every package

### Patch prioritization (`tests/test_prioritization.py`)

- [pass] components are os plus each open service
- [pass] cve without port belongs to the os
- [pass] automatic rules embedding data interaction
- [pass] no dependencies across hosts unless the admin adds them
- [pass] manual row can hide an automatic dependency and bad rows are ignored
- [pass] cvs is a severity weighted average of finding risks
- [pass] baseline cvs is the papers equation 3 with cvss
- [pass] ccs uses dependents floor and admin weight
- [pass] crs is ccs times cvs and host risk is its worst component
- [pass] baseline ccs is the raw dependency count
- [pass] empty network
- [pass] ranking puts the backdoor first and only lists real gains
- [pass] protected port is never suggested but its account lock is
- [pass] locking a default account is rescored
- [pass] importance changes which host is fixed first
- [pass] dependencies change the order
- [pass] baseline misses a default password without cve and ours does not
- [pass] given candidate list is used
- [pass] prediction lists what should change
- [pass] check matches when the scan agrees
- [pass] check fails when the port is still open
- [pass] check fails when risk is far from the prediction
- [pass] two fixes between scans are checked together
- [pass] check waits when host missing or scan failed
- [pass] accuracy summary
- [pass] preview never changes the real data
- [pass] stop service by name or port number
- [pass] lock account clears the default password
- [pass] several fixes together
- [pass] fix that matches nothing is reported
- [pass] minor fix explains why the host grade stays
- [pass] preview drop equals the ranked drop
- [pass] directory server is needed by the other hosts
- [pass] no directory server means no network edges
- [pass] topology graph
- [pass] prioritization endpoint
- [pass] prioritization needs a login
- [pass] prioritization without cloud is 503
- [pass] prioritization works before migration 006
- [pass] fix preview matches the ranking
- [pass] fix preview errors
- [pass] fix preview ignores closed ports
- [pass] topology endpoint
- [pass] set importance
- [pass] prioritization changes need an admin
- [pass] add hide and remove dependencies
- [pass] bad dependency is 400[not-an-ip|21-192.168.56.101|3306-data]
- [pass] bad dependency is 400[192.168.56.101|99999-192.168.56.101|3306-data]
- [pass] bad dependency is 400[192.168.56.101|ftp-192.168.56.101|3306-data]
- [pass] bad dependency is 400[192.168.56.101|21-192.168.56.101|21-data]
- [pass] bad dependency is 400[192.168.56.101|21-192.168.56.101|3306-magic]
- [pass] dependency before migration is 409
- [pass] fix request stores the preview for the approver
- [pass] approval stores a fresh preview
- [pass] fix request without the new columns still works
- [pass] custom action gets no prediction
- [pass] next scan checks verified predictions
- [pass] wrong prediction counts against accuracy
- [pass] old version 1 prediction is still checked
- [pass] unverified or unscanned fixes are not checked
- [pass] scan runs the prediction check and never breaks it
- [pass] end to end preview fix rescan and check
- [pass] large host ranks quickly

### Scanner (`tests/test_scanner.py`)

- [pass] discovery only touches in scope targets
- [pass] discovery whole scope when no target
- [pass] discovery merges arp and nmap
- [pass] nat mode discovers with tcp ping and no arp
- [pass] host and native mode use plain ping scan
- [pass] discovery survives missing nmap
- [pass] port scan parses open services
- [pass] port scan refuses out of scope
- [pass] port scan flags per mode[host-wanted0-unwanted0]
- [pass] port scan flags per mode[native-wanted1-unwanted1]
- [pass] port scan flags per mode[nat-wanted2-unwanted2]
- [pass] full ports flag
- [pass] failed scan is not reported as no open ports
- [pass] host timeout is a failed scan
- [pass] timeout of another host does not matter
- [pass] host timeout setting
- [pass] application cpe wins over operating system cpe
- [pass] cpe without raw xml falls back to python nmap
- [pass] broken xml is harmless
- [pass] host with really no open ports is ok
- [pass] cpe given as list
- [pass] os guess from banners[svc0-Microsoft Windows (from service banners)]
- [pass] os guess from banners[svc1-Linux - Ubuntu (from service banners)]
- [pass] os guess from banners[svc2-Linux / Unix (from service banners)]
- [pass] os guess from banners[svc3-]
- [pass] banner os guess used when nmap has none
- [pass] http default password is found
- [pass] http strong password is not flagged
- [pass] http public page is not flagged
- [pass] http check closed port is quiet
- [pass] check host runs only known services
- [pass] check host refuses out of scope
- [pass] credential list is small and documented
- [pass] tls reads self signed certificate
- [pass] tls flags expired certificate
- [pass] tls returns none for plain port
- [pass] tls check host picks tls like services
- [pass] tls refuses out of scope

### Tickets + approval (`tests/test_soar_flow.py`)

- [pass] totp verify and sealed secret
- [pass] totp old code is rejected
- [pass] totp enrolment uri and qr
- [pass] tickets opened for priority findings
- [pass] ticket severity sla and suggested fix
- [pass] no duplicate tickets on rescan
- [pass] unconfirmed version does not open a ticket
- [pass] unconfirmed but kev listed cve gets a marked ticket
- [pass] low risk cve gets no ticket but watchlisted one does
- [pass] watchlisted unconfirmed cve gets a marked ticket
- [pass] watchlisted confirmed ticket has no unconfirmed tag
- [pass] overdue tickets are escalated once
- [pass] resolved tickets are not escalated
- [pass] tickets close when rescan shows the fix
- [pass] failed scan closes no tickets
- [pass] partial scan only judges scanned hosts
- [pass] ticketing is a no op offline
- [pass] request creates dry run without touching the host
- [pass] request for unsafe or out of scope target is refused
- [pass] windows os is picked from the asset
- [pass] admin with valid code approves
- [pass] non admin cannot approve[analyst]
- [pass] non admin cannot approve[viewer]
- [pass] wrong code is refused and audited
- [pass] admin without 2fa cannot approve
- [pass] only a dry run can be approved
- [pass] reject sends ticket back to open
- [pass] worker applies verifies and resolves
- [pass] worker ignores everything that is not approved
- [pass] fix that does not verify is rolled back
- [pass] failed command is rolled back
- [pass] ssh login failure changes nothing and does not roll back
- [pass] refused plan fails once
- [pass] row approved without totp is not executed
- [pass] kill switch stops the worker from changing hosts
- [pass] row without target fails cleanly
- [pass] admin rollback with 2fa
- [pass] only an executed fix can be rolled back
- [pass] the same totp code is refused the second time

### Fix plans (`tests/test_soar_plan.py`)

- [pass] default password locks the account
- [pass] anonymous ftp blocks the port
- [pass] cleartext services are stopped[telnet-telnet]
- [pass] cleartext services are stopped[shell-shell]
- [pass] cleartext services are stopped[login-login]
- [pass] cleartext services are stopped[exec-exec]
- [pass] backdoor ports are blocked[1524]
- [pass] backdoor ports are blocked[6667]
- [pass] backdoor ports are blocked[3632]
- [pass] backdoor ports are blocked[1099]
- [pass] backdoor ports are blocked[8787]
- [pass] exposed admin services are blocked[3306]
- [pass] exposed admin services are blocked[5432]
- [pass] exposed admin services are blocked[5900]
- [pass] exposed admin services are blocked[2049]
- [pass] exposed admin services are blocked[3389]
- [pass] exposed admin services are blocked[445]
- [pass] backdoored build is blocked
- [pass] any other cve blocks until patched
- [pass] ssh port is never suggested for blocking
- [pass] nothing to suggest without port or finding
- [pass] windows target gets windows params
- [pass] every suggestion builds a valid plan
- [pass] block port plan
- [pass] stop service plan covers systemd initd and inetd
- [pass] disable account plan
- [pass] dangerous or invalid plans are refused[block port-params0-SSH access]
- [pass] dangerous or invalid plans are refused[block port-params1-Invalid port]
- [pass] dangerous or invalid plans are refused[block port-params2-Invalid port]
- [pass] dangerous or invalid plans are refused[block port-params3-Invalid protocol]
- [pass] dangerous or invalid plans are refused[block port-params4-Unsafe]
- [pass] dangerous or invalid plans are refused[stop service-params5-stopping SSH]
- [pass] dangerous or invalid plans are refused[stop service-params6-stopping SSH]
- [pass] dangerous or invalid plans are refused[stop service-params7-Unsafe]
- [pass] dangerous or invalid plans are refused[stop service-params8-Unsafe]
- [pass] dangerous or invalid plans are refused[disable account-params9-lock out]
- [pass] dangerous or invalid plans are refused[disable account-params10-lock out]
- [pass] dangerous or invalid plans are refused[disable account-params11-Unsafe]
- [pass] dangerous or invalid plans are refused[disable account-params12-Unsafe]
- [pass] dangerous or invalid plans are refused[format disk-params13-Unknown action type]
- [pass] plan for out of scope host is refused
- [pass] windows block port plan
- [pass] windows stop service saves start type for rollback
- [pass] windows disable account plan and refusals
- [pass] os family[Microsoft Windows 10-windows]
- [pass] os family[Linux 2.6.X-linux]
- [pass] os family[-linux]
- [pass] os family[None-linux]
- [pass] dry run shows commands and runs nothing
- [pass] windows dry run is readable
- [pass] apply needs approval and totp
- [pass] force dry run is a kill switch
- [pass] apply and rollback run the planned commands
- [pass] ssh settings are required
- [pass] run remote refuses out of scope

### Real SSH (`tests/test_ssh_live.py`)

- [pass] ssh default password is found
- [pass] ssh strong password is not flagged
- [pass] ssh check on dead port is quiet
- [pass] run remote returns output and exit code
- [pass] run remote raises when a command fails and stops
- [pass] run remote without check keeps going
- [pass] wrong key cannot log in
- [pass] unreadable key file is reported
- [pass] apply and rollback over real ssh
- [pass] verify account lock reads passwd status[msfadmin L 05/20/2012 0 99999 7 -1-True]
- [pass] verify account lock reads passwd status[msfadmin LK 2012-05-20 0 99999 7 -1 (Password locked.)-True]
- [pass] verify account lock reads passwd status[msfadmin P 05/20/2012 0 99999 7 -1-False]
- [pass] verify account lock reads passwd status[passwd: user 'msfadmin' does not exist-False]
- [pass] verify port closed and open
- [pass] verify stop service uses known port
- [pass] verify stop service without port asks the host
- [pass] verify without anything to check is not fixed
- [pass] verify is not fixed when host unreachable
- [pass] check target ready
- [pass] check target not ready without sudo
- [pass] check target reports login failure
- [pass] enroll settings rules
- [pass] public key line is derived from private key
- [pass] enroll refuses out of scope and own account
- [pass] full enroll flow over ssh
- [pass] enroll wrong admin password
- [pass] enroll stops when iptables is missing

### Nuclei + NetExec (`tests/test_tools.py`)

- [pass] targets only from this hosts open tcp ports
- [pass] command is non intrusive
- [pass] parse keeps real findings for this host only
- [pass] check host runs nuclei once and never outside scope
- [pass] nuclei missing or failing is harmless
- [pass] only read only commands are built
- [pass] exploit and credential options are refused[extra0]
- [pass] exploit and credential options are refused[extra1]
- [pass] exploit and credential options are refused[extra2]
- [pass] exploit and credential options are refused[extra3]
- [pass] exploit and credential options are refused[extra4]
- [pass] exploit and credential options are refused[extra5]
- [pass] exploit and credential options are refused[extra6]
- [pass] exploit and credential options are refused[extra7]
- [pass] other protocol or host is refused
- [pass] parsers
- [pass] netexec check host
- [pass] tool finding becomes a scorable vulnerability
- [pass] merge confirms a cve and marks default logins
- [pass] cve named by nuclei gets epss and kev
- [pass] scan stores tool findings and opens tickets
- [pass] tools can be switched off
- [pass] a crashing tool never breaks the scan
- [pass] old database still stores cve findings
- [pass] mitre maps tool findings

### Upload + detection (`tests/test_uplink.py`)

- [pass] offline mode stores encrypted signed bundle
- [pass] tampered bundle is rejected
- [pass] bundle signed with other key is rejected
- [pass] verify stored bundles reports bad files
- [pass] verify with no bundles
- [pass] first scan creates rows
- [pass] rogue alert only on first sight
- [pass] authorized device is not rogue
- [pass] rescan does not duplicate rows
- [pass] tls certificates are replaced not piled up
- [pass] no change events on first scan of a host
- [pass] closed port is detected and vuln marked fixed
- [pass] new port raises alert
- [pass] reopened port and regression are detected
- [pass] version change is detected
- [pass] missing version answer is not a change
- [pass] analyst decision survives rescan
- [pass] failed scan of a host changes nothing
- [pass] other hosts in the same scan are still processed
- [pass] risk history per host and network
- [pass] risk trend goes down after a fix
- [pass] network risk is average of all assets
- [pass] watchlist hit alerts once
- [pass] cve added to watchlist later alerts on next scan
- [pass] upload works when new tables are missing

### v15 fixes (`tests/test_v15_fixes.py`)

- [pass] every port a later check needs is scanned
- [pass] default ports has no duplicates
- [pass] scapy arp runs on windows native on the lab adapter
- [pass] scapy arp on linux uses default iface and survives errors
- [pass] scope never includes network or broadcast address
- [pass] stale feeds
- [pass] version range from nmap is not read as one exact version
- [pass] version span partly affected is unconfirmed
- [pass] host interval parsing
- [pass] distccd gets its cve although nvd files it under samba
- [pass] same cve on 139 and 445 is one ticket and closes only when both gone
- [pass] reason wording follows the feature value
- [pass] anonymous ftp gets no lock account candidate
- [pass] prioritization overview is cached until the data changes
- [pass] worker escalates overdue tickets on a timer
- [pass] admin authorizes and revokes a device
- [pass] mac change is detected and revokes authorization
- [pass] removing the newest audit entries is detected
- [pass] cloud copy reveals local truncation
- [pass] report groups ports and has the new sections
- [pass] nuclei and matcher report of one cve share one row
- [pass] stored network knows anonymous ftp from the ticket
- [pass] same cve in two different programs stays two tickets
