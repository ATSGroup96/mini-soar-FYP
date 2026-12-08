# Dataset card: Mini-SOAR exploitation model

Built: 2026-12-08 14:50 UTC by `python -m ml.real_dataset`
File: `data/ml/dataset.csv` (not in git: large and rebuilt from the sources)

## Sources (all public, no synthetic values)
- **NVD** (CVSS score + vector, CWE, publish date). Last sync: 2026-12-07
- **FIRST EPSS** score + official percentile on each snapshot date (table `epss_history`)
- **CISA KEV** `dateAdded` -> label. Last sync: 2026-12-08

## Label
For snapshot date S: **1** if CISA added the CVE to KEV on or after S and before the end of the label window, else **0**. The window is 12 months, except for the test snapshot 2026-03-01: 8 months (to 2026-11-01), because 12 months after it are not over yet.

## Rows per snapshot
| Snapshot | Split | Label window | EPSS rows | Not in NVD | Not public yet | Before 2016 | Rejected | No CVSS | Already in KEV | **Rows** | **Positives** | Positive % |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 2022-03-01 | train | to 2023-03-01 | 170,903 | 0 | 63 | 73,510 | 28 | 0 | 361 | **96,941** | **268** | 0.276% |
| 2023-03-01 | train | to 2024-03-01 | 196,574 | 0 | 60 | 73,507 | 101 | 2 | 721 | **122,183** | **54** | 0.044% |
| 2024-03-01 | train | to 2025-03-01 | 237,387 | 0 | 64 | 74,297 | 10,415 | 3 | 914 | **151,694** | **57** | 0.038% |
| 2025-03-01 | val | to 2026-03-01 | 280,320 | 0 | 16 | 74,315 | 10,824 | 458 | 1,104 | **193,603** | **70** | 0.036% |
| 2026-03-01 | test | to 2026-11-01 | 317,858 | 0 | 15 | 73,508 | 50 | 3,540 | 1,343 | **239,402** | **56** | 0.023% |
| **Total** | | | | | | | | | | **803,823** | **505** | 0.063% |

## Columns
- `snapshot`, `split`, `cve_id`, `label`, `published`
- `age_days`: days from publish date to S
- `epss`, `epss_percentile`: EPSS on S (the model uses the percentile)
- `cvss_score`: CVSS base score from NVD (v3.x; v2 only for the few without v3)
- CVSS vector parts as 0/1: `cvss_v2`, `av_network`, `av_adjacent`, `av_local`, `ac_low`, `pr_none`, `pr_low`, `ui_none`, `scope_changed`, `conf_high`, `integ_high`, `avail_high`
- `cwe`: weakness type from NVD (empty when none)

## Design choices
- Snapshots on 1 March (EPSS v2 from Feb 2022 scores every CVE; each date is before an EPSS model switch). Round 2: train 2022 + 2023 + 2024, validation 2025, test 2026 (never seen before the final run).
- Round 1 (train 2022 + 2023, validation 2024, test 2025) is kept in `docs/ml/results_round1.md` and `docs/ml/dataset_card_round1.md`.
- Removed: CVEs not in NVD, not public yet on S, NVD-rejected, already in KEV before S.
- Removed: CVEs published before 2016 and CVEs without a CVSS score (both leak the label, see the audit below).

## Leakage audit
Why 2016: share of CVEs published before 2016 that have a CVSS v3 vector today.

| Pre-2016 CVEs | Count | With CVSS v3 |
|---|---|---|
| In KEV | 198 | 100.0% |
| Not in KEV | 74,129 | 1.6% |

Before 2016 NVD scored CVEs in CVSS v2; today almost only the KEV-listed old CVEs also have v3, so "old CVE with v3" would tell the label. These rows are left out.

In the kept rows, positives and negatives should look alike in how NVD filled them in:

| Snapshot | Label | Rows | With CVSS v3 | With a real CWE | Mean CVSS |
|---|---|---|---|---|---|
| 2022-03-01 | 1 | 268 | 100.0% | 70.1% | 8.29 |
| 2022-03-01 | 0 | 96,673 | 99.8% | 84.1% | 7.16 |
| 2023-03-01 | 1 | 54 | 100.0% | 77.8% | 8.10 |
| 2023-03-01 | 0 | 122,129 | 99.8% | 83.7% | 7.12 |
| 2024-03-01 | 1 | 57 | 100.0% | 82.5% | 8.61 |
| 2024-03-01 | 0 | 151,637 | 99.8% | 83.2% | 7.04 |
| 2025-03-01 | 1 | 70 | 100.0% | 91.4% | 8.31 |
| 2025-03-01 | 0 | 193,533 | 99.9% | 84.0% | 6.97 |
| 2026-03-01 | 1 | 56 | 100.0% | 91.1% | 8.23 |
| 2026-03-01 | 0 | 239,346 | 99.9% | 85.8% | 6.91 |

## Limitations
1. CVSS and CWE are today's NVD values; NVD sometimes changes them after S (small leak).
2. KEV lists exploitation that CISA confirmed; label 0 does not mean "never exploited".
3. EPSS model versions differ between snapshots (v2 in 2022-2023, v3 in 2024-2025, v4 in 2026); the percentile is used.
4. Positives are rare (see Positive %), so PR-AUC is reported next to simple baselines.
5. CVEs published before 2016 are not in the data: for them the model works outside its training range (CVEs in KEV still go to the top by rule).
6. CVSS v2 vectors have no user-interaction part (`ui_none` = 0, `cvss_v2` = 1).
7. The same CVE can appear in several snapshots (e.g. label 0 in 2022 train and 1 in 2025 test). This is normal in a time split: each row only uses what was known on its date.
8. The 2022 positive rate is much higher than in later years (CISA added a backlog of older CVEs to KEV that year), so the probabilities are calibrated on the validation year.
9. "Rejected" is today's NVD status: a CVE rejected after S was a valid CVE on S. Today every rejected CVE has no CVSS score (so the no-CVSS rule would remove it too) and none is in KEV, so leaving them out changes no positive.
10. The test window is 8 months while training uses 12 months: ranking is compared fairly, but probabilities are not exact for the test window.
