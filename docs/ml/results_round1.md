# Results: exploitation model (ML plan step C)

Trained: 2026-12-08 14:29 UTC by `python -m ml.train_kev` (8.1 min). Label: added to CISA KEV within 12 months. Data: `docs/ml/dataset_card.md`.

| Split | Rows | Positives |
|---|---|---|
| train | 219,124 | 322 |
| val | 151,694 | 57 |
| test | 193,603 | 70 |

## Settings chosen on validation (2024) only
Mean validation PR-AUC of 2 seeds. Rule fixed before the run: within 0.005 of the best, the simplest wins.

| CWE types | Positive weight | Val PR-AUC |
|---|---|---|
| 10 | full (679.5) | 0.0091 |
| 10 | sqrt (26.1) | 0.0084 |
| 15 | full (679.5) | 0.0076 |
| 15 | sqrt (26.1) | 0.0103 |
| 25 | full (679.5) | 0.0057 |
| 25 | sqrt (26.1) | 0.0076 |

Chosen: 10 CWE types, weight sqrt.

## Test 2025 (opened once, after all choices)
Random ranking would give PR-AUC = positive rate = 0.00036.

| Scorer | PR-AUC (95% CI) | ROC-AUC (95% CI) | Top 1%: coverage / efficiency | Top 5% | Top 10% |
|---|---|---|---|---|---|
| Neural network (MLP) | 0.0012 (0.0007-0.0024) | 0.652 (0.585-0.719) | 10.0% / 0.4% | 17.1% / 0.1% | 30.0% / 0.1% |
| Logistic regression | 0.0008 (0.0006-0.0014) | 0.670 (0.605-0.733) | 1.4% / 0.1% | 21.4% / 0.2% | 32.9% / 0.1% |
| EPSS only | 0.0074 (0.0012-0.0349) | 0.582 (0.496-0.662) | 12.9% / 0.5% | 25.7% / 0.2% | 30.0% / 0.1% |
| CVSS only | 0.0008 (0.0006-0.0011) | 0.724 (0.674-0.776) | 3.6% / 0.1% | 14.8% / 0.1% | 28.8% / 0.1% |
| Shimizu rule [3] | 0.0009 (0.0006-0.0015) | 0.688 (0.639-0.738) | 7.7% / 0.3% | 20.8% / 0.2% | 27.3% / 0.1% |

## Is the MLP better? (paired bootstrap on the test year)

| Comparison | PR-AUC difference | 95% CI | Resamples where MLP is better |
|---|---|---|---|
| MLP - EPSS only | -0.0062 | -0.0330 to -0.0002 | 1.4% |
| MLP - Logistic regression | +0.0003 | -0.0000 to +0.0012 | 95.8% |
| MLP - CVSS only | +0.0004 | -0.0002 to +0.0015 | 91.3% |
| MLP - Shimizu rule [3] | +0.0003 | -0.0001 to +0.0010 | 93.7% |

A difference is only clear when its 95% CI does not include 0.

## Stability over 5 seeds

| Seed | Best epoch | Val PR-AUC | Test PR-AUC |
|---|---|---|---|
| 11 | 12 | 0.0118 | 0.0009 |
| 12 | 18 | 0.0056 | 0.0012 |
| 13 | 13 | 0.0052 | 0.0011 |
| 14 | 27 | 0.0143 | 0.0011 |
| 15 (saved: median val) | 16 | 0.0067 | 0.0012 |

Test PR-AUC over the 5 seeds: 0.0011 +/- 0.0001.

## Calibration (test)
Brier score: MLP 0.000361, logistic regression 0.000362.

## Notes
- EPSS-only ranks by the EPSS percentile on the snapshot date (EPSS predicts 30 days; our label is 12 months).
- Shimizu rule [3]: its first step (KEV) does not apply because CVEs already in KEV were removed; its 0.088 threshold was set for EPSS v3, our snapshots use v2 and v3.
- All settings were chosen on validation; the test year was used once, for this table.
