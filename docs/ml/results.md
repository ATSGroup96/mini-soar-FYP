# Results: exploitation model (ML plan step C, round 2)

Trained: 2026-12-08 15:08 UTC by `python -m ml.train_kev` (16.6 min). Label: added to CISA KEV (12-month window; the test window is 2026-03-01 to 2026-11-01). Data: `docs/ml/dataset_card.md`.

Round 1 (test 2025, where the model was behind EPSS alone) is kept in `docs/ml/results_round1.md`. Round 2 was designed with train + validation only; the 2026 test year was not looked at before this run.

| Split | Snapshots | Rows | Positives |
|---|---|---|---|
| train | 2022-03-01, 2023-03-01, 2024-03-01 | 370,818 | 379 |
| val | 2025-03-01 | 193,603 | 70 |
| test | 2026-03-01 | 239,402 | 56 |

## Settings chosen on validation (2025) only
Mean validation PR-AUC of 2 seeds. Rule fixed before the run: within 10% of the best, the simplest wins.

| CWE types | Age feature | Equal weight per year | Val PR-AUC |
|---|---|---|---|
| 10 | on | off | 0.0015 |
| 10 | on | on | 0.0016 |
| 10 | off | off | 0.0024 |
| 10 | off | on | 0.0021 |
| 15 | on | off | 0.0012 |
| 15 | on | on | 0.0010 |
| 15 | off | off | 0.0013 |
| 15 | off | on | 0.0013 |
| 25 | on | off | 0.0012 |
| 25 | on | on | 0.0011 |
| 25 | off | off | 0.0050 |
| 25 | off | on | 0.0047 |

Chosen: 25 CWE types, age off, equal year weight off.

## Blend with EPSS (chosen on validation)
Final score = w x model rank + (1 - w) x EPSS percentile. w = 0 means EPSS alone.

| w | 0.0 | 0.1 | 0.2 | 0.3 | 0.4 | 0.5 | 0.6 | 0.7 | 0.8 | 0.9 | 1.0 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Val PR-AUC | 0.0074 | 0.0092 | 0.0071 | 0.0060 | 0.0056 | 0.0052 | 0.0051 | 0.0049 | 0.0066 | 0.0088 | 0.0027 |

Chosen w = 0.1.

## Test 2026-03-01 to 2026-11-01 (opened once, after all choices)
Random ranking would give PR-AUC = positive rate = 0.00023.

| Scorer | PR-AUC (95% CI) | ROC-AUC (95% CI) | Top 1%: coverage / efficiency | Top 5% | Top 10% |
|---|---|---|---|---|---|
| Final score: model + EPSS blend | 0.0034 (0.0015-0.0125) | 0.647 (0.553-0.750) | 17.9% / 0.4% | 42.9% / 0.2% | 46.4% / 0.1% |
| Neural network (MLP) alone | 0.0014 (0.0008-0.0030) | 0.720 (0.644-0.796) | 16.1% / 0.4% | 35.7% / 0.2% | 41.1% / 0.1% |
| Logistic regression | 0.0016 (0.0007-0.0065) | 0.694 (0.615-0.777) | 7.1% / 0.2% | 26.8% / 0.1% | 46.4% / 0.1% |
| EPSS only | 0.0082 (0.0014-0.0428) | 0.640 (0.544-0.742) | 16.1% / 0.4% | 42.9% / 0.2% | 46.4% / 0.1% |
| CVSS only | 0.0007 (0.0004-0.0015) | 0.725 (0.660-0.785) | 9.5% / 0.2% | 18.6% / 0.1% | 30.0% / 0.1% |
| Shimizu rule [3] | 0.0011 (0.0007-0.0016) | 0.775 (0.713-0.830) | 8.6% / 0.2% | 42.9% / 0.2% | 47.8% / 0.1% |

## Differences (paired bootstrap on the test year)

| Comparison | PR-AUC difference | 95% CI | Resamples where the first is better |
|---|---|---|---|
| Final score: model + EPSS blend - EPSS only | -0.0048 | -0.0365 to +0.0019 | 24.2% |
| Final score: model + EPSS blend - CVSS only | +0.0027 | +0.0006 to +0.0118 | 99.8% |
| Final score: model + EPSS blend - Shimizu rule [3] | +0.0023 | +0.0006 to +0.0111 | 100.0% |
| Neural network (MLP) alone - EPSS only | -0.0068 | -0.0411 to +0.0001 | 3.0% |
| Neural network (MLP) alone - Logistic regression | -0.0001 | -0.0040 to +0.0008 | 37.8% |

A difference is only clear when its 95% CI does not include 0.

## Stability over 5 seeds (MLP alone)

| Seed | Best epoch | Val PR-AUC | Test PR-AUC |
|---|---|---|---|
| 11 | 6 | 0.0011 | 0.0011 |
| 12 | 7 | 0.0084 | 0.0011 |
| 13 | 25 | 0.0014 | 0.0014 |
| 14 (saved: median val) | 24 | 0.0027 | 0.0014 |
| 15 | 5 | 0.0155 | 0.0011 |

Test PR-AUC over the 5 seeds: 0.0012 +/- 0.0002.

## Calibration (test)
Brier score: MLP 0.000234, logistic regression 0.000234. The test window is 8 months and training uses 12 months, so probabilities are only approximate here.

## Notes
- EPSS-only ranks by the EPSS percentile on the snapshot date (EPSS predicts 30 days; our label is up to 12 months).
- Shimizu rule [3]: its first step (KEV) does not apply because CVEs already in KEV were removed; its 0.088 threshold was set for EPSS v3.
- The blend can only be guaranteed not to be worse than EPSS alone on validation (w = 0 is one of the options); on the test year it is measured, not guaranteed.
- All settings were chosen on validation; the test year was used once, for this table.
