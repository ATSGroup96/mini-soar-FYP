# Mini-SOAR ML: exploitation model on real data

One page for the team and the viva. The full explanation with every formula, graph and the
viva questions is `MiniSOAR_ML_Explained.docx` in the project folder.

## What it answers
For each CVE: will CISA add it to the Known Exploited Vulnerabilities list (KEV, confirmed real
attacks) within the next 12 months? The answer feeds the exploit part of the risk score.

## Data (public, no synthetic values)
| Source | Used for |
|---|---|
| NVD | CVSS score and vector parts, CWE, publish date |
| FIRST EPSS | score + percentile on 1 March 2022, 2023, 2024, 2025, 2026 (`epss_history`) |
| CISA KEV | `dateAdded` -> label |

Dataset: 803,823 rows, 505 positives (`dataset_card.md`, rebuilt by `python -m ml.real_dataset`).
CVEs before 2016 and CVEs without CVSS are left out: they leak the label (audit in the card).

## Split and results
Train 2022-2024, validation 2025, test 1 Mar - 1 Nov 2026 (never seen before the final run).

| Method (test 2026) | PR-AUC | Top 1 % coverage | Top 5 % coverage |
|---|---|---|---|
| Final score: 10 % model + 90 % EPSS | 0.0034 | 17.9 % | 42.9 % |
| EPSS only | 0.0082 | 16.1 % | 42.9 % |
| Neural network alone | 0.0014 | 16.1 % | 35.7 % |
| Shimizu rule [3] | 0.0011 | 8.6 % | 42.9 % |
| CVSS only | 0.0007 | 9.5 % | 18.6 % |

The final score is clearly better than CVSS-only and the Shimizu rule (95 % ranges above 0) and
on par with EPSS alone. Round 1 (test 2025) lost to EPSS: `results_round1.md`. Full tables:
`results.md`. Graphs: `*.png` here and in `ML_Graphs/`.

## Live risk score (`ml/risk_score.py`)
```
risk = [40*CVSS/10 + 25*L + 20*KEV + 18*default password + 8*criticality
        + 6*internet + 4*exposure + 6*rogue] x 0.75 if the version is not confirmed
KEV band: KEV + version confirmed -> at least 80 (grade F); all others -> at most 79
```
L = real attack rate of the band the blend score falls in, measured on validation 2025, relative
to the top 1 % (isotonic): top 1 % = 1.0, 1-5 % = 0.22, 5-10 % = 0.11, rest = 0.06.
Without PyTorch or the model: L = EPSS / 0.088 (Shimizu [3]).

## Commands
```
python -m intel.sync_epss --date 2022-03-01 2023-03-01 2024-03-01 2025-03-01 2026-03-01
python -m ml.real_dataset             # dataset + dataset card
python -m ml.train_kev                # train + evaluate (about 17 min); --points-only for the bands
python -m ml.plots --importance       # feature importance (needs torch)
python -m ml.plots                    # graphs (needs matplotlib)
python -m ml.demo_score [CVE ...]     # live check on real CVEs (read-only)
```

## Limitations
Few positives (wide ranges); CVSS/CWE are today's NVD values; EPSS versions differ (percentile
used); CVEs before 2016 are outside the training range; network weights are a design choice;
the network alone does not beat EPSS.
