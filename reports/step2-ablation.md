# Layer ablation

Generated: 2026-12-17T09:29:39Z UTC
Manifest: `datasets/manifest.csv`

| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| full | 14 | 0 | 11 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| static-only | 5 | 0 | 11 | 9 | 1.0000 | 0.3571 | 0.5263 | 0.0000 |
| runtime-only | 9 | 0 | 11 | 5 | 1.0000 | 0.6429 | 0.7826 | 0.0000 |
| no-graph | 14 | 0 | 11 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-static-pe | 9 | 0 | 11 | 5 | 1.0000 | 0.6429 | 0.7826 | 0.0000 |

## Per format

| Configuration | Format | TP | FP | TN | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| full | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| full | pe | 5 | 0 | 4 | 0 | 1.0000 | 1.0000 |
| static-only | jsonl | 0 | 0 | 7 | 9 | n/a | 0.0000 |
| static-only | pe | 5 | 0 | 4 | 0 | 1.0000 | 1.0000 |
| runtime-only | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| runtime-only | pe | 0 | 0 | 4 | 5 | n/a | 0.0000 |
| no-graph | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| no-graph | pe | 5 | 0 | 4 | 0 | 1.0000 | 1.0000 |
| no-static-pe | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| no-static-pe | pe | 0 | 0 | 4 | 5 | n/a | 0.0000 |
