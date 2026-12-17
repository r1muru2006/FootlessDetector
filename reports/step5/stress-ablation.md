# Layer ablation

Generated: 2026-12-17T12:21:04Z UTC
Manifest: `datasets/step4-manifests/stress.csv`

| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| full | 1 | 1 | 1 | 1 | 0.5000 | 0.5000 | 0.5000 | 0.5000 |
| static-only | 0 | 0 | 2 | 2 | n/a | 0.0000 | 0.0000 | 0.0000 |
| runtime-only | 1 | 1 | 1 | 1 | 0.5000 | 0.5000 | 0.5000 | 0.5000 |
| no-graph | 1 | 1 | 1 | 1 | 0.5000 | 0.5000 | 0.5000 | 0.5000 |
| no-static-pe | 1 | 1 | 1 | 1 | 0.5000 | 0.5000 | 0.5000 | 0.5000 |
| no-memory | 1 | 1 | 1 | 1 | 0.5000 | 0.5000 | 0.5000 | 0.5000 |
| no-runtime-api | 1 | 1 | 1 | 1 | 0.5000 | 0.5000 | 0.5000 | 0.5000 |

## Per format

| Configuration | Format | TP | FP | TN | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| full | jsonl | 1 | 1 | 1 | 0 | 0.5000 | 1.0000 |
| full | pe | 0 | 0 | 0 | 1 | n/a | 0.0000 |
| static-only | jsonl | 0 | 0 | 2 | 1 | n/a | 0.0000 |
| static-only | pe | 0 | 0 | 0 | 1 | n/a | 0.0000 |
| runtime-only | jsonl | 1 | 1 | 1 | 0 | 0.5000 | 1.0000 |
| runtime-only | pe | 0 | 0 | 0 | 1 | n/a | 0.0000 |
| no-graph | jsonl | 1 | 1 | 1 | 0 | 0.5000 | 1.0000 |
| no-graph | pe | 0 | 0 | 0 | 1 | n/a | 0.0000 |
| no-static-pe | jsonl | 1 | 1 | 1 | 0 | 0.5000 | 1.0000 |
| no-static-pe | pe | 0 | 0 | 0 | 1 | n/a | 0.0000 |
| no-memory | jsonl | 1 | 1 | 1 | 0 | 0.5000 | 1.0000 |
| no-memory | pe | 0 | 0 | 0 | 1 | n/a | 0.0000 |
| no-runtime-api | jsonl | 1 | 1 | 1 | 0 | 0.5000 | 1.0000 |
| no-runtime-api | pe | 0 | 0 | 0 | 1 | n/a | 0.0000 |
