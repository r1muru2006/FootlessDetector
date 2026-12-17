# Layer ablation

Generated: 2026-12-17T12:21:03Z UTC
Manifest: `datasets/step4-manifests/d08-runtime.csv`

| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| full | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| static-only | 0 | 0 | 3 | 3 | n/a | 0.0000 | 0.0000 | 0.0000 |
| runtime-only | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-graph | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-static-pe | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-memory | 0 | 0 | 3 | 3 | n/a | 0.0000 | 0.0000 | 0.0000 |
| no-runtime-api | 0 | 0 | 3 | 3 | n/a | 0.0000 | 0.0000 | 0.0000 |

## Per format

| Configuration | Format | TP | FP | TN | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| full | jsonl | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| static-only | jsonl | 0 | 0 | 3 | 3 | n/a | 0.0000 |
| runtime-only | jsonl | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-graph | jsonl | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-static-pe | jsonl | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-memory | jsonl | 0 | 0 | 3 | 3 | n/a | 0.0000 |
| no-runtime-api | jsonl | 0 | 0 | 3 | 3 | n/a | 0.0000 |
