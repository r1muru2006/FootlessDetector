# Layer ablation

Generated: 2026-12-17T12:21:04Z UTC
Manifest: `datasets/step4-manifests/d09-replay.csv`

| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| full | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| static-only | 0 | 0 | 7 | 9 | n/a | 0.0000 | 0.0000 | 0.0000 |
| runtime-only | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-graph | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-static-pe | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-memory | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-runtime-api | 4 | 0 | 7 | 5 | 1.0000 | 0.4444 | 0.6154 | 0.0000 |

## Per format

| Configuration | Format | TP | FP | TN | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| full | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| static-only | jsonl | 0 | 0 | 7 | 9 | n/a | 0.0000 |
| runtime-only | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| no-graph | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| no-static-pe | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| no-memory | jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| no-runtime-api | jsonl | 4 | 0 | 7 | 5 | 1.0000 | 0.4444 |
