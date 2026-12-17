# Layer ablation

Generated: 2026-12-17T12:21:03Z UTC
Manifest: `datasets/step4-manifests/d09-vm.csv`

| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| full | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| static-only | 0 | 0 | 3 | 5 | n/a | 0.0000 | 0.0000 | 0.0000 |
| runtime-only | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-graph | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-static-pe | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-memory | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-runtime-api | 0 | 0 | 3 | 5 | n/a | 0.0000 | 0.0000 | 0.0000 |

## Per format

| Configuration | Format | TP | FP | TN | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| full | jsonl | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| static-only | jsonl | 0 | 0 | 3 | 5 | n/a | 0.0000 |
| runtime-only | jsonl | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-graph | jsonl | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-static-pe | jsonl | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-memory | jsonl | 5 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-runtime-api | jsonl | 0 | 0 | 3 | 5 | n/a | 0.0000 |
