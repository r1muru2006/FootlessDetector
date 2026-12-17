# Layer ablation

Generated: 2026-12-17T12:21:04Z UTC
Manifest: `datasets/step4-manifests/d08-static.csv`

| Configuration | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| full | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| static-only | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| runtime-only | 0 | 0 | 3 | 3 | n/a | 0.0000 | 0.0000 | 0.0000 |
| no-graph | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-static-pe | 0 | 0 | 3 | 3 | n/a | 0.0000 | 0.0000 | 0.0000 |
| no-memory | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| no-runtime-api | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## Per format

| Configuration | Format | TP | FP | TN | FN | Precision | Recall |
|---|---|---:|---:|---:|---:|---:|---:|
| full | pe | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| static-only | pe | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| runtime-only | pe | 0 | 0 | 3 | 3 | n/a | 0.0000 |
| no-graph | pe | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-static-pe | pe | 0 | 0 | 3 | 3 | n/a | 0.0000 |
| no-memory | pe | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
| no-runtime-api | pe | 3 | 0 | 3 | 0 | 1.0000 | 1.0000 |
