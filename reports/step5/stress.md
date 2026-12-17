# Detector evaluation

Generated: 2026-12-17T12:21:04Z UTC
Manifest: `datasets/step4-manifests/stress.csv` (sha256 `2975a8cf86666fd4ce9a984df01593ecb35fd852ef10c3abc30a11ff4ccb85e6`)
Detector commit: `46c104d` (working tree: dirty)
Alert threshold: 6 - correlation window: 10.0 s - include partial: False

## Confusion matrix

| TP | FP | TN | FN | Evaluated | Excluded | Total |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 1 | 1 | 4 | 0 | 4 |

## Metrics

| Metric | Value |
|---|---:|
| evaluated_fraction | 1.0000 |
| precision | 0.5000 |
| recall | 0.5000 |
| f1 | 0.5000 |
| fpr | 0.5000 |
| accuracy | 0.5000 |
| latency_ms_p50 | 0.852 ms |
| latency_ms_p95 | 11.765 ms |
| latency_ms_max | 11.765 ms |

## By format

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| jsonl | 1 | 1 | 1 | 0 | 3 | 0 | 0.5000 | 1.0000 | 0.6667 | 0.5000 |
| pe | 0 | 0 | 0 | 1 | 1 | 0 | n/a | 0.0000 | 0.0000 | n/a |

## By source

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| loader | 1 | 1 | 1 | 0 | 3 | 0 | 0.5000 | 1.0000 | 0.6667 | 0.5000 |
| pe | 0 | 0 | 0 | 1 | 1 | 0 | n/a | 0.0000 | 0.0000 | n/a |

## By topic

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| stress | 1 | 1 | 1 | 1 | 4 | 0 | 0.5000 | 0.5000 | 0.5000 | 0.5000 |

## Per scenario

| Scenario | Label | Format | Status | Alert | Verdict | Score | Evidence | Latency | Exclusion |
|---|---|---|---|---:|---|---:|---:|---:|---|
| X01_debugger_like | benign | jsonl | evaluated | yes | alert | 17 | 11 | 0.852 ms |  |
| X02_benign_installer | benign | jsonl | evaluated | no | clean | 2 | 3 | 0.464 ms |  |
| X03_injectionlab_injector | malicious | pe | evaluated | no | clean | 2 | 1 | 11.765 ms |  |
| X04_injectionlab_runtime | malicious | jsonl | evaluated | yes | alert | 17 | 11 | 1.503 ms |  |
