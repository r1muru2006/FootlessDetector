# Detector evaluation

Generated: 2026-12-17T12:21:03Z UTC
Manifest: `datasets/step4-manifests/d08-static.csv` (sha256 `5e8338a949afaf011d7046c90cfbf6e189ca458f1d17b5d15cfbb504da5754a3`)
Detector commit: `46c104d` (working tree: dirty)
Alert threshold: 6 - correlation window: 10.0 s - include partial: False

## Confusion matrix

| TP | FP | TN | FN | Evaluated | Excluded | Total |
|---:|---:|---:|---:|---:|---:|---:|
| 3 | 0 | 3 | 0 | 6 | 0 | 6 |

## Metrics

| Metric | Value |
|---|---:|
| evaluated_fraction | 1.0000 |
| precision | 1.0000 |
| recall | 1.0000 |
| f1 | 1.0000 |
| fpr | 0.0000 |
| accuracy | 1.0000 |
| latency_ms_p50 | 13.587 ms |
| latency_ms_p95 | 23.110 ms |
| latency_ms_max | 23.110 ms |

## By format

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pe | 3 | 0 | 3 | 0 | 6 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By source

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| pe | 3 | 0 | 3 | 0 | 6 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By topic

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D08 | 3 | 0 | 3 | 0 | 6 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## Per scenario

| Scenario | Label | Format | Status | Alert | Verdict | Score | Evidence | Latency | Exclusion |
|---|---|---|---|---:|---|---:|---:|---:|---|
| D08-B01 | benign | pe | evaluated | no | clean | 0 | 0 | 10.470 ms |  |
| D08-B02 | benign | pe | evaluated | no | clean | 0 | 0 | 14.560 ms |  |
| D08-B03 | benign | pe | evaluated | no | suspicious | 4 | 2 | 9.174 ms |  |
| D08-P01 | poc | pe | evaluated | yes | alert | 7 | 3 | 23.110 ms |  |
| D08-P02 | poc | pe | evaluated | yes | alert | 7 | 3 | 13.587 ms |  |
| D08-P03 | poc | pe | evaluated | yes | alert | 7 | 3 | 16.848 ms |  |
