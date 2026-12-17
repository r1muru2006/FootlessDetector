# Detector evaluation

Generated: 2026-12-17T12:21:03Z UTC
Manifest: `datasets/step4-manifests/d09-vm.csv` (sha256 `9957148ad356681b820c56a3fb8332587c5aae639065c40305fd3d9438fdb079`)
Detector commit: `46c104d` (working tree: dirty)
Alert threshold: 6 - correlation window: 10.0 s - include partial: False

## Confusion matrix

| TP | FP | TN | FN | Evaluated | Excluded | Total |
|---:|---:|---:|---:|---:|---:|---:|
| 5 | 0 | 3 | 0 | 8 | 0 | 8 |

## Metrics

| Metric | Value |
|---|---:|
| evaluated_fraction | 1.0000 |
| precision | 1.0000 |
| recall | 1.0000 |
| f1 | 1.0000 |
| fpr | 0.0000 |
| accuracy | 1.0000 |
| latency_ms_p50 | 1.726 ms |
| latency_ms_p95 | 2.043 ms |
| latency_ms_max | 2.043 ms |

## By format

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| jsonl | 5 | 0 | 3 | 0 | 8 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By source

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| sysmon | 5 | 0 | 3 | 0 | 8 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By topic

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D09 | 5 | 0 | 3 | 0 | 8 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## Per scenario

| Scenario | Label | Format | Status | Alert | Verdict | Score | Evidence | Latency | Exclusion |
|---|---|---|---|---:|---|---:|---:|---:|---|
| D09-B01 | benign | jsonl | evaluated | no | suspicious | 4 | 17 | 1.445 ms |  |
| D09-B02 | benign | jsonl | evaluated | no | suspicious | 4 | 17 | 1.555 ms |  |
| D09-B04 | benign | jsonl | evaluated | no | suspicious | 4 | 15 | 1.762 ms |  |
| D09-P01 | injection_attempt | jsonl | evaluated | yes | alert | 8 | 23 | 2.043 ms |  |
| D09-P02 | injection_attempt | jsonl | evaluated | yes | alert | 8 | 23 | 1.614 ms |  |
| D09-P03 | injection_attempt | jsonl | evaluated | yes | alert | 8 | 23 | 1.860 ms |  |
| IL-P05 | injection_attempt | jsonl | evaluated | yes | alert | 8 | 20 | 1.864 ms |  |
| IL-P06 | injection_attempt | jsonl | evaluated | yes | alert | 8 | 20 | 1.726 ms |  |
