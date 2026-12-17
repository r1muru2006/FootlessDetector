# Detector evaluation

Generated: 2026-12-17T12:21:03Z UTC
Manifest: `datasets/step4-manifests/d08-runtime.csv` (sha256 `4b5e87792e91436d44387d9b0bc3d1cf55b79e1173b978ce05741b63039e64f3`)
Detector commit: `46c104d` (working tree: dirty)
Alert threshold: 6 - correlation window: 10.0 s - include partial: False

## Confusion matrix

| TP | FP | TN | FN | Evaluated | Excluded | Total |
|---:|---:|---:|---:|---:|---:|---:|
| 3 | 0 | 3 | 0 | 6 | 1 | 7 |

## Metrics

| Metric | Value |
|---|---:|
| evaluated_fraction | 0.8571 |
| precision | 1.0000 |
| recall | 1.0000 |
| f1 | 1.0000 |
| fpr | 0.0000 |
| accuracy | 1.0000 |
| latency_ms_p50 | 1.095 ms |
| latency_ms_p95 | 2.513 ms |
| latency_ms_max | 2.513 ms |

## Exclusion reasons

| Reason | Count |
|---|---:|
| sensor_collection_failed | 1 |

## By format

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| jsonl | 3 | 0 | 3 | 0 | 6 | 1 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By source

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| frida | 3 | 0 | 3 | 0 | 6 | 1 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By topic

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D08 | 3 | 0 | 3 | 0 | 6 | 1 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## Per scenario

| Scenario | Label | Format | Status | Alert | Verdict | Score | Evidence | Latency | Exclusion |
|---|---|---|---|---:|---|---:|---:|---:|---|
| D08-B01 | benign | jsonl | evaluated | no | clean | 0 | 0 | 1.141 ms |  |
| D08-B02 | benign | jsonl | evaluated | no | clean | 0 | 0 | 0.515 ms |  |
| D08-B03 | benign | jsonl | evaluated | no | clean | 0 | 0 | 0.450 ms |  |
| D08-P01 | poc | jsonl | not_evaluated | no | not_evaluated | 0 | 0 | 0.972 ms | sensor_collection_failed |
| D08-P01 | poc | jsonl | evaluated | yes | alert | 6 | 2 | 2.513 ms |  |
| D08-P02 | poc | jsonl | evaluated | yes | alert | 6 | 2 | 1.095 ms |  |
| D08-P03 | poc | jsonl | evaluated | yes | alert | 6 | 2 | 1.707 ms |  |
