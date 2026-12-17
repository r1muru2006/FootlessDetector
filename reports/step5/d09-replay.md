# Detector evaluation

Generated: 2026-12-17T12:21:04Z UTC
Manifest: `datasets/step4-manifests/d09-replay.csv` (sha256 `f3ba7566340c74d3507312bebc6d2bab0315d8fd013d4384ca736c2cea3cd9d5`)
Detector commit: `46c104d` (working tree: dirty)
Alert threshold: 6 - correlation window: 10.0 s - include partial: False

## Confusion matrix

| TP | FP | TN | FN | Evaluated | Excluded | Total |
|---:|---:|---:|---:|---:|---:|---:|
| 9 | 0 | 7 | 0 | 16 | 0 | 16 |

## Metrics

| Metric | Value |
|---|---:|
| evaluated_fraction | 1.0000 |
| precision | 1.0000 |
| recall | 1.0000 |
| f1 | 1.0000 |
| fpr | 0.0000 |
| accuracy | 1.0000 |
| latency_ms_p50 | 0.546 ms |
| latency_ms_p95 | 3.048 ms |
| latency_ms_max | 3.048 ms |

## By format

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| jsonl | 9 | 0 | 7 | 0 | 16 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By source

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| loader | 8 | 0 | 7 | 0 | 15 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| sysmon | 1 | 0 | 0 | 0 | 1 | 0 | 1.0000 | 1.0000 | 1.0000 | n/a |

## By topic

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| D09 | 9 | 0 | 7 | 0 | 16 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## Per scenario

| Scenario | Label | Format | Status | Alert | Verdict | Score | Evidence | Latency | Exclusion |
|---|---|---|---|---:|---|---:|---:|---:|---|
| B01_target_only | benign | jsonl | evaluated | no | clean | 1 | 1 | 1.816 ms |  |
| B02_self_dll | benign | jsonl | evaluated | no | clean | 2 | 2 | 0.420 ms |  |
| B03_benign_app | benign | jsonl | evaluated | no | clean | 2 | 2 | 0.328 ms |  |
| B04_loader_noise | benign | jsonl | evaluated | no | clean | 1 | 1 | 0.658 ms |  |
| B05_jit_rwx | benign | jsonl | evaluated | no | suspicious | 4 | 2 | 0.539 ms |  |
| B06_weak_query | benign | jsonl | evaluated | no | clean | 2 | 2 | 0.270 ms |  |
| B07_disjoint_pairs | benign | jsonl | evaluated | no | clean | 2 | 4 | 0.257 ms |  |
| P01_crt | malicious | jsonl | evaluated | yes | alert | 12 | 8 | 2.021 ms |  |
| P02_nt | malicious | jsonl | evaluated | yes | alert | 12 | 8 | 0.505 ms |  |
| P03_stub | malicious | jsonl | evaluated | yes | alert | 17 | 11 | 0.554 ms |  |
| P04_apc | malicious | jsonl | evaluated | yes | alert | 14 | 10 | 0.546 ms |  |
| P05_section | malicious | jsonl | evaluated | yes | alert | 17 | 11 | 3.048 ms |  |
| P06_quiet_stub | malicious | jsonl | evaluated | yes | alert | 17 | 11 | 1.369 ms |  |
| P07_nt_image | malicious | jsonl | evaluated | yes | alert | 8 | 5 | 2.570 ms |  |
| P08_sysmon_mixed | malicious | jsonl | evaluated | yes | alert | 8 | 8 | 0.930 ms |  |
| P09_nt_other_ids | malicious | jsonl | evaluated | yes | alert | 12 | 8 | 0.407 ms |  |
