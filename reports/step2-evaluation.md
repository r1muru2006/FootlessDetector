# Detector evaluation

Generated: 2026-12-17T09:29:38Z UTC
Manifest: `datasets/manifest.csv` (sha256 `0d067b49f7aeaa008ec09dfa73fd541755db057628de2051dfb8144e18149977`)
Detector commit: `46c104d` (working tree: dirty)
Alert threshold: None - correlation window: 10.0 s - include partial: False

## Confusion matrix

| TP | FP | TN | FN | Evaluated | Excluded | Total |
|---:|---:|---:|---:|---:|---:|---:|
| 14 | 0 | 11 | 0 | 25 | 0 | 25 |

## Metrics

| Metric | Value |
|---|---:|
| evaluated_fraction | 1.0000 |
| precision | 1.0000 |
| recall | 1.0000 |
| f1 | 1.0000 |
| fpr | 0.0000 |
| accuracy | 1.0000 |
| latency_ms_p50 | 0.280 ms |
| latency_ms_p95 | 13.517 ms |
| latency_ms_max | 13.958 ms |

## By format

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| jsonl | 9 | 0 | 7 | 0 | 16 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| pe | 5 | 0 | 4 | 0 | 9 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |

## By source

| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| loader | 8 | 0 | 7 | 0 | 15 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| pe | 5 | 0 | 4 | 0 | 9 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| sysmon | 1 | 0 | 0 | 0 | 1 | 0 | 1.0000 | 1.0000 | 1.0000 | n/a |

## Per scenario

| Scenario | Label | Format | Status | Alert | Verdict | Score | Evidence | Latency | Exclusion |
|---|---|---|---|---:|---|---:|---:|---:|---|
| B01_target_only | benign | jsonl | evaluated | no | clean | 1 | 1 | 0.255 ms |  |
| B02_self_dll | benign | jsonl | evaluated | no | clean | 2 | 2 | 0.182 ms |  |
| B03_benign_app | benign | jsonl | evaluated | no | clean | 2 | 2 | 0.159 ms |  |
| B04_loader_noise | benign | jsonl | evaluated | no | clean | 1 | 1 | 0.123 ms |  |
| B05_jit_rwx | benign | jsonl | evaluated | no | suspicious | 4 | 2 | 0.128 ms |  |
| B06_weak_query | benign | jsonl | evaluated | no | clean | 2 | 2 | 0.115 ms |  |
| B07_disjoint_pairs | benign | jsonl | evaluated | no | clean | 2 | 4 | 0.145 ms |  |
| P01_crt | malicious | jsonl | evaluated | yes | alert | 12 | 8 | 0.243 ms |  |
| P02_nt | malicious | jsonl | evaluated | yes | alert | 12 | 8 | 0.222 ms |  |
| P03_stub | malicious | jsonl | evaluated | yes | alert | 17 | 11 | 0.280 ms |  |
| P04_apc | malicious | jsonl | evaluated | yes | alert | 14 | 10 | 0.290 ms |  |
| P05_section | malicious | jsonl | evaluated | yes | alert | 17 | 11 | 0.282 ms |  |
| P06_quiet_stub | malicious | jsonl | evaluated | yes | alert | 17 | 11 | 0.296 ms |  |
| P07_nt_image | malicious | jsonl | evaluated | yes | alert | 8 | 5 | 0.228 ms |  |
| P08_sysmon_mixed | malicious | jsonl | evaluated | yes | alert | 8 | 8 | 0.235 ms |  |
| P09_nt_other_ids | malicious | jsonl | evaluated | yes | alert | 12 | 8 | 0.246 ms |  |
| S01_loader | malicious | pe | evaluated | yes | alert | 7 | 3 | 12.904 ms |  |
| S02_loader_seeded | malicious | pe | evaluated | yes | alert | 7 | 3 | 13.413 ms |  |
| S03_loader_module_api | malicious | pe | evaluated | yes | alert | 7 | 3 | 13.958 ms |  |
| S04_loader_quiet | malicious | pe | evaluated | yes | alert | 7 | 3 | 13.517 ms |  |
| S05_loader_seed_alt | malicious | pe | evaluated | yes | alert | 7 | 3 | 12.215 ms |  |
| S06_benign_app | benign | pe | evaluated | no | clean | 0 | 0 | 8.428 ms |  |
| S07_target | benign | pe | evaluated | no | clean | 0 | 0 | 8.820 ms |  |
| S08_marker_dll | benign | pe | evaluated | no | clean | 0 | 0 | 8.107 ms |  |
| S09_checksum_benign | benign | pe | evaluated | no | suspicious | 4 | 2 | 8.138 ms |  |
