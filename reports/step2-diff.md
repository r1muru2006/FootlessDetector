# Detector output comparison (step 1 -> step 2)

| Run | Verdict before | Verdict after | Score before | Score after | Status after | Groups | Reasons | Change |
|---|---|---|---:|---:|---|---:|---|---|
| D08-B01-pe-01 | clean | clean | 0 | 0 | evaluated | 1 |  | unchanged |
| D08-B03-pe-01 | suspicious | suspicious | 4 | 4 | evaluated | 1 |  | unchanged |
| D08-P01-pe-01 | alert | alert | 7 | 7 | evaluated | 1 |  | unchanged |
| D08-P02-pe-01 | alert | alert | 7 | 7 | evaluated | 1 |  | unchanged |
| D08-P03-pe-01 | alert | alert | 7 | 7 | evaluated | 1 |  | unchanged |
| D09-B01-replay-01 | clean | clean | 1 | 1 | evaluated | 1 |  | unchanged |
| D09-B02-replay-01 | clean | clean | 2 | 2 | evaluated | 1 |  | unchanged |
| D09-B03-replay-01 | suspicious | clean | 4 | 2 | evaluated | 2 |  | verdict changed; score changed |
| D09-C01-replay-01 | clean | not_evaluated | 0 | 0 | not_evaluated | 0 | empty_input | verdict changed |
| D09-C02-replay-01 | clean | not_evaluated | 0 | 0 | not_evaluated | 0 | parse_error_all_records | verdict changed |
| D09-C03-replay-01 | clean | not_evaluated | 0 | 0 | not_evaluated | 0 | coverage_unknown | verdict changed |
| D09-C04-replay-01 | alert | suspicious | 7 | 4 | evaluated | 3 |  | verdict changed; score changed; evidence changed |
| D09-P01-replay-01 | alert | alert | 12 | 12 | evaluated | 1 |  | unchanged |
| D09-P02-replay-01 | alert | alert | 12 | 12 | evaluated | 1 |  | unchanged |
| D09-P03-replay-01 | alert | alert | 17 | 17 | evaluated | 1 |  | unchanged |
| D09-P04-replay-01 | alert | alert | 8 | 8 | evaluated | 1 |  | unchanged |
| D09-P05-replay-01 | alert | alert | 12 | 12 | evaluated | 1 |  | unchanged |

Runs compared: 17; changed: 5.
