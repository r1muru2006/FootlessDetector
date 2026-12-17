# Regression fixtures (Bước 2)

Input dùng làm hồi quy cho yêu cầu **"chấm riêng từng `run_id`"** của `PIPELINE.md` §Bước 2.

## `B08_benign_trio_shared_scan.jsonl` (mã ca `D09-C04`)

- Sinh bởi `write_regression_shared_scan()` trong `datasets/generate_telemetry.py`:
  ghép nguyên văn 3 fixture benign `B03_benign_app`, `B05_jit_rwx`, `B06_weak_query`
  (5 bản ghi, giữ nguyên `run_id`/`scenario_id` gốc của từng file).
- Ngoài ma trận chính; **không** nằm trong `datasets/manifest.csv` (không tính vào
  Precision/Recall/F1/FPR).

### Kỳ vọng

| Cách chấm | Kết quả từng phần | Kỳ vọng |
|---|---|---|
| Từng file riêng lẻ | `B03_benign_app` clean (2×`api_chain`), `B05_jit_rwx` suspicious (`rwx`), `B06_weak_query` clean (`api_chain` + `source_target`) | `no_alert` (đã đúng) |
| Chấm chung một batch/thư mục | — | `no_alert` sau khi chấm riêng từng `run_id` |
| Chấm chung một batch — detector hiện tại (`46c104d`) | cộng dồn 3 `run_id` → `rwx` 3 + `api_chain` 3×1 + `source_target` 1 | **alert, score 7** (FP) |

### Tái hiện kết quả sai hiện tại

```sh
cd FootlessDetector
python main.py datasets/regression/B08_benign_trio_shared_scan.jsonl   # alert, score 7
mkdir -p /tmp/benign3
cp datasets/telemetry/B03_benign_app.jsonl \
   datasets/telemetry/B05_jit_rwx.jsonl \
   datasets/telemetry/B06_weak_query.jsonl /tmp/benign3/
python main.py /tmp/benign3                                            # alert, score 7
```

Điều kiện nghiệm thu bước 2: cả hai lệnh trên phải cho `no_alert`, và mỗi file
trong `/tmp/benign3` vẫn `no_alert`. Hai fixture `D09-B03` (`B07_disjoint_pairs`) và
`D09-C04` (file này) cùng là hồi quy cho luồng chấm theo `run_id`/cặp process.
