# Evaluation

Mục tiêu: đo Precision/Recall/F1/FPR và latency trên một bộ scenario có nhãn,
tách core benchmark khỏi stress set, và chỉ ra giới hạn của phép đo.

> **Bước 2 (scoring flow mới).** Báo cáo chính thức nằm ở
> `reports/step2-evaluation.md` / `reports/step2-ablation.md`; `reports/evaluation.*`
> là bản nháp trước bước 2, giữ làm mốc. Các thay đổi: đọc `utf-8-sig`, `evaluation`
> (`evaluated`/`partial`/`not_evaluated`), chấm theo `run_id`/cặp process, cửa sổ
> correlation 10 s, loại `partial`/`not_evaluated` khỏi mẫu số và báo theo nguồn.

## 1. Phương pháp

- Endpoint: **detector có alert hay không**, không phải marker đã chạy.
- Positive: injection attempt, kể cả APC queue chưa dispatch (P04).
- Negative: benign control.
- Lượt bị loại (`excluded`, không tính là TN): thiếu file, `evaluation.status` là
  `not_evaluated` (log rỗng, JSONL lỗi toàn bộ, PE lỗi, coverage chưa xác minh) hoặc
  `partial` (mặc định loại; `--include-partial` để giữ); label/đường dẫn không hợp lệ.
- Manifest có thể có cột `metadata` (hoặc `metadata_path`) trỏ tới file coverage
  metadata của lượt; evaluator truyền file đó vào `analyze_path(--metadata)`.
  Thiếu/hỏng file metadata ⇒ hàng bị loại với lý do tương ứng.
- **Đơn vị chấm**: một hàng manifest = một lượt. Input chứa nhiều `run_id` (ví dụ
  `D09-C04` ba lượt) hoặc nhiều PE trong cùng đường dẫn bị loại với lý do
  "multiple runs ..."; dùng bảng kết quả theo lượt cho các trường hợp đó.
  `score` của hàng là score của alert hoặc **score cao nhất trong các nhóm**
  (không cộng evidence nhiều nhóm).
- Mẫu số 0 → metric `null` (không báo 0 giả); F1 dùng `2TP / (2TP + FP + FN)` nên
  TP=0 với FP/FN dương cho F1=0.
- Báo cáo ghi `threshold`, `window_seconds`, `detector_commit`, `manifest_sha256`,
  nguồn dữ liệu (`evaluation.sources`) và bảng theo `format`/`source`/`topic`.
- Latency đo bằng `time.perf_counter()` quanh một lần `analyze_path`.

Công thức:

```text
Precision = TP / (TP + FP)
Recall    = TP / (TP + FN)
F1        = 2TP / (2TP + FP + FN)
FPR       = FP / (FP + TN)
Accuracy  = (TP + TN) / (TP + FP + TN + FN)
```

## 2. Core benchmark

25 scenario: 16 telemetry + 9 PE (manifest 25 dòng; C01–C04 đo riêng ngoài manifest).

| TP | FP | TN | FN | Precision | Recall | F1 | FPR | Accuracy |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 14 | 0 | 11 | 0 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 1.0000 |

Per format / per source:

| Format | TP | FP | TN | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| jsonl | 9 | 0 | 7 | 0 | 1.0000 | 1.0000 |
| pe | 5 | 0 | 4 | 0 | 1.0000 | 1.0000 |

| Source | TP | FP | TN | FN |
|---|---:|---:|---:|---:|
| loader | 8 | 0 | 7 | 0 |
| pe | 5 | 0 | 4 | 0 |
| sysmon | 1 | 0 | 0 | 0 |

Latency (bước 2): p50 0.242 ms, p95 12.456 ms, max 12.493 ms. PE parsing chiếm
phần lớn p95; JSONL < 1 ms. Số đo phụ thuộc máy (WSL2).

Ngoài manifest: `D09-C01..C03` (`invalid/`) → `not_evaluated`, 0 lượt vào mẫu số;
`D09-C04` (`regression/`) → 3 nhóm riêng, không alert (trước bước 2: alert score 7).

Chi tiết từng scenario: `reports/step2-evaluation.md`.

## 3. Ablation theo layer

| Cấu hình | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| full | 14 | 0 | 11 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| static-only | 5 | 0 | 11 | 9 | 1.000 | 0.357 | 0.526 | 0.000 |
| runtime-only | 9 | 0 | 11 | 5 | 1.000 | 0.643 | 0.783 | 0.000 |
| no-graph | 14 | 0 | 11 | 0 | 1.000 | 1.000 | 1.000 | 0.000 |
| no-static-pe | 9 | 0 | 11 | 5 | 1.000 | 0.643 | 0.783 | 0.000 |

Diễn giải:

1. Static-only bắt toàn bộ PE loader nhưng không thể bắt telemetry-only.
2. Runtime-only bắt toàn bộ telemetry nhưng không thể bắt PE-only.
3. Full cộng được hai tập.
4. `no-static-pe` mất `import_anomaly`; loader chỉ còn 2 evidence trong 1
   area, dừng ở suspicious. Điều này chứng minh yêu cầu ≥ 2 layer có tác
   dụng, không chỉ là trang trí.
5. `no-graph` không giảm recall trên bộ này; graph là lớp giải thích và
   redundancy. Báo cáo không tuyên bố graph làm tăng recall.

## 4. Stress set (giới hạn có chủ đích)

4 scenario:

| Scenario | Nhãn | Kết quả | Loại |
|---|---|---|---|
| X01 debugger hợp lệ | benign | alert | FP |
| X02 installer | benign | không alert | TN |
| X03 injector Win32 cổ điển (PE) | malicious | không alert | FN static |
| X04 X03 qua runtime | malicious | alert | TP |

| TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 1 | 1 | 0.500 | 0.500 | 0.500 | 0.500 |

Đây là kết quả **mong muốn** để thể hiện:

- Detection hành vi không phân biệt được debugger được phép và injector nếu
  không có allowlist/chữ ký.
- Static heuristic không bắt injector dùng IAT trực tiếp; cần runtime.
- Không dùng stress set để che core benchmark; hai bộ được báo cáo riêng.

## 5. So sánh biến thể

Năm PE loader (cùng source, khác hash/seed/strings) đều alert với score 7 và
cùng tập evidence `hash_loop + dynamic_resolve + import_anomaly`. Điều này
cho thấy detector bám cấu trúc, không bám một hash cụ thể.

Sáu method runtime:

| Method | Alert | Score | Layer chính |
|---|---:|---:|---|
| crt | yes | 12 | runtime + access + graph |
| nt | yes | 12 | runtime + access + graph |
| stub | yes | 17 | runtime + access + memory + graph |
| apc | yes | 14 | runtime + access + memory + graph |
| section | yes | 17 | runtime + access + memory + graph |
| nt-image | yes | 8 | runtime + access + graph |

P06 quiet (API label bị xóa) vẫn alert score 17 → không phụ thuộc chuỗi.
P04 APC không có remote thread vẫn alert nhờ memory + access + graph.

## 6. Độ tin cậy và giới hạn của phép đo

- **Dataset telemetry là synthetic replay** theo schema loader, không phải
  capture VM thật. Con số 1.000 trên core benchmark là kết quả trên bộ này;
  khi thay bằng capture thật, cần chạy lại và báo cáo lại.
- PE samples là binary thật do lab build, được parse thật; phần static có
  bằng chứng mạnh hơn phần telemetry.
- Bộ mẫu nhỏ (22 core, 4 stress); không đại diện cho phần mềm thực tế.
- Các run từ cùng binary/scenario có tương quan; không dùng để suy rộng.
- Latency phụ thuộc máy; PE ~10–17 ms trên môi trường tạo repo (WSL2).
- Không có ground truth từ Sysmon thật; EID mapping dựa trên schema chuẩn.

## 7. Tái lập

```sh
python datasets/generate_telemetry.py
python evaluate.py --out reports/step2-evaluation.json \
  --markdown reports/step2-evaluation.md
python tools/ablation.py --out reports/step2-ablation.json \
  --markdown reports/step2-ablation.md
python evaluate.py --manifest datasets/stress_manifest.csv \
  --out reports/stress_evaluation.json --markdown reports/stress_evaluation.md
python tools/compare_runs.py --before reports/step1-runs \
  --after reports/step2-runs --out reports/step2-diff.md
python -m unittest discover
```

Kỳ vọng (bước 2): 124 test pass; core 25 evaluated, 0 excluded
(14 TP / 0 FP / 11 TN / 0 FN); stress 4 evaluated; C01–C03 0 evaluated
(`not_evaluated`), C04 không alert.

Để dùng telemetry VM thật:

1. Chạy runbook trong `../FootlessLoader/docs/RUNBOOK.md`.
2. Tạo manifest trỏ tới `loader.jsonl`/`telemetry.jsonl` thật.
3. Chạy `python evaluate.py --manifest <manifest>`.
4. Lưu kết quả mới, không ghi đè kết quả synthetic mà không ghi chú.

## 8. Kết luận

- Detector độc lập, đa lớp, giải thích được từng evidence.
- Core benchmark đạt P/R/F1 = 1.0, FPR = 0 trên bộ lab.
- Ablation chứng minh static và runtime bổ sung nhau.
- Stress set chỉ ra giới hạn thật: cần allowlist/chữ ký cho debugger và cần
  runtime cho injector IAT-visible.
- Điểm yếu lớn nhất của báo cáo là telemetry chưa phải capture VM; runbook
  và evaluator đã sẵn sàng để thay bằng dữ liệu thật.


## Bước 5 sau review

Bộ test hiện tại có 142 ca. Evaluator và ablation dùng ngưỡng mặc định 6, cửa sổ 10 giây và ghi giá trị cụ thể trong JSON. Pipeline đợt đo truyền cả hai tham số tường minh. Output giữ run_id khai báo, source_kind và run_ids quan sát được, kể cả lượt bị loại. Manifest có run_id khai báo trùng bị từ chối trước khi chấm.

Coverage D08 yêu cầu số record và mã lượt khớp metadata. Capture bị cắt trả event_count_mismatch, metadata lệch lượt trả run_id_mismatch và đều giữ not_evaluated. Benign chỉ có sensor_ready được chấm khi metadata xác nhận một record và đủ trạng thái thu. Chi tiết hồi quy từ capture thật nằm ở reports/step5/coverage-regressions.json.

Ablation lọc nhóm evidence ở khâu tính điểm. Báo cáo giải thích đóng góp của area và guard hai area trên cùng đầu vào. Verifier bàn giao chạy lại từng manifest cùng bảy cấu hình ablation và đối chiếu từng hàng, gồm verdict, score, lý do loại, mã lượt, nguồn và evidence IDs.
