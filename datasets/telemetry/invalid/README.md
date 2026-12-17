# Input-validation fixtures (Bước 1 / Bước 2)

Fixture ngoài ma trận chính, dùng để kiểm tra luồng chấm phải trả `not_evaluated`
kèm lý do thay vì đếm thành true negative (`PIPELINE.md` §Bước 2, §Bước 3).
Không nằm trong `datasets/manifest.csv`.

| Mã ca | File | Nội dung | Kỳ vọng | Detector hiện tại (`46c104d`) |
|---|---|---|---|---|
| `D09-C01` | `C01_empty.jsonl` | 0 byte | `not_evaluated` (log rỗng, không có event) | `clean`, 0 warning |
| `D09-C02` | `C02_corrupt.jsonl` | 3 dòng JSON lỗi | `not_evaluated` (lỗi parse toàn bộ) | `clean`, 3 warning `jsonl` |
| `D09-C03` | `C03_missing_coverage.jsonl` | Chỉ có Sysmon EID 1 (`ProcessCreate`) cho loader + target | `not_evaluated` do **thiếu coverage** | `clean`, warning `no recognizable events` |

## `D09-C03` — coverage yêu cầu và trạng thái sensor

- **Coverage cần cho ca dương tính injection**: Sysmon **EID 8** (`CreateRemoteThread`) và/hoặc
  **EID 10** (`ProcessAccess`) — detector cần các lớp `remote_thread`/`access`/`source_target`.
  `C03_missing_coverage.jsonl` chỉ có EID 1 (`ProcessCreate`) nên thiếu dữ liệu phân tích cho
  câu hỏi "có injection attempt hay không"; kết luận đúng là `not_evaluated` kèm lý do
  "thiếu lớp sự kiện cần quan sát".
- **Chưa đủ để kết luận trạng thái sensor**: file chỉ có EID 1 cho biết *log không chứa* EID 8/10,
  không phân biệt được (a) Sysmon không bật, (b) bật nhưng cấu hình không thu EID 8/10,
  hay (c) có bật và có cấu hình nhưng cửa sổ quan sát không có sự kiện nào thuộc lớp đó.
  Muốn kết luận phải kèm:
  - `telemetry-status.json` (trường `status`, `events`, `coverage_note` do `collect_sysmon.ps1` ghi);
  - phiên bản Sysmon, cấu hình `telemetry/sysmon-*.xml` đang áp dụng;
  - `Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational` (channel enabled) lấy trong cùng lượt.
- Trạng thái sensor của fixture này: **chưa xác định** (fixture là file tĩnh, không có
  `telemetry-status.json`/capture VM kèm theo). Ghi `coverage_status=error` trong
  `reports/step1-results.csv` với lý do "thiếu coverage; trạng thái sensor chưa xác định".
