# D08 runtime contract (step 2, before pilot)

Mục tiêu: chốt **hợp đồng dữ liệu** cho bảng runtime D08 và nguồn quan sát nào được
dùng để kết luận, trước khi pilot (§2.9 `PIPELINE.md`). Hiện **chưa có detector
rule nào tiêu thụ dữ liệu resolve**, nên các hàng runtime D08 vẫn `not_evaluated`.

## 1. Trạng thái hiện tại

| Hạng mục | Trạng thái |
|---|---|
| Event `resolve` trong `footless_loader.exe` | **Không có** (`grep footless_log_event src/*.c`: không có event cho bước resolve) |
| Rule detector cho tín hiệu resolve (hash/name) | **Không có** (static `hash_loop`/`dynamic_resolve` chỉ đọc PE) |
| Hàng runtime `D08-P01..P03` | `not_evaluated` — thiếu đầu vào quan sát |
| Ca benign `D08-B02` (LoadLibraryW + GetProcAddress theo tên) | Chờ pilot: PE/`NT230_target.exe` + log API benign + marker |

## 2. Nguồn quan sát: phân vai

| Nguồn | Được phép hỗ trợ kết luận runtime? | Ghi chú |
|---|---|---|
| Log API từ sensor ngoài (Sysmon EID 7/8/10, ETW, API monitor) | **Có** — nguồn chính | Không phụ thuộc chương trình được đo |
| `loader.jsonl` do chính loader ghi | **Chỉ dùng đối chiếu/chức năng PoC** | Cùng tiến trình, dễ bị bỏ qua nếu chương trình không ghi; **không đủ** để tuyên bố detector phát hiện runtime |
| Marker (`marker.jsonl`) | Không dùng cho verdict (chỉ ground truth) | Theo thiết kế detector |

Hệ quả: muốn chuyển `D08-P01..P03` sang `evaluated` ở bảng runtime, cần **cả** một nguồn
quan sát độc lập (hoặc log API tương đương) **và** một rule detector đọc tín hiệu đó.

## 3. Hợp đồng sự kiện resolve (đề xuất, version 1)

Một record cho mỗi lần nhìn thấy hành vi resolve; đủ trường để ghép theo `run_id` và process:

```json
{
  "schema": "d08.resolve.v1",
  "utc": "2026-12-17T09:30:00.010Z",
  "run_id": "D08-B02-vm-20261217T093000Z-1a2b3c4d",
  "scenario_id": "D08-B02",
  "pid": 3312,
  "tid": 3313,
  "source": "sysmon-etw",
  "module": "footless_marker.dll",
  "api": "FootlessMarker",
  "resolution": "by_name",
  "function_address": "0x7ffb12340000",
  "result": "success"
}
```

Trường bắt buộc: `schema`, `utc`, `run_id`, `pid`, `source`, `module`, `api`, `resolution`
(`by_name` | `by_hash`), `result`. Trường tùy chọn: `tid`, `function_address`, `hash_algorithm`,
`hash_value`.

- `resolution=by_hash` là tín hiệu dương tính của D08; `by_name` (`LoadLibrary`/`GetProcAddress`)
  là đối chứng benign.
- Giá trị `result` giữ `success`/`failure`; không suy diễn thành công từ tên API.
- Không chứa ground truth/expected verdict; nhãn nằm ở bảng bàn giao.

Fixture mẫu: `tests/fixtures/d08_resolve_benign.json` (một lượt `by_name` benign). Fixture này
chưa đi qua detector — khi thêm rule, detector phải tiêu thụ đúng schema này.

## 4. Bảng tín hiệu runtime cho P01–P03 và khả năng nguồn hiện có

| Tín hiệu cần cho kết luận runtime | Nguồn hiện có cung cấp? | Ghi chú |
|---|---|---|
| Hàm được resolve theo hash (tên module + hash + kết quả) | Không | Cần event `resolve` hoặc sensor API |
| Vòng lặp hash + so sánh hằng số | Chỉ static PE | Không phải runtime |
| PEB/export walk | Chỉ static PE (byte pattern) | Không có trace runtime |
| Module load / export gọi qua con trỏ | Không | ETW/Sysmon không ghi từng `GetProcAddress` |

## 5. Việc cần làm trước khi bật `evaluated`

1. Chọn nguồn độc lập (ETW API hoặc Sysmon EID 7/8/10 kết hợp) và ghi rõ trong runbook;
   log `loader.jsonl` chỉ dùng đối chiếu chức năng.
2. Nếu thêm event `resolve` vào loader: theo dõi ở `docs/EVIDENCE.md`, nhưng phải công bố
   rằng kết luận runtime phụ thuộc chương trình được đo nếu không có nguồn ngoài.
3. Viết rule detector tiêu thụ `d08.resolve.v1` (ví dụ: `by_hash` + module không có import
   tương ứng ⇒ evidence area `runtime`), thêm test cho benign `by_name`.
4. Pilot thu một lượt `D08-B02` thật để xác nhận trường dữ liệu có trong thực tế.

## 6. Bổ sung triển khai Bước 4

Bước 4 bổ sung observer `FootlessLoader/measurement-scripts/step4/capture_d08.py` và rule `runtime/resolve_behavior.py`. Frida quan sát các ranh giới hàm của lab bằng RVA đã gắn với SHA-256 binary. Hai điểm quan sát hash là `footless_module_by_hash` và `footless_resolve_export_by_hash`. Điểm quan sát benign là `GetProcAddress` khi caller thuộc main module.

Record `d08.resolve.v1` được bổ sung trường phân biệt `operation` gồm `sensor_ready`, `module_hash_lookup`, `export_hash_lookup`, `api_name_lookup`, `process_exit`. Mỗi record có `utc`, `run_id`, PID/TID và `source=frida`. Export lookup ghi hash, seed, variant, module address, tên API thực tế ở kết quả resolver và địa chỉ trả về. Observer gắn hook trước khi resume process.

Rule phát hiện khi có module hash lookup thành công và export hash lookup thành công trên cùng module address, cùng process, cùng lượt trong cửa sổ 10 giây. Evidence gồm PEB module lookup ở area `memory`, weight 3 và export hash resolution ở area `runtime`, weight 3. Chấm bằng guard và ngưỡng hiện có của detector. Lời gọi theo tên giữ vai trò đối chứng benign.

Metadata thu phải xác nhận hook đã cài, SHA-256 mục tiêu, process kết thúc và exit code 0. Lỗi sensor hoặc thiếu coverage trả `not_evaluated`. Detector đọc telemetry và trạng thái thu từ file, ground truth đặt trong manifest đánh giá.

Phạm vi đã triển khai là các binary lab có symbol map đã xác minh. RVA và ý nghĩa ranh giới hàm được đối chiếu source cùng Ghidra. Cần hiệu chỉnh observer để quan sát binary khác hoặc bản build khác. Instrumentation có thể ảnh hưởng thời gian chạy. Dữ liệu này dùng `source_kind=vm_capture_instrumented` trong manifest.

Bảng trạng thái trước Bước 4 ở các mục 1–5 được giữ làm lịch sử thiết kế. Kết quả thu và trạng thái đánh giá mới nhất xem `reports/step5/d08-runtime.json` khi hoàn thành lượt đo. Sysmon cung cấp module/process context cho D09. Bằng chứng từng lần resolve trong đợt này đến từ Frida.

Bản sửa Bước 5 kiểm tra thêm mã lượt trên mọi record và số record đầu vào so với sensor.event_count. Mismatch trả not_evaluated với lý do run_id_mismatch hoặc event_count_mismatch. Benign sensor-ready được chấm khi số record bằng 1 và trạng thái thu được xác nhận.
