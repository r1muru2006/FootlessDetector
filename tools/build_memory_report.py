"""Build the per-run memory evidence table from preserved captures."""
import csv
import hashlib
import json
from pathlib import Path
import sys

DETECTOR = Path(__file__).resolve().parents[1]
ROOT = DETECTOR.parent
sys.path.insert(0, str(DETECTOR))

from detection.engine import analyze_path

EVIDENCE = ROOT / 'FootlessLoader/measurement-evidence/memory'


def read_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def relative(path):
    return str(path.relative_to(ROOT))


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')


def score(result):
    return max((group['score'] for group in result.get('results', [])), default=0)


def main():
    rows = []
    baseline = read_json(DETECTOR / 'reports/step5/d09-vm.json')
    for old in baseline['scenarios']:
        folder = ROOT / 'FootlessLoader/measurement-evidence/step4/runs' / old['run_id'] / old['scenario_id']
        run = read_json(folder / 'run.json')
        rows.append(dict(
            scenario_id=old['scenario_id'], run_id=old['run_id'], phase='baseline',
            target_pid=run.get('target_pid'), sysmon_verdict=old['verdict'],
            sysmon_score=old['score'], memory_status='not_evaluated',
            reason='no_independent_memory_capture', records='', complete_scans='',
            rwx_records='', private_rx_records='', memory_verdict='not_evaluated',
            memory_score='', memory_detectors='', thread_links='',
            evidence_dir=relative(folder), raw_memory='', metadata='',
            sysmon=relative(folder / 'telemetry.jsonl'),
            sysmon_metadata=relative(folder / 'telemetry-metadata.json'),
            memory_detector='',
        ))

    hashes = {}
    for folder in sorted((EVIDENCE / 'captures').iterdir()):
        if not folder.is_dir():
            continue
        metadata = read_json(folder / 'memory-metadata.json')
        observations = [json.loads(line) for line in
                        (folder / 'memory.jsonl').read_text().splitlines() if line]
        run_folder = folder / 'run'
        threads = []
        sysmon = None
        if run_folder.exists():
            run = read_json(run_folder / 'run.json')
            if run['run_id'] != metadata['run_id'] or run['target_pid'] != metadata['target_pid']:
                raise ValueError('Capture/runner identity mismatch in ' + str(folder))
            sysmon_meta = read_json(run_folder / 'telemetry-metadata.json')
            if sysmon_meta['run_id'] != metadata['run_id']:
                raise ValueError('Sysmon run mismatch in ' + str(folder))
            telemetry = [json.loads(line) for line in
                         (run_folder / 'telemetry.jsonl').read_text(encoding='utf-8-sig').splitlines() if line]
            threads = [event for event in telemetry if event.get('event_id') == 8]
            sysmon = read_json(run_folder / 'detector.json')
        payload = dict(schema='d09.memory.v1', run_id=metadata['run_id'],
                       observations=observations, threads=threads)
        save_json(folder / 'memory-input.json', payload)
        result = analyze_path(str(folder / 'memory-input.json'), metadata=metadata,
                              threshold=6, window_seconds=10)
        save_json(folder / 'memory-detector.json', result)
        for name in ['memory-metadata.json', 'memory.jsonl', 'runner.stdout.txt']:
            path = folder / name
            hashes[relative(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        links = [link for feature in result.get('features', [])
                 for link in feature.get('memory_thread_links', [])]
        rows.append(dict(
            scenario_id=metadata['scenario_id'], run_id=metadata['run_id'], phase='supplemental',
            target_pid=metadata['target_pid'],
            sysmon_verdict=sysmon['verdict'] if sysmon else 'not_collected',
            sysmon_score=score(sysmon) if sysmon else '',
            memory_status=result['evaluation']['status'],
            reason='|'.join(result['evaluation']['reasons']),
            records=len(observations), complete_scans=metadata['complete_scans'],
            rwx_records=sum((event['protect'] & 255) in {64, 128} for event in observations),
            private_rx_records=sum(event['type'] == 'MEM_PRIVATE' and
                                   (event['protect'] & 255) == 32 for event in observations),
            memory_verdict=result['verdict'], memory_score=score(result),
            memory_detectors='|'.join(sorted({item['detector'] for item in result['evidence']})),
            thread_links=len(links), evidence_dir=relative(folder),
            raw_memory=relative(folder / 'memory.jsonl'),
            metadata=relative(folder / 'memory-metadata.json'),
            sysmon=relative(run_folder / 'telemetry.jsonl') if sysmon else '',
            sysmon_metadata=relative(run_folder / 'telemetry-metadata.json') if sysmon else '',
            memory_detector=relative(folder / 'memory-detector.json'),
        ))
    if len({row['run_id'] for row in rows}) != len(rows):
        raise ValueError('Duplicate run ID')
    with (EVIDENCE / 'per-run-results.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    save_json(EVIDENCE / 'raw-memory-sha256.json', hashes)
    lines = ['# D09 — Bảng bằng chứng vùng nhớ theo từng lượt', '',
             'Sinh từ hiện vật đã lưu bằng `python3 FootlessDetector/tools/build_memory_report.py`.', '',
             'Mỗi dòng dùng một `run_id`. Số bản ghi là số vùng mới hoặc đổi trạng thái được lưu qua các lần quét.', '',
             '| Ca | Run ID | Sysmon verdict / score | Memory status | Records / scans | RWX / private RX records | Memory verdict / score | Rule | Hiện vật |',
             '|---|---|---|---|---|---|---|---|---|']
    for row in rows:
        lines.append('| {scenario_id} | `{run_id}` | {sysmon_verdict} / {sysmon_score} | {memory_status} | {records} / {complete_scans} | {rwx_records} / {private_rx_records} | {memory_verdict} / {memory_score} | {memory_detectors} | [folder]({evidence_dir}) |'.format(**row))
    lines.extend(['', '## Phạm vi kết quả', '',
        'P03 có observation VirtualQueryEx RX tại địa chỉ bắt đầu remote thread. Evidence giữ record ID của vùng nhớ và Sysmon EID 8.', '',
        'MEM-CONTROL là chương trình benign tự cấp phát trang dữ liệu RWX rồi đổi sang RX. Rule `rwx` có evidence và verdict dưới ngưỡng cảnh báo.', '',
        'Các vùng RX trong image của B01 và IL-P06 là trạng thái quan sát được. Cửa sổ ghép observation với EID 8 là 1 giây. Xem `features.memory_thread_links` trong output.', '',
        'Rule `rx_anomaly` cần ngữ cảnh ghi hoặc cấp phát từ tiến trình khác. Đường thu VirtualQueryEx hiện cung cấp trạng thái vùng nhớ. Kiểm chứng rule này bằng dữ liệu VM vẫn còn thiếu ngữ cảnh ghi độc lập.', '',
        'Chu kỳ quét 0,1 giây có thể bỏ lỡ trạng thái ngắn. Không quan sát RWX trong một phiên chỉ áp dụng cho các thời điểm đã lấy mẫu.', '',
        'Các lượt gốc thiếu thu bộ nhớ có trạng thái `not_evaluated`. Khi tính chỉ số Sysmon, dùng manifest Bước 5. Bảng bổ sung đánh giá coverage và bằng chứng memory.', '',
        'Metadata của P03 bắt đầu trước lúc đồng hồ guest đồng bộ lại sau snapshot. Timestamp từng observation và Sysmon của P03 nằm gần nhau. Metadata gốc được giữ trong hồ sơ.', '',
        'Bản ghi gốc được liệt kê SHA-256 trong `FootlessLoader/measurement-evidence/memory/raw-memory-sha256.json`.'])
    (ROOT / 'D09-MEMORY-REPORT.md').write_text('\n'.join(lines) + '\n')
    print('Wrote', len(rows), 'run rows and memory outputs')


if __name__ == '__main__':
    main()
