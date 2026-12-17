"""Interpret read-only VirtualQueryEx captures with separately collected Sysmon context.

An RX page by itself is ordinary. This module only links a remote thread
start to a contemporaneous, independently observed executable region; it
does not infer a prior foreign write from a page snapshot.
"""

from datetime import datetime

from runtime.memory_region import detect_rwx_region

SCHEMA = 'd09.memory.v1'
PROTECTIONS = {0x02: 'R', 0x04: 'RW', 0x08: 'RW', 0x10: 'X',
               0x20: 'RX', 0x40: 'RWX', 0x80: 'RWX'}


def _time(value):
    if not isinstance(value, str):
        raise ValueError('timestamp missing')
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if parsed.tzinfo is None:
        raise ValueError('timestamp missing timezone')
    return parsed


def _integer(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError('integer required')
    return value


def _address(value):
    if not isinstance(value, str) or not value.lower().startswith('0x'):
        raise ValueError('hex address required')
    return int(value, 16)


def analyze_memory_capture(payload, metadata):
    """Return evidence, observations, coverage reasons, and linked records."""
    meta = metadata if isinstance(metadata, dict) else {}
    observations = payload.get('observations')
    threads = payload.get('threads', [])
    reasons = []
    if meta.get('status') != 'collected' or meta.get('errors') or meta.get('runner_exit') != 0:
        reasons.append('sensor_collection_failed')
    if not meta.get('run_id') or meta.get('run_id') != payload.get('run_id'):
        reasons.append('run_id_mismatch')
    if not isinstance(observations, list) or not isinstance(threads, list):
        reasons.append('memory_input_invalid')
        observations = []
        threads = []
    if not observations:
        reasons.append('empty_input')
    try:
        count = _integer(meta.get('records'))
        if count < 0 or count != len(observations):
            raise ValueError('record count mismatch')
    except ValueError:
        reasons.append('event_count_mismatch')
    try:
        scans = _integer(meta.get('complete_scans'))
        if scans < 1:
            raise ValueError('no complete scans')
        pid = _integer(meta.get('target_pid'))
        if pid < 1 or not isinstance(meta.get('session_id'), str) or not meta['session_id']:
            raise ValueError('missing target identity')
        begin, end = _time(meta.get('started_utc')), _time(meta.get('ended_utc'))
        if begin > end:
            raise ValueError('invalid capture interval')
    except ValueError:
        reasons.append('coverage_unknown')
        scans = 0
        pid = None
        begin = end = None

    validated = []
    record_ids = set()
    for row in observations:
        if not isinstance(row, dict):
            reasons.append('memory_input_invalid')
            break
        if row.get('session_id') != meta.get('session_id') or row.get('owner_pid') != pid:
            reasons.append('memory_identity_mismatch')
            break
        try:
            record_id = _integer(row.get('record_id'))
            sample_id = _integer(row.get('sample_id'))
            protection = _integer(row.get('protect'))
            size = _integer(row.get('size'))
            base = _address(row.get('base_address'))
            observed = _time(row.get('utc'))
            if (record_id < 1 or record_id in record_ids or
                    sample_id < 1 or sample_id > scans or protection < 0 or
                    size < 1 or base < 0 or row.get('state') != 'MEM_COMMIT' or
                    row.get('type') not in {'MEM_PRIVATE', 'MEM_MAPPED', 'MEM_IMAGE'}):
                raise ValueError('invalid memory row')
            if begin is not None and not begin <= observed <= end:
                reasons.append('memory_outside_capture_window')
            record_ids.add(record_id)
            validated.append((row, base, observed))
        except ValueError:
            reasons.append('memory_input_invalid')
            break

    if reasons:
        return [], [], sorted(set(reasons)), []

    evidence = []
    links = []
    seen_rwx = set()
    seen_rx = set()
    for row, base, observed in validated:
        protection = PROTECTIONS.get(row['protect'] & 0xff, '')
        if not protection:
            continue
        region = dict(row, protection=protection)
        item = detect_rwx_region(region)
        if item and base not in seen_rwx:
            item['evidence_id'] += '-' + payload['run_id']
            item['details'].update(record_id=row['record_id'], session_id=row['session_id'])
            evidence.append(item)
            seen_rwx.add(base)
        if protection != 'RX':
            continue
        for thread in threads:
            if not isinstance(thread, dict) or not isinstance(thread.get('data'), dict):
                continue
            data = thread['data']
            try:
                if (thread.get('event_id') != 8 or
                        int(data.get('TargetProcessId', -1)) != pid or
                        int(data.get('SourceProcessId', -1)) in {-1, pid} or
                        not thread.get('record_id')):
                    continue
                start = _address(data.get('StartAddress'))
                thread_time = _time(thread.get('utc'))
                if not begin <= thread_time <= end:
                    continue
                delta = abs((observed - thread_time).total_seconds())
            except (TypeError, ValueError):
                continue
            if base <= start < base + row['size'] and delta <= 1:
                link = dict(region, sysmon_record_id=thread.get('record_id'),
                            thread_start=hex(start), time_delta_seconds=delta)
                links.append(link)
                if row['type'] == 'MEM_PRIVATE' and base not in seen_rx:
                    evidence.append({
                        'evidence_id': 'private-rx-%s-%s' % (payload['run_id'], row['record_id']),
                        'area': 'memory', 'detector': 'private_rx_thread_start',
                        'weight': 2, 'details': link,
                    })
                    seen_rx.add(base)
    return evidence, observations, [], links
