"""Detect observed PEB module hashing followed by export hashing in one lab process.

Frida observations use a hash-verified symbol map for the supplied lab builds.
The classifier consumes observations and collection health only.
"""
from typing import Any, Dict, List, Optional, Sequence, Tuple

from detection.evidence import make_evidence
from detection.timeutil import parse_timestamp

SCHEMA = 'd08.resolve.v1'
REQUIRED_HOOKS = {'api_name_lookup'}
HASH_HOOKS = {'module_hash_lookup', 'export_hash_lookup'}


def analyze_resolver_records(
    records: Sequence[Dict[str, Any]],
    metadata: Optional[Dict[str, Any]],
    window_seconds: Optional[float],
) -> Tuple[List[Dict[str, Any]], List[str]]:
    sensor = (metadata or {}).get('sensor') or {}
    if not isinstance(sensor, dict):
        return [], ['coverage_unknown']
    if sensor.get('status') != 'collected' or not sensor.get('process_exit_observed') or sensor.get('target_exit') != 0:
        return [], ['sensor_collection_failed']
    hooks = set(sensor.get('hooks_installed') or [])
    if not REQUIRED_HOOKS <= hooks or len(str(sensor.get('target_sha256') or '')) != 64:
        return [], ['coverage_unknown']
    expected_run = (metadata or {}).get('run_id')
    expected_count = sensor.get('event_count')
    if not isinstance(expected_run, str) or not expected_run.strip():
        return [], ['coverage_unknown']
    if type(expected_count) is not int or expected_count < 1:
        return [], ['coverage_unknown']
    if expected_count != len(records):
        return [], ['event_count_mismatch']
    if any(record.get('run_id') != expected_run for record in records):
        return [], ['run_id_mismatch']
    buckets: Dict[Tuple[str, int], List[Dict[str, Any]]] = {}
    reasons = []
    for record in records:
        run_id = record.get('run_id')
        pid = record.get('pid')
        operation = record.get('operation')
        if (
            record.get('schema') != SCHEMA
            or record.get('source') != 'frida'
            or not isinstance(run_id, str) or not run_id
            or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0
            or parse_timestamp(record.get('utc')) is None
            or operation not in REQUIRED_HOOKS | HASH_HOOKS | {'sensor_ready', 'process_exit'}
        ):
            reasons.append('parse_error_partial')
            continue
        if operation in HASH_HOOKS and not HASH_HOOKS <= hooks:
            reasons.append('required_event_class_unavailable')
            continue
        buckets.setdefault((run_id, pid), []).append(record)
    groups = []
    for (run_id, pid), events in buckets.items():
        events = sorted(events, key=lambda item: parse_timestamp(item['utc']))
        if not any(item.get('operation') == 'sensor_ready' for item in events):
            reasons.append('coverage_unknown')
            continue
        evidence = []
        for export in events:
            if export.get('operation') != 'export_hash_lookup' or export.get('result') != 'success':
                continue
            if not export.get('api') or not export.get('module') or export.get('function_address') in (None, '', '0x0'):
                reasons.append('parse_error_partial')
                continue
            if not isinstance(export.get('hash_value'), int):
                reasons.append('parse_error_partial')
                continue
            exports_at = parse_timestamp(export['utc'])
            modules = [
                item for item in events
                if item.get('operation') == 'module_hash_lookup'
                and item.get('result') == 'success'
                and item.get('module_address') not in (None, '', '0x0')
                and item.get('module_address') == export.get('module_address')
                and 0 <= (exports_at - parse_timestamp(item['utc'])).total_seconds()
                and (window_seconds is None or (exports_at - parse_timestamp(item['utc'])).total_seconds() <= window_seconds)
            ]
            if not modules:
                continue
            prefix = f'd08-{run_id}-{pid}'
            evidence = [
                make_evidence('memory', 'peb_module_hash', dict(modules[-1]), 3, prefix+'-peb'),
                make_evidence('runtime', 'export_hash_resolve', dict(export), 3, prefix+'-export'),
            ]
            break
        groups.append({'run_id':run_id, 'pid':pid, 'events':events, 'evidence':evidence})
    return groups, sorted(set(reasons))
