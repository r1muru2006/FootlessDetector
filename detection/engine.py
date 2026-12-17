"""Detection engine: routing, grouping, evidence collection, correlation.

The engine is independent from the loader.  It accepts PE files, evidence
batches, GUIDE event fixtures, loader.jsonl records and Sysmon-shaped
telemetry.  Every malformed record becomes a warning; one bad input never
aborts a run (FR10).

Step-2 scoring flow (PIPELINE.md 2.1-2.4):

* records are grouped per run_id, then per telemetry source and per
  source->target process pair, **before** normalization, correlation and
  scoring; independent runs are never summed together;
* the output carries an ``evaluation`` object (status ``evaluated`` /
  ``partial`` / ``not_evaluated``, reasons, counters) shared by the CLI
  and the evaluator;
* ``results[]`` holds the per-group verdicts; the top-level ``alert`` is
  taken from the best eligible group (highest score, stable order).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from detection import pe
from detection.evidence import make_warning, validate_evidence
from detection.graph import build_graph, detect_graph_behavior
from detection.scoring import correlate, detect_injection_behavior
from detection.timeutil import is_default_epoch, parse_timestamp, sort_events
from runtime.access_rights import detect_access_event
from runtime.api_behavior import normalize_api_event
from runtime.memory_region import detect_rwx_region, detect_rx_anomaly
from runtime.process_relation import detect_remote_thread, track_relation
from runtime.resolve_behavior import SCHEMA as RESOLVE_SCHEMA, analyze_resolver_records
from runtime.memory_capture import SCHEMA as MEMORY_CAPTURE_SCHEMA, analyze_memory_capture
from runtime.telemetry import (
    is_loader_event,
    is_sysmon_event,
    normalize_loader_events,
    normalize_any,
    sysmon_event_id,
)
from static.dynamic_resolve import detect_dynamic_resolution
from static.hash_loop import detect_hash_loop
from static.import_anomaly import detect_import_anomaly

EVIDENCE_KEYS = ("area", "detector", "details", "weight")
PE_SUFFIXES = (".exe", ".dll", ".sys", ".scr", ".cpl", ".efi")
EVALUATION_VERSION = "2"
DEFAULT_WINDOW_SECONDS = 10.0
REQUIRED_SYSMON_EVENT_CLASSES = (8, 10)
_PARTIAL_REASONS = frozenset(
    {
        "parse_error_partial",
        "decode_error",
        "timestamp_missing",
        "pe_parse_error",
        "input_unreadable",
        "parse_error_all_records",
        "no_recognizable_events",
        "coverage_unknown",
        "sensor_collection_failed",
        "required_event_class_unavailable",
        "unsupported_json",
    }
)


def looks_like_evidence(item: Any) -> bool:
    return isinstance(item, dict) and all(key in item for key in EVIDENCE_KEYS)


def _is_pe_path(path: str) -> bool:
    return path.lower().endswith(PE_SUFFIXES)


def _basename(path: Any) -> str:
    if not isinstance(path, str):
        return ""
    return os.path.basename(path.replace("\\", "/")).lower()


@dataclass
class Group:
    """One scored unit: a PE file, an evidence batch, or a run/pair group."""

    group_id: str
    kind: str
    input: str
    run_id: Optional[str] = None
    source_pid: Optional[int] = None
    target_pid: Optional[int] = None
    source: str = ""
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    events: List[Dict[str, Any]] = field(default_factory=list)
    timestamp_ok: bool = True


@dataclass
class Analysis:
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    warnings: List[Dict[str, Any]] = field(default_factory=list)
    features: List[Dict[str, Any]] = field(default_factory=list)
    events: List[Dict[str, Any]] = field(default_factory=list)
    groups: List[Group] = field(default_factory=list)
    inputs: List[Dict[str, Any]] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    coverage_list: List[Dict[str, Any]] = field(default_factory=list)
    records_read: int = 0
    records_parsed: int = 0
    parse_errors: int = 0

    def extend(self, other: "Analysis") -> None:
        self.evidence.extend(other.evidence)
        self.warnings.extend(other.warnings)
        self.features.extend(other.features)
        self.events.extend(other.events)
        self.groups.extend(other.groups)
        self.inputs.extend(other.inputs)
        self.reasons.extend(other.reasons)
        self.sources.extend(other.sources)
        self.coverage_list.extend(other.coverage_list)
        self.records_read += other.records_read
        self.records_parsed += other.records_parsed
        self.parse_errors += other.parse_errors


class Engine:
    def __init__(
        self,
        allowlist: Optional[Iterable[str]] = None,
        threshold: Optional[int] = None,
        only_layers: Optional[Iterable[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        window_seconds: Optional[float] = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        self.allowlist = {name.lower() for name in (allowlist or [])}
        self.threshold = threshold
        self.only_layers = set(only_layers) if only_layers else None
        self.metadata = metadata if isinstance(metadata, dict) else None
        if window_seconds is not None:
            try:
                window_seconds = float(window_seconds)
            except (TypeError, ValueError):
                window_seconds = DEFAULT_WINDOW_SECONDS
        self.window_seconds = window_seconds

    # ------------------------------------------------------------------
    # Public entry points
    # ------------------------------------------------------------------
    def analyze_path(self, path: str, force_format: str = "auto") -> Analysis:
        if os.path.isdir(path):
            return self._analyze_directory(path, force_format)
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        if force_format == "pe" or (
            force_format == "auto" and _is_pe_path(path)
        ):
            return self.analyze_pe(path)
        if force_format in ("jsonl", "telemetry"):
            return self.analyze_jsonl(path)
        if force_format == "json":
            return self.analyze_file(path)
        # auto: JSON first when it parses, otherwise try PE.
        if path.lower().endswith((".json", ".jsonl")):
            return (
                self.analyze_jsonl(path)
                if path.lower().endswith(".jsonl")
                else self.analyze_file(path)
            )
        try:
            with open(path, "rb") as handle:
                if handle.read(2) == b"MZ":
                    return self.analyze_pe(path)
        except OSError:
            pass
        return self.analyze_file(path)

    def analyze_pe(self, path: str) -> Analysis:
        result = Analysis()
        result.records_read = 1
        summary: Dict[str, Any] = {
            "input": path,
            "kind": "pe",
            "records_read": 1,
            "records_parsed": 0,
            "parse_errors": 0,
            "status": "ok",
            "reasons": [],
        }
        if _basename(path) in self.allowlist:
            result.warnings.append(
                make_warning(path, "pe", "suppressed by allowlist")
            )
            result.groups.append(
                Group(
                    group_id="pe:%s" % path,
                    kind="pe",
                    input=path,
                    source="static",
                    evidence=[],
                )
            )
            summary["records_parsed"] = 1
            summary["note"] = "suppressed by allowlist"
            result.inputs.append(summary)
            result.sources.append("pe")
            return result
        try:
            features, evidence = pe.analyze_file(path)
            validated = [validate_evidence(item) for item in evidence]
            result.features.append(features)
            result.evidence.extend(validated)
            result.groups.append(
                Group(
                    group_id="pe:%s" % path,
                    kind="pe",
                    input=path,
                    source="static",
                    evidence=validated,
                )
            )
            result.sources.append("pe")
            summary["records_parsed"] = 1
            result.records_parsed = 1
        except (pe.PEError, OSError, ValueError) as exc:
            result.warnings.append(make_warning(path, "pe", str(exc)))
            result.reasons.append("pe_parse_error")
            summary.update(
                {
                    "status": "error",
                    "parse_errors": 1,
                    "reasons": ["pe_parse_error"],
                    "error": str(exc),
                }
            )
            result.parse_errors = 1
        result.inputs.append(summary)
        return result

    def _read_json(
        self, path: str
    ) -> Tuple[Any, Dict[str, Any], List[Dict[str, Any]], List[str], bool]:
        """Read one .json file; return (payload, summary, warnings, reasons, fatal)."""
        summary: Dict[str, Any] = {
            "input": path, "kind": "json", "records_read": 1,
            "records_parsed": 0, "parse_errors": 0, "status": "ok", "reasons": [],
        }
        warnings: List[Dict[str, Any]] = []
        reasons: List[str] = []
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except OSError as exc:
            warnings.append(make_warning(path, "json", str(exc)))
            reasons.append("input_unreadable")
            summary.update(
                {"status": "error", "parse_errors": 1, "reasons": ["input_unreadable"]}
            )
            return None, summary, warnings, reasons, True
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            warnings.append(make_warning(path, "json", "decode error: %s" % exc))
            reasons.append("decode_error")
            summary.update(
                {"status": "error", "parse_errors": 1, "reasons": ["decode_error"]}
            )
            return None, summary, warnings, reasons, True
        try:
            payload = json.loads(text)
        except ValueError as exc:
            warnings.append(make_warning(path, "json", str(exc)))
            reasons.append("parse_error_all_records")
            summary.update(
                {"status": "error", "parse_errors": 1,
                 "reasons": ["parse_error_all_records"]}
            )
            return None, summary, warnings, reasons, True
        summary["records_parsed"] = 1
        return payload, summary, warnings, reasons, False

    def _read_jsonl(
        self, path: str
    ) -> Tuple[List[Any], Dict[str, Any], List[Dict[str, Any]], List[str], bool]:
        """Read one JSONL file; return (records, summary, warnings, reasons, fatal)."""
        summary: Dict[str, Any] = {
            "input": path, "kind": "jsonl", "records_read": 0,
            "records_parsed": 0, "parse_errors": 0, "status": "ok", "reasons": [],
        }
        warnings: List[Dict[str, Any]] = []
        reasons: List[str] = []
        try:
            with open(path, "rb") as handle:
                raw = handle.read()
        except OSError as exc:
            warnings.append(make_warning(path, "jsonl", str(exc)))
            reasons.append("input_unreadable")
            summary.update(
                {"status": "error", "parse_errors": 1, "reasons": ["input_unreadable"]}
            )
            return [], summary, warnings, reasons, True
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            warnings.append(make_warning(path, "jsonl", "decode error: %s" % exc))
            reasons.append("decode_error")
            summary.update(
                {"status": "error", "parse_errors": 1, "reasons": ["decode_error"]}
            )
            return [], summary, warnings, reasons, True
        records: List[Any] = []
        for line_number, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            summary["records_read"] += 1
            try:
                records.append(json.loads(line))
            except ValueError as exc:
                summary["parse_errors"] += 1
                warnings.append(
                    make_warning("%s:%d" % (path, line_number), "jsonl", str(exc))
                )
        summary["records_parsed"] = len(records)
        if summary["records_read"] == 0:
            summary.update({"status": "error", "reasons": ["empty_input"]})
            reasons.append("empty_input")
            return records, summary, warnings, reasons, True
        if summary["records_parsed"] == 0:
            summary.update(
                {"status": "error", "reasons": ["parse_error_all_records"]}
            )
            reasons.append("parse_error_all_records")
            return records, summary, warnings, reasons, True
        if summary["parse_errors"] > 0:
            summary["status"] = "partial"
            summary["reasons"].append("parse_error_partial")
            reasons.append("parse_error_partial")
        return records, summary, warnings, reasons, False

    def _absorb_input(
        self,
        result: Analysis,
        summary: Dict[str, Any],
        warnings: List[Dict[str, Any]],
        reasons: List[str],
    ) -> None:
        result.inputs.append(summary)
        result.records_read += int(summary.get("records_read", 0))
        result.records_parsed += int(summary.get("records_parsed", 0))
        result.parse_errors += int(summary.get("parse_errors", 0))
        result.warnings.extend(warnings)
        result.reasons.extend(reasons)

    def analyze_file(self, path: str) -> Analysis:
        """Analyze one .json payload (evidence batch, events, or stubs)."""
        result = Analysis()
        payload, summary, warnings, reasons, fatal = self._read_json(path)
        self._absorb_input(result, summary, warnings, reasons)
        if fatal:
            return result
        payload_result = self.analyze_payload(payload, path)
        result.extend(payload_result)
        if payload_result.reasons:
            summary["status"] = "partial"
            summary["reasons"] = sorted(set(payload_result.reasons))
        return result

    def analyze_jsonl(self, path: str) -> Analysis:
        result = Analysis()
        records, summary, warnings, reasons, fatal = self._read_jsonl(path)
        self._absorb_input(result, summary, warnings, reasons)
        if fatal:
            return result
        payload_result = self.analyze_payload(records, path)
        result.extend(payload_result)
        if payload_result.reasons:
            if summary["status"] == "ok":
                summary["status"] = "partial"
            summary["reasons"] = sorted(
                set(summary["reasons"]) | set(payload_result.reasons)
            )
        return result

    def _analyze_directory(self, path: str, force_format: str = "auto") -> Analysis:
        """Analyse a directory.

        PE files and static payloads are grouped per file; telemetry records
        from every file are collected first and analysed together so records
        of the same run_id / process pair correlate as one unit even when they
        are split across files (step 2.4).  Duplicate records are removed in
        the run bucket before normalization.
        """
        result = Analysis()
        names = sorted(os.listdir(path))
        if not names:
            raise FileNotFoundError("empty directory: %s" % path)
        pending_events: List[Any] = []
        pending_labels: List[str] = []
        pending = (pending_events, pending_labels)
        seen_any = False
        for name in names:
            child = os.path.join(path, name)
            if os.path.isdir(child):
                continue
            extension = os.path.splitext(name)[1].lower()
            if force_format == "auto" and extension not in PE_SUFFIXES + (".json", ".jsonl"):
                continue
            seen_any = True
            if force_format == "pe" or (force_format == "auto" and _is_pe_path(child)):
                result.extend(self.analyze_pe(child))
                continue
            if extension == ".jsonl" or force_format in ("jsonl", "telemetry"):
                records, summary, warnings, reasons, fatal = self._read_jsonl(child)
                self._absorb_input(result, summary, warnings, reasons)
                if fatal:
                    continue
                payload_result = self.analyze_payload(records, child, pending=pending)
                result.extend(payload_result)
                if payload_result.reasons:
                    if summary["status"] == "ok":
                        summary["status"] = "partial"
                    summary["reasons"] = sorted(
                        set(summary["reasons"]) | set(payload_result.reasons)
                    )
                continue
            payload, summary, warnings, reasons, fatal = self._read_json(child)
            self._absorb_input(result, summary, warnings, reasons)
            if fatal:
                continue
            payload_result = self.analyze_payload(payload, child, pending=pending)
            result.extend(payload_result)
            if payload_result.reasons:
                summary["status"] = "partial"
                summary["reasons"] = sorted(set(payload_result.reasons))
        if pending_events:
            result.extend(
                self._analyze_events(
                    pending_events, path, path, record_labels=pending_labels
                )
            )
        if not seen_any:
            result.reasons.append("empty_input")
        return result

    # ------------------------------------------------------------------
    # Payload routing
    # ------------------------------------------------------------------
    def analyze_payload(
        self,
        payload: Any,
        label: str,
        pending: Optional[Tuple[List[Any], List[str]]] = None,
    ) -> Analysis:
        result = Analysis()
        if isinstance(payload, dict) and isinstance(payload.get("evidence"), list):
            # Pre-built evidence batch (legacy and hand-authored fixtures).
            for index, item in enumerate(payload["evidence"]):
                self._collect_evidence(item, "%s#%d" % (label, index), result)
            self._group_static(result, "%s#evidence" % label, label)
            return result
        if isinstance(payload, list):
            return self._analyze_list(payload, label, pending=pending)
        if isinstance(payload, dict):
            return self._analyze_dict(payload, label, pending=pending)
        result.warnings.append(
            make_warning(label, "engine", "expected JSON object or list")
        )
        result.reasons.append("unsupported_json")
        return result

    def _group_static(
        self,
        result: Analysis,
        group_id: str,
        input_label: str,
        source: str = "static_fixture",
        evidence: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        items = list(result.evidence) if evidence is None else list(evidence)
        result.groups.append(
            Group(
                group_id=group_id,
                kind="evidence",
                input=input_label,
                source=source,
                evidence=items,
            )
        )

    def _dispatch_events(
        self,
        items: Sequence[Any],
        label: str,
        pending: Optional[Tuple[List[Any], List[str]]] = None,
    ) -> Analysis:
        """Route telemetry records to the single event pipeline.

        In directory mode (``pending`` given) records are collected first so
        one run_id / process pair correlates across all files; otherwise they
        are analysed immediately.
        """
        if pending is not None:
            pending_events, pending_labels = pending
            for item in items:
                pending_events.append(item)
                pending_labels.append(label)
            return Analysis()
        return self._analyze_events(items, label, label)

    def _analyze_list(
        self,
        items: List[Any],
        label: str,
        pending: Optional[Tuple[List[Any], List[str]]] = None,
    ) -> Analysis:
        result = Analysis()
        evidence_items: List[Any] = []
        event_items: List[Dict[str, Any]] = []
        stub_items: List[Tuple[str, Any]] = []
        for index, item in enumerate(items):
            item_label = "%s#%d" % (label, index)
            if looks_like_evidence(item):
                evidence_items.append(item)
                continue
            if _is_event_like(item):
                event_items.append(item)
                continue
            stub_items.append((item_label, item))
        static_evidence: List[Dict[str, Any]] = []
        had_static = False
        for index, item in enumerate(evidence_items):
            had_static = True
            tmp = Analysis()
            self._collect_evidence(item, "%s/ev#%d" % (label, index), tmp)
            result.warnings.extend(tmp.warnings)
            static_evidence.extend(tmp.evidence)
        for item_label, item in stub_items:
            stub_result = self._analyze_stub(item, item_label)
            if stub_result.groups or stub_result.events or stub_result.reasons:
                # Stub fallback produced telemetry groups; keep its evaluation.
                result.extend(stub_result)
                continue
            had_static = True
            result.warnings.extend(stub_result.warnings)
            result.features.extend(stub_result.features)
            static_evidence.extend(stub_result.evidence)
        if had_static:
            result.evidence.extend(static_evidence)
            self._group_static(
                result,
                "%s#evidence" % label,
                label,
                evidence=static_evidence,
            )
        if event_items:
            result.extend(self._dispatch_events(event_items, label, pending))
        return result

    def _analyze_dict(
        self,
        payload: Dict[str, Any],
        label: str,
        pending: Optional[Tuple[List[Any], List[str]]] = None,
    ) -> Analysis:
        result = Analysis()
        if payload.get('schema') == MEMORY_CAPTURE_SCHEMA:
            evidence, events, reasons, links = analyze_memory_capture(payload, self.metadata)
            result.reasons.extend(reasons)
            result.sources.append('virtualqueryex')
            result.features.append({'memory_thread_links': links})
            result.coverage_list.append({
                'status': 'ok' if not reasons else (
                    'failed' if 'sensor_collection_failed' in reasons else 'unknown'),
                'sensor_status': 'collected' if not reasons else 'unverified',
                'metadata': self.metadata is not None,
                'required_event_classes': [],
                'observed_event_classes': [],
            })
            if not reasons:
                result.evidence.extend(evidence)
                result.events.extend(events)
                result.groups.append(Group(
                    group_id=payload['run_id']+':memory', kind='telemetry', input=label,
                    run_id=payload['run_id'], source='virtualqueryex',
                    evidence=evidence, events=events,
                ))
            return result
        if looks_like_evidence(payload):
            self._collect_evidence(payload, label, result)
            self._group_static(result, "%s#static" % label, label)
            return result
        if payload.get("function") is not None and "loop" in payload:
            self._run(detect_hash_loop, payload, label, result)
            self._group_static(result, "%s#static" % label, label)
            return result
        if "export_traversal" in payload:
            self._run(detect_dynamic_resolution, payload, label, result)
            self._group_static(result, "%s#static" % label, label)
            return result
        if "imports" in payload and "runtime_api_count" in payload:
            self._run(detect_import_anomaly, payload, label, result)
            self._group_static(result, "%s#static" % label, label)
            return result
        if "protection" in payload and "operation" not in payload:
            self._analyze_region(payload, [], label, result)
            self._group_static(result, "%s#static" % label, label)
            return result
        if (
            _is_event_like(payload)
            or "event" in payload
            or "api" in payload
            or "operation" in payload
        ):
            return self._dispatch_events([payload], label, pending)
        if isinstance(payload.get("events"), list):
            return self._dispatch_events(payload["events"], label, pending)
        if isinstance(payload.get("telemetry"), list):
            return self._dispatch_events(payload["telemetry"], label, pending)
        if "pe_path" in payload and isinstance(payload["pe_path"], str):
            return self.analyze_pe(payload["pe_path"])
        result.warnings.append(
            make_warning(label, "engine", "unrecognized JSON object")
        )
        result.reasons.append("unsupported_json")
        return result


    def _analyze_stub(self, item: Any, label: str) -> Analysis:
        result = Analysis()
        if not isinstance(item, dict):
            result.warnings.append(
                make_warning(label, "engine", "expected dict, got %s" % type(item).__name__)
            )
            return result
        if "function" in item and "loop" in item:
            self._run(detect_hash_loop, item, label, result)
        elif "protection" in item:
            self._analyze_region(item, [], label, result)
        elif "requested_access" in item:
            self._run(detect_access_event, item, label, result)
            self._run(track_relation, item, label, result)
        else:
            normalized = normalize_any(item)
            if normalized is not None:
                result.extend(self._analyze_events([item], label, label))
            else:
                result.warnings.append(
                    make_warning(label, "engine", "unrecognized JSON item")
                )
        return result

    def _run(self, detector: Any, item: Any, label: str, result: Analysis) -> None:
        try:
            self._collect_evidence(detector(item), label, result)
        except Exception as exc:
            name = getattr(detector, "__name__", "detector")
            if name.startswith("detect_"):
                name = name[len("detect_") :]
            elif name.startswith("track_"):
                name = name[len("track_") :]
            result.warnings.append(make_warning(label, name, str(exc)))

    def _collect_evidence(self, item: Any, label: str, result: Analysis) -> None:
        if item is None:
            return
        try:
            if isinstance(item, list):
                for index, child in enumerate(item):
                    self._collect_evidence(child, "%s[%d]" % (label, index), result)
                return
            result.evidence.append(validate_evidence(item))
        except Exception as exc:
            result.warnings.append(make_warning(label, "engine", str(exc)))

    def _analyze_region(
        self,
        region: Dict[str, Any],
        prior_events: Sequence[Dict[str, Any]],
        label: str,
        result: Analysis,
    ) -> None:
        try:
            rwx = detect_rwx_region(region)
            if rwx is not None:
                result.evidence.append(validate_evidence(rwx))
        except Exception as exc:
            result.warnings.append(make_warning(label, "rwx", str(exc)))
        try:
            rx = detect_rx_anomaly(region, list(prior_events))
            if rx is not None:
                result.evidence.append(validate_evidence(rx))
        except Exception as exc:
            result.warnings.append(make_warning(label, "rx_anomaly", str(exc)))


    # ------------------------------------------------------------------
    # Event pipeline: run grouping, coverage, pair grouping
    # ------------------------------------------------------------------
    def _run_key(self, raw: Dict[str, Any]) -> Optional[str]:
        run_id = raw.get("run_id") or raw.get("RunId")
        if isinstance(run_id, str) and run_id:
            return run_id
        if self.metadata:
            meta_run = self.metadata.get("run_id")
            if isinstance(meta_run, str) and meta_run and is_sysmon_event(raw):
                return meta_run
        return None

    def _evaluate_coverage(self, records: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        meta = self.metadata
        observed: List[int] = []
        has_sysmon = False
        for record in records:
            if is_sysmon_event(record):
                has_sysmon = True
                event_id = sysmon_event_id(record)
                if event_id is not None and event_id not in observed:
                    observed.append(event_id)
        required = list(REQUIRED_SYSMON_EVENT_CLASSES)
        if meta and isinstance(meta.get("required_event_classes"), list):
            override = [
                cid
                for cid in meta["required_event_classes"]
                if isinstance(cid, int) and not isinstance(cid, bool)
            ]
            if override:
                required = override
        coverage: Dict[str, Any] = {
            "status": "ok",
            "required_event_classes": required if (has_sysmon or meta) else [],
            "observed_event_classes": sorted(observed),
            "sensor_status": "unknown",
            "metadata": bool(meta),
            "reasons": [],
        }
        if not has_sysmon:
            return coverage
        if not meta:
            if any(cid in required for cid in observed):
                coverage["status"] = "ok"
            else:
                coverage["status"] = "unknown"
                coverage["reasons"] = ["coverage_unknown"]
            return coverage
        sensor = meta.get("sensor") if isinstance(meta.get("sensor"), dict) else {}
        sensor_status = str(sensor.get("status", "unknown")).lower()
        coverage["sensor_status"] = sensor_status or "unknown"
        if sensor_status in ("failed", "error", "unavailable"):
            coverage["status"] = "failed"
            coverage["reasons"] = ["sensor_collection_failed"]
            return coverage
        if any(cid in required for cid in observed):
            # The data itself shows the required event class was captured.
            coverage["status"] = "ok"
            return coverage
        configured = sensor.get("event_classes_configured")
        if isinstance(configured, list):
            missing = [cid for cid in required if cid not in configured]
            if missing:
                coverage["status"] = "failed"
                coverage["reasons"] = ["required_event_class_unavailable"]
                return coverage
            if sensor_status in ("collected", "ok", "enabled"):
                coverage["status"] = "ok"
                return coverage
        coverage["status"] = "unknown"
        coverage["reasons"] = ["coverage_unknown"]
        return coverage

    def _normalize_records(
        self, records: Sequence[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        loader_records = [
            record
            for record in records
            if is_loader_event(record) and not is_sysmon_event(record)
        ]
        normalized: List[Dict[str, Any]] = []
        if loader_records:
            normalized.extend(normalize_loader_events(loader_records))
        for record in records:
            if is_loader_event(record) and not is_sysmon_event(record):
                continue
            event = normalize_any(record)
            if event is not None:
                normalized.append(event)
        return normalized

    def _allowed(self, event: Dict[str, Any]) -> bool:
        source = _basename(event.get("source_name"))
        return not source or source not in self.allowlist


    def _analyze_events(
        self,
        raw_events: Sequence[Any],
        label: str,
        input_path: Optional[str] = None,
        record_labels: Optional[Sequence[str]] = None,
    ) -> Analysis:
        result = Analysis()
        resolve_records = [raw for raw in raw_events if isinstance(raw, dict) and raw.get('schema') == RESOLVE_SCHEMA]
        if resolve_records:
            resolved_groups, resolve_reasons = analyze_resolver_records(
                resolve_records, self.metadata, self.window_seconds
            )
            result.reasons.extend(resolve_reasons)
            result.sources.append('frida')
            resolve_sensor = (self.metadata or {}).get('sensor')
            if not isinstance(resolve_sensor, dict):
                resolve_sensor = {}
            result.coverage_list.append({
                'status': 'unknown' if resolve_reasons else 'ok',
                'required_event_classes': [], 'observed_event_classes': [],
                'sensor_status': resolve_sensor.get('status', 'unknown'),
                'metadata': bool(self.metadata),
            })
            for resolved in resolved_groups:
                result.events.extend(resolved['events'])
                result.evidence.extend(resolved['evidence'])
                result.groups.append(Group(
                    group_id=f"{resolved['run_id']}:resolve-{resolved['pid']}",
                    kind='telemetry', input=input_path or label,
                    run_id=resolved['run_id'], source_pid=resolved['pid'],
                    target_pid=resolved['pid'], source='frida',
                    evidence=resolved['evidence'], events=resolved['events'],
                ))
            ordinary_indices = [i for i, raw in enumerate(raw_events) if not (isinstance(raw, dict) and raw.get('schema') == RESOLVE_SCHEMA)]
            raw_events = [raw_events[i] for i in ordinary_indices]
            if record_labels is not None:
                record_labels = [record_labels[i] for i in ordinary_indices]
            if not raw_events:
                return result
        default_input = input_path or label
        labels = (
            list(record_labels)
            if record_labels is not None
            else [label] * len(raw_events)
        )
        buckets: Dict[Any, List[Dict[str, Any]]] = {}
        order: List[Any] = []
        for index, raw in enumerate(raw_events):
            record_label = labels[index] if index < len(labels) else label
            if not isinstance(raw, dict):
                result.warnings.append(
                    make_warning(
                        "%s#%d" % (record_label, index),
                        "telemetry",
                        "record is not an object",
                    )
                )
                continue
            run_key = self._run_key(raw)
            bucket_key: Any = (
                ("__local__", record_label)
                if run_key is None
                else ("__run__", run_key)
            )
            if bucket_key not in buckets:
                buckets[bucket_key] = []
                order.append(bucket_key)
            buckets[bucket_key].append(raw)
        if not order:
            result.reasons.append("no_recognizable_events")
            return result
        for bucket_key in order:
            if bucket_key[0] == "__run__":
                run_name = bucket_key[1]
                input_label = default_input
            else:
                run_name = None
                input_label = bucket_key[1]
            run_label = run_name or input_label
            # Duplicate records (same sensor record id or identical payload)
            # are removed before coverage/normalization so files that share a
            # run cannot double-count the same event.
            records = _dedupe_records(buckets[bucket_key])
            telemetry_records = any(
                is_sysmon_event(record) or is_loader_event(record) for record in records
            )
            for record in records:
                if is_sysmon_event(record):
                    result.sources.append("sysmon")
                elif is_loader_event(record):
                    result.sources.append("loader")
            records = _sort_raw_records(records)
            coverage = self._evaluate_coverage(records)
            result.coverage_list.append(coverage)
            if coverage["status"] in ("unknown", "failed"):
                for reason in coverage["reasons"]:
                    result.reasons.append(reason)
                continue
            normalized = self._normalize_records(records)
            before_filter = len(normalized)
            normalized = [event for event in normalized if self._allowed(event)]
            sorted_events = sort_events(normalized)
            timestamp_ok = True
            for event in sorted_events:
                stamp = event.get("timestamp")
                if parse_timestamp(stamp) is None or is_default_epoch(stamp):
                    timestamp_ok = False
                    break
            if not timestamp_ok:
                result.reasons.append("timestamp_missing")
            result.events.extend(sorted_events)
            for event in sorted_events:
                result.sources.append(str(event.get("source") or "generic"))
            if not sorted_events:
                if before_filter > 0:
                    result.groups.append(
                        Group(
                            group_id="%s:allowlisted" % run_label,
                            kind="telemetry",
                            input=input_label,
                            run_id=run_name,
                            source="loader",
                            events=[],
                            evidence=[],
                            timestamp_ok=timestamp_ok,
                        )
                    )
                elif telemetry_records:
                    result.groups.append(
                        Group(
                            group_id="%s:empty" % run_label,
                            kind="telemetry",
                            input=input_label,
                            run_id=run_name,
                            source="sysmon" if coverage["observed_event_classes"] else "loader",
                            events=[],
                            evidence=[],
                            timestamp_ok=timestamp_ok,
                        )
                    )
                else:
                    result.reasons.append("no_recognizable_events")
                continue
            by_source: Dict[str, List[Dict[str, Any]]] = {}
            for event in sorted_events:
                by_source.setdefault(str(event.get("source") or "generic"), []).append(event)
            for source_name in by_source:
                pair_keys, pair_events, pair_evidence = self._group_events(
                    by_source[source_name], run_label, result
                )
                for key in pair_keys:
                    evidence = _dedupe(pair_evidence[key])
                    result.evidence.extend(evidence)
                    source_pid, target_pid = _pids_of(key)
                    result.groups.append(
                        Group(
                            group_id=_group_id(run_label, key),
                            kind="telemetry",
                            input=input_label,
                            run_id=run_name,
                            source_pid=source_pid,
                            target_pid=target_pid,
                            source=source_name,
                            evidence=evidence,
                            events=pair_events[key],
                            timestamp_ok=timestamp_ok,
                        )
                    )
        return result


    def _prior_in_window(
        self, prior_events: Sequence[Dict[str, Any]], region: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        if self.window_seconds is None:
            return list(prior_events)
        region_time = parse_timestamp(region.get("timestamp"))
        if region_time is None:
            return list(prior_events)
        kept: List[Dict[str, Any]] = []
        for event in prior_events:
            stamp = parse_timestamp(event.get("timestamp"))
            if stamp is None:
                kept.append(event)
                continue
            delta = (region_time - stamp).total_seconds()
            if 0.0 <= delta <= float(self.window_seconds):
                kept.append(event)
        return kept

    def _region_key(
        self,
        event: Dict[str, Any],
        region_evidence: Sequence[Dict[str, Any]],
        pair_events: Dict[Any, List[Dict[str, Any]]],
    ) -> Any:
        owner = event.get("owner_pid")
        writer = None
        for item in region_evidence:
            details = item.get("details") if isinstance(item, dict) else None
            if isinstance(details, dict) and isinstance(details.get("writer_pid"), int):
                writer = details["writer_pid"]
        if isinstance(writer, int) and isinstance(owner, int):
            return ("pair", writer, owner)
        if isinstance(owner, int):
            base = event.get("base_address")
            for key, events in pair_events.items():
                if (
                    key[0] == "pair"
                    and key[2] == owner
                    and any(
                        _is_memory_write(item) and item.get("base_address") == base
                        for item in events
                    )
                ):
                    return key
            return ("proc", owner)
        return ("unknown",)


    def _group_events(
        self,
        events: Sequence[Dict[str, Any]],
        label: str,
        result: Analysis,
    ) -> Tuple[List[Any], Dict[Any, List[Dict[str, Any]]], Dict[Any, List[Dict[str, Any]]]]:
        pair_evidence: Dict[Any, List[Dict[str, Any]]] = {}
        pair_events: Dict[Any, List[Dict[str, Any]]] = {}
        order: List[Any] = []
        prior_events: List[Dict[str, Any]] = []

        def ensure(key: Any) -> None:
            if key not in pair_evidence:
                pair_evidence[key] = []
                pair_events[key] = []
                order.append(key)

        for event in events:
            if event.get("event_type") == "memory_region":
                prior = self._prior_in_window(prior_events, event)
                region_evidence: List[Dict[str, Any]] = []
                try:
                    rwx = detect_rwx_region(event)
                    if rwx is not None:
                        region_evidence.append(validate_evidence(rwx))
                except Exception as exc:
                    result.warnings.append(make_warning(label, "rwx", str(exc)))
                try:
                    rx = detect_rx_anomaly(event, prior)
                    if rx is not None:
                        region_evidence.append(validate_evidence(rx))
                except Exception as exc:
                    result.warnings.append(make_warning(label, "rx_anomaly", str(exc)))
                key = self._region_key(event, region_evidence, pair_events)
                ensure(key)
                pair_evidence[key].extend(region_evidence)
                pair_events[key].append(event)
                prior_events.append(event)
                continue
            key = _event_key(event)
            ensure(key)
            pair_events[key].append(event)
            evidence: List[Dict[str, Any]] = []
            try:
                evidence.append(validate_evidence(normalize_api_event(event)))
            except Exception as exc:
                result.warnings.append(make_warning(label, "api_chain", str(exc)))
            try:
                relation = track_relation(event)
                if relation is not None:
                    evidence.append(validate_evidence(relation))
            except Exception as exc:
                result.warnings.append(make_warning(label, "source_target", str(exc)))
            try:
                remote = detect_remote_thread(event)
                if remote is not None:
                    evidence.append(validate_evidence(remote))
            except Exception as exc:
                result.warnings.append(make_warning(label, "remote_thread", str(exc)))
            if event.get("requested_access"):
                try:
                    access = detect_access_event(event)
                    if access is not None:
                        evidence.append(validate_evidence(access))
                except Exception as exc:
                    result.warnings.append(make_warning(label, "access", str(exc)))
            if event.get("event_type") == "process_tampering":
                evidence.append(
                    {
                        "evidence_id": "ev-tampering-%s" % (event.get("target_pid"),),
                        "area": "runtime",
                        "detector": "process_tampering",
                        "details": dict(event),
                        "weight": 3,
                    }
                )
            pair_evidence[key].extend(evidence)
            prior_events.append(event)
        for key in order:
            graph = detect_graph_behavior(
                pair_events[key], window_seconds=self.window_seconds
            )
            if graph is not None:
                try:
                    pair_evidence[key].append(validate_evidence(graph))
                except Exception as exc:
                    result.warnings.append(make_warning(label, "process_graph", str(exc)))
            injection = detect_injection_behavior(
                pair_evidence[key], window_seconds=self.window_seconds
            )
            if injection is not None:
                try:
                    pair_evidence[key].append(validate_evidence(injection))
                except Exception as exc:
                    result.warnings.append(make_warning(label, "injection_behavior", str(exc)))
            pair_evidence[key] = _dedupe(pair_evidence[key])
        return order, pair_events, pair_evidence


    # ------------------------------------------------------------------
    # Final assembly
    # ------------------------------------------------------------------
    def finalize(self, analysis: Analysis) -> Dict[str, Any]:
        scored: List[Tuple[Group, List[Dict[str, Any]], Any, str, int]] = []
        all_evidence: List[Dict[str, Any]] = []
        for group in analysis.groups:
            evidence = _dedupe(list(group.evidence))
            if self.only_layers is not None:
                evidence = [
                    item for item in evidence if item.get("area") in self.only_layers
                ]
            alert, verdict = correlate(
                evidence, allowlist=self.allowlist, threshold=self.threshold
            )
            score = (
                alert["score"]
                if alert
                else sum(int(item.get("weight", 0)) for item in evidence)
            )
            scored.append((group, evidence, alert, verdict, score))
            all_evidence.extend(evidence)
        evaluation = _build_evaluation(analysis, len(scored), self.window_seconds)
        status = evaluation["status"]
        results: List[Dict[str, Any]] = []
        best_score: Optional[int] = None
        top_alert: Optional[Dict[str, Any]] = None
        for group, evidence, alert, verdict, score in scored:
            results.append(
                {
                    "group_id": group.group_id,
                    "kind": group.kind,
                    "run_id": group.run_id,
                    "source": group.source,
                    "source_pid": group.source_pid,
                    "target_pid": group.target_pid,
                    "verdict": verdict,
                    "score": score,
                    "alert": alert,
                    "evidence_ids": [
                        item.get("evidence_id") for item in evidence
                    ],
                    "evidence_count": len(evidence),
                    "timestamp_ok": group.timestamp_ok,
                }
            )
            if alert is not None and (best_score is None or score > best_score):
                best_score = score
                top_alert = alert
        if status == "not_evaluated":
            top_alert = None
            top_verdict = "not_evaluated"
        elif top_alert is not None:
            top_verdict = "alert"
        elif any(item[3] == "suspicious" for item in scored):
            top_verdict = "suspicious"
        elif scored:
            top_verdict = "clean"
        else:
            top_verdict = "not_evaluated"
        document: Dict[str, Any] = {
            "evaluation": evaluation,
            "evidence": all_evidence,
            "warnings": analysis.warnings,
            "alert": top_alert,
            "verdict": top_verdict,
            "stats": {
                "evidence_count": len(all_evidence),
                "warning_count": len(analysis.warnings),
                "event_count": len(analysis.events),
                "group_count": len(results),
                "layers": sorted(
                    {item.get("area") for item in all_evidence if item.get("area")}
                ),
                "status": status,
            },
            "results": results,
        }
        if analysis.features:
            document["features"] = analysis.features
        if analysis.events:
            document["graph"] = build_graph(analysis.events)
        return document


def _dedupe(evidence: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Dict[Any, Dict[str, Any]] = {}
    order: List[Any] = []
    for item in evidence:
        key = item.get("evidence_id")
        if key is None:
            key = (item.get("detector"), item.get("area"), len(seen))
        if key not in seen:
            seen[key] = item
            order.append(key)
    return [seen[key] for key in order]


def _raw_time(raw: Dict[str, Any]) -> Optional[float]:
    """Best-effort epoch seconds for a raw record (loader/sysmon/generic)."""
    if not isinstance(raw, dict):
        return None
    for key in ("utc", "UtcTime", "timestamp", "time", "@timestamp"):
        value = raw.get(key)
        stamp = parse_timestamp(value)
        if stamp is not None:
            return stamp.timestamp()
    system = raw.get("System")
    if isinstance(system, dict):
        created = system.get("TimeCreated")
        if isinstance(created, dict):
            stamp = parse_timestamp(created.get("SystemTime"))
            if stamp is not None:
                return stamp.timestamp()
    data = raw.get("data")
    if isinstance(data, dict):
        stamp = parse_timestamp(data.get("UtcTime"))
        if stamp is not None:
            return stamp.timestamp()
    return None


def _sort_raw_records(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort raw records by their timestamp before loader context is applied.

    A reversed input file must produce the same context for every record as
    the timestamp order, so the loader's source_target context is carried
    from the earliest record regardless of line order.
    """
    keyed = []
    for index, record in enumerate(records):
        moment = _raw_time(record)
        if moment is None:
            keyed.append((1, 0.0, index, record))
        else:
            keyed.append((0, moment, index, record))
    keyed.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in keyed]


def _is_event_like(item: Any) -> bool:
    """True for records that belong to the telemetry pipeline.

    Covers loader records, Sysmon collector records (``event_id`` + ``data``),
    Sysmon event-shaped records (``EventID``) and GUIDE-shaped events.
    """
    if not isinstance(item, dict):
        return False
    return (
        item.get('schema') == RESOLVE_SCHEMA
        or "api" in item
        or "EventID" in item
        or "Event" in item
        or "event_id" in item
        or is_sysmon_event(item)
        or is_loader_event(item)
    )


def _valid_record_id(value: Any) -> Optional[str]:
    """Return a non-empty sensor record id, or None when absent/invalid."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, dict):
        value = value.get("#text")
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in ("none", "null", "0"):
        return None
    return text


def _record_identity(raw: Dict[str, Any]) -> Any:
    """Stable identity for duplicate-record detection.

    The sensor key is only used when a real record id is present: events of
    the same class without record ids (``EventID`` only) must not collapse
    into one key with ``None``; those fall back to canonical JSON content.
    """
    if not isinstance(raw, dict):
        return ("raw", id(raw))
    provider = raw.get("provider")
    if "record_id" in raw:
        record_id = _valid_record_id(raw.get("record_id"))
        if record_id is not None:
            return (
                "sensor",
                provider,
                raw.get("event_id", raw.get("EventID")),
                record_id,
            )
    system = raw.get("System")
    if isinstance(system, dict):
        record_id = _valid_record_id(system.get("EventRecordID"))
        if record_id is not None:
            return ("sensor", provider, system.get("EventID"), record_id)
    record_id = _valid_record_id(raw.get("EventRecordID"))
    if record_id is not None:
        return (
            "sensor",
            raw.get("EventID", raw.get("event_id")),
            record_id,
        )
    try:
        return ("json", json.dumps(raw, sort_keys=True, separators=(",", ":")))
    except (TypeError, ValueError):
        return ("repr", repr(sorted(raw.items(), key=lambda pair: str(pair[0]))))


def _dedupe_records(
    records: Sequence[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    seen: Dict[Any, bool] = {}
    unique: List[Dict[str, Any]] = []
    for record in records:
        key = _record_identity(record)
        if key in seen:
            continue
        seen[key] = True
        unique.append(record)
    return unique


def _event_key(event: Dict[str, Any]) -> Any:
    source = event.get("source_pid")
    target = event.get("target_pid")
    if isinstance(source, int) and not isinstance(source, bool) and source >= 0:
        if isinstance(target, int) and not isinstance(target, bool) and target >= 0:
            if source != target:
                return ("pair", source, target)
            return ("proc", source)
    return ("unknown",)


def _pids_of(key: Any) -> Tuple[Optional[int], Optional[int]]:
    if key[0] == "pair":
        return key[1], key[2]
    if key[0] == "proc":
        return key[1], key[1]
    return None, None


def _group_id(run_label: str, key: Any) -> str:
    if key[0] == "pair":
        return "%s:%d->%d" % (run_label, key[1], key[2])
    if key[0] == "proc":
        return "%s:proc-%d" % (run_label, key[1])
    return "%s:unknown" % run_label


def _is_memory_write(event: Dict[str, Any]) -> bool:
    operation = event.get("operation")
    if not isinstance(operation, str):
        return False
    upper = operation.upper().replace(" ", "_").replace("-", "_")
    return "WRITE" in upper or "ALLOC" in upper


_COVERAGE_RANK = {"ok": 0, "not_applicable": 0, "unknown": 1, "failed": 2}


def _merge_coverage(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not items:
        return {
            "status": "not_applicable",
            "required_event_classes": [],
            "observed_event_classes": [],
            "sensor_status": "unknown",
            "metadata": False,
        }
    observed: List[int] = []
    required: List[int] = []
    status = "ok"
    for item in items:
        observed.extend(item.get("observed_event_classes", []))
        required.extend(item.get("required_event_classes", []))
        candidate = str(item.get("status", "ok"))
        if _COVERAGE_RANK.get(candidate, 0) > _COVERAGE_RANK.get(status, 0):
            status = candidate
    sensor_statuses = sorted(
        {str(item.get("sensor_status", "unknown")) for item in items}
    )
    return {
        "status": status,
        "required_event_classes": sorted(set(required)),
        "observed_event_classes": sorted(set(observed)),
        "sensor_status": (
            sensor_statuses[0] if len(sensor_statuses) == 1 else sensor_statuses
        ),
        "metadata": any(item.get("metadata") for item in items),
    }


def _build_evaluation(
    analysis: Analysis, group_count: int, window_seconds: Optional[float]
) -> Dict[str, Any]:
    reasons = sorted(set(analysis.reasons))
    if group_count:
        status = "partial" if reasons else "evaluated"
    else:
        status = "not_evaluated"
        if not reasons:
            reasons = ["no_evaluable_input"]
    return {
        "version": EVALUATION_VERSION,
        "status": status,
        "reasons": reasons,
        "records_read": analysis.records_read,
        "records_parsed": analysis.records_parsed,
        "parse_errors": analysis.parse_errors,
        "event_count": len(analysis.events),
        "group_count": group_count,
        "sources": sorted({str(source) for source in analysis.sources if source}),
        "window_seconds": window_seconds,
        "coverage": _merge_coverage(analysis.coverage_list),
        "inputs": analysis.inputs,
    }


def analyze_path(
    path: str,
    allowlist: Optional[Iterable[str]] = None,
    threshold: Optional[int] = None,
    force_format: str = "auto",
    only_layers: Optional[Iterable[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    window_seconds: Optional[float] = DEFAULT_WINDOW_SECONDS,
) -> Dict[str, Any]:
    engine = Engine(
        allowlist=allowlist,
        threshold=threshold,
        only_layers=only_layers,
        metadata=metadata,
        window_seconds=window_seconds,
    )
    analysis = engine.analyze_path(path, force_format=force_format)
    return engine.finalize(analysis)
