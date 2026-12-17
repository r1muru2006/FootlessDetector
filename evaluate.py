#!/usr/bin/env python3
"""Evaluate the detector against a labelled scenario manifest.

Step-2 scoring flow (PIPELINE.md 2.5):

* ``run_row()`` reads the detector ``evaluation`` object: missing files,
  unparseable inputs, unverified coverage and ``partial`` runs are excluded
  from the metric denominators with an explicit reason;
* metrics use F1 = 2TP / (2TP + FP + FN) and ``None`` for a zero
  denominator (no fake zeros);
* the report records threshold, correlation window, detector commit and
  manifest hash, and groups results by format, source and topic when the
  manifest provides them.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from detection.engine import DEFAULT_WINDOW_SECONDS, analyze_path
from detection.scoring import ALERT_THRESHOLD
from main import load_allowlist, load_metadata

ROOT = os.path.dirname(os.path.abspath(__file__))
POSITIVE_LABELS = {"malicious", "positive", "injection_attempt", "poc"}
NEGATIVE_LABELS = {"benign", "negative", "clean"}


def load_manifest(path: str) -> List[Dict[str, str]]:
    with open(path, "r", encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    seen = set()
    for row in rows:
        run_id = (row.get("run_id") or "").strip()
        if run_id and run_id in seen:
            raise ValueError("duplicate run_id in manifest: %s" % run_id)
        if run_id:
            seen.add(run_id)
    return rows


def percentile(values: List[float], fraction: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(math.ceil(fraction * len(ordered))) - 1))
    return ordered[index]


def _ratio(numerator: int, denominator: int) -> Optional[float]:
    if denominator == 0:
        return None
    return numerator / denominator


def detector_version() -> Dict[str, Any]:
    """Record the detector commit and working-tree state for the report."""
    info: Dict[str, Any] = {"commit": "unknown", "working_tree": "unknown"}
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT, capture_output=True, text=True, timeout=5,
        )
        if commit.returncode == 0:
            info["commit"] = commit.stdout.strip() or "unknown"
        status = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=ROOT, capture_output=True, text=True, timeout=5,
        )
        if status.returncode == 0:
            info["working_tree"] = "dirty" if status.stdout.strip() else "clean"
    except (OSError, subprocess.SubprocessError):
        pass
    return info


def manifest_digest(path: str) -> str:
    try:
        return hashlib.sha256(open(path, "rb").read()).hexdigest()
    except OSError:
        return "unknown"


def compute_metrics(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = fp = tn = fn = 0
    for item in results:
        if item.get("excluded"):
            continue
        predicted = bool(item["predicted_alert"])
        positive = item["label_positive"]
        if positive and predicted:
            tp += 1
        elif positive and not predicted:
            fn += 1
        elif not positive and predicted:
            fp += 1
        else:
            tn += 1
    evaluated = tp + fp + tn + fn
    total = len(results)
    latencies = [
        item["latency_ms"]
        for item in results
        if not item.get("excluded") and item.get("latency_ms") is not None
    ]
    excluded_by_reason: Dict[str, int] = {}
    for item in results:
        if item.get("excluded"):
            reason = str(item.get("exclusion_reason") or "not_evaluated")
            excluded_by_reason[reason] = excluded_by_reason.get(reason, 0) + 1
    return {
        "total": total,
        "evaluated": evaluated,
        "excluded": total - evaluated,
        "evaluated_fraction": _ratio(evaluated, total),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn),
        "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "fpr": _ratio(fp, fp + tn),
        "accuracy": _ratio(tp + tn, evaluated),
        "excluded_by_reason": excluded_by_reason,
        "latency_ms_p50": percentile(latencies, 0.50),
        "latency_ms_p95": percentile(latencies, 0.95),
        "latency_ms_max": max(latencies) if latencies else None,
    }


def run_row(
    row: Dict[str, str],
    allowlist: List[str],
    threshold: Optional[int],
    layers: Optional[List[str]] = None,
    window_seconds: Optional[float] = DEFAULT_WINDOW_SECONDS,
    include_partial: bool = False,
) -> Dict[str, Any]:
    scenario_id = row.get("scenario_id", "")
    label = (row.get("label") or "").strip().lower()
    path = row.get("path", "")
    full_path = path if os.path.isabs(path) else os.path.join(ROOT, path)
    result: Dict[str, Any] = {
        "scenario_id": scenario_id,
        "run_id": (row.get("run_id") or "").strip(),
        "source_kind": row.get("source_kind", ""),
        "topic": row.get("topic", ""),
        "label": label,
        "format": row.get("format", "auto"),
        "path": path,
        "technique": row.get("technique", ""),
        "expected_marker": row.get("expected_marker", ""),
        "controlled_change": row.get("controlled_change", ""),
    }
    if label not in POSITIVE_LABELS | NEGATIVE_LABELS:
        result.update(
            {
                "excluded": True,
                "exclusion_reason": "unsupported label %r" % label,
                "label_positive": False,
                "predicted_alert": False,
                "observed_verdict": "not_evaluated",
                "verdict": "not_evaluated",
                "evaluation_status": "not_evaluated",
                "reasons": ["unsupported_label"],
                "score": None,
            }
        )
        return result
    if not os.path.exists(full_path):
        result.update(
            {
                "excluded": True,
                "exclusion_reason": "missing file",
                "label_positive": label in POSITIVE_LABELS,
                "predicted_alert": False,
                "observed_verdict": "not_evaluated",
                "verdict": "not_evaluated",
                "evaluation_status": "not_evaluated",
                "reasons": ["missing_file"],
                "score": None,
            }
        )
        return result
    metadata_path = str(row.get("metadata") or row.get("metadata_path") or "").strip()
    metadata = None
    if metadata_path:
        full_meta = (
            metadata_path
            if os.path.isabs(metadata_path)
            else os.path.join(ROOT, metadata_path)
        )
        if not os.path.exists(full_meta):
            result.update(
                {
                    "excluded": True,
                    "exclusion_reason": "missing metadata file",
                    "label_positive": label in POSITIVE_LABELS,
                    "predicted_alert": False,
                    "observed_verdict": "not_evaluated",
                    "verdict": "not_evaluated",
                    "evaluation_status": "not_evaluated",
                    "reasons": ["missing_metadata_file"],
                    "metadata": metadata_path,
                    "score": None,
                }
            )
            return result
        try:
            metadata = load_metadata(full_meta)
        except (OSError, ValueError):
            metadata = None
            result.update(
                {
                    "excluded": True,
                    "exclusion_reason": "invalid metadata file",
                    "label_positive": label in POSITIVE_LABELS,
                    "predicted_alert": False,
                    "observed_verdict": "not_evaluated",
                    "verdict": "not_evaluated",
                    "evaluation_status": "not_evaluated",
                    "reasons": ["invalid_metadata_file"],
                    "metadata": metadata_path,
                    "score": None,
                }
            )
            return result
    result["metadata"] = metadata_path
    start = time.perf_counter()
    document = analyze_path(
        full_path,
        allowlist=allowlist,
        threshold=threshold,
        force_format=row.get("format", "auto"),
        only_layers=layers,
        metadata=metadata,
        window_seconds=window_seconds,
    )
    latency_ms = (time.perf_counter() - start) * 1000.0
    alert = document.get("alert")
    evidence = document.get("evidence", [])
    groups = document.get("results")
    if not isinstance(groups, list):
        groups = []
    evaluation = document.get("evaluation")
    if not isinstance(evaluation, dict):
        evaluation = {}
    status = str(evaluation.get("status", "evaluated"))
    reasons = [item for item in evaluation.get("reasons", []) if isinstance(item, str)]
    verdict = document.get("verdict", "clean")
    run_ids = sorted(
        {str(item.get("run_id")) for item in groups if item.get("run_id")}
    )
    pe_groups = [item for item in groups if item.get("kind") == "pe"]
    unit_error = ""
    declared_run = result["run_id"]
    if declared_run and metadata and metadata.get("run_id") != declared_run:
        unit_error = "manifest_metadata_run_id_mismatch"
    elif declared_run and run_ids and run_ids != [declared_run]:
        unit_error = "manifest_telemetry_run_id_mismatch"
    elif len(run_ids) > 1:
        unit_error = (
            "multiple runs in one input (%s); use one manifest row per run_id "
            "or the per-run results table" % ", ".join(run_ids)
        )
    elif len(pe_groups) > 1:
        unit_error = (
            "multiple PE inputs in one path (%d); use one manifest row per file"
            % len(pe_groups)
        )
    if not declared_run and len(run_ids) == 1:
        result["run_id"] = run_ids[0]
    excluded = False
    exclusion_reason = ""
    if status == "not_evaluated" or verdict == "not_evaluated":
        excluded = True
        exclusion_reason = "; ".join(reasons) or "no_evaluable_input"
    elif unit_error:
        excluded = True
        exclusion_reason = unit_error
    elif status == "partial" and not include_partial:
        excluded = True
        exclusion_reason = "partial: " + ("; ".join(reasons) or "incomplete data")
    observed = "alert" if alert is not None else "no_alert"
    if excluded and status == "not_evaluated":
        observed = "not_evaluated"
    if alert is not None:
        score = alert.get("score")
    elif groups:
        score = max(int(item.get("score") or 0) for item in groups)
    else:
        score = sum(int(item.get("weight", 0)) for item in evidence)
    result.update(
        {
            "excluded": excluded,
            "exclusion_reason": exclusion_reason,
            "label_positive": label in POSITIVE_LABELS,
            "predicted_alert": alert is not None,
            "observed_verdict": observed,
            "verdict": verdict,
            "evaluation_status": status,
            "reasons": reasons,
            "score": score,
            "run_ids": run_ids,
            "evidence_count": len(evidence),
            "detectors": sorted(
                {item.get("detector") for item in evidence if item.get("detector")}
            ),
            "layers": sorted(
                {item.get("area") for item in evidence if item.get("area")}
            ),
            "sources": sorted(
                {str(source) for source in evaluation.get("sources", []) if source}
            ),
            "group_count": len(groups),
            "warnings": len(document.get("warnings", [])),
            "latency_ms": round(latency_ms, 3),
            "evidence_ids": [item.get("evidence_id") for item in evidence],
        }
    )
    return result


def group_metrics(results: List[Dict[str, Any]], key: str) -> Dict[str, Any]:
    """Aggregate metrics by one result field (format / topic / source)."""
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for item in results:
        if key == "source":
            keys = item.get("sources") or ["unknown"]
        else:
            value = str(item.get(key) or "").strip()
            keys = [value or "unknown"]
        for name in keys:
            groups.setdefault(name, []).append(item)
    return {name: compute_metrics(items) for name, items in sorted(groups.items())}


def _fmt(value: Optional[float]) -> str:
    return "n/a" if value is None else "%.4f" % value


def _group_section(lines: List[str], title: str, groups: Dict[str, Any]) -> None:
    lines += [
        "", title, "",
        "| Group | TP | FP | TN | FN | Evaluated | Excluded | Precision | Recall | F1 | FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, item in groups.items():
        lines.append(
            "| %s | %d | %d | %d | %d | %d | %d | %s | %s | %s | %s |"
            % (
                name,
                item["tp"], item["fp"], item["tn"], item["fn"],
                item["evaluated"], item["excluded"],
                _fmt(item["precision"]), _fmt(item["recall"]),
                _fmt(item["f1"]), _fmt(item["fpr"]),
            )
        )


def render_markdown(document: Dict[str, Any]) -> str:
    metrics = document["metrics"]
    lines = [
        "# Detector evaluation",
        "",
        "Generated: %s UTC" % document["generated_utc"],
        "Manifest: `%s` (sha256 `%s`)" % (
            document["manifest"], document["manifest_sha256"],
        ),
        "Detector commit: `%s` (working tree: %s)" % (
            document["detector_commit"], document["detector_working_tree"],
        ),
        "Alert threshold: %s - correlation window: %s s - include partial: %s"
        % (
            document["threshold"],
            document["window_seconds"],
            document["include_partial"],
        ),
        "",
        "## Confusion matrix",
        "",
        "| TP | FP | TN | FN | Evaluated | Excluded | Total |",
        "|---:|---:|---:|---:|---:|---:|---:|",
        "| %d | %d | %d | %d | %d | %d | %d |"
        % (
            metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"],
            metrics["evaluated"], metrics["excluded"], metrics["total"],
        ),
        "",
        "## Metrics",
        "",
        "| Metric | Value |",
        "|---|---:|",
    ]
    for key in (
        "evaluated_fraction", "precision", "recall", "f1", "fpr", "accuracy",
        "latency_ms_p50", "latency_ms_p95", "latency_ms_max",
    ):
        value = metrics.get(key)
        if value is None:
            text = "n/a"
        elif key.startswith("latency"):
            text = "%.3f ms" % value
        else:
            text = "%.4f" % value
        lines.append("| %s | %s |" % (key, text))
    if metrics.get("excluded_by_reason"):
        lines += ["", "## Exclusion reasons", "",
                  "| Reason | Count |", "|---|---:|"]
        for reason, count in sorted(metrics["excluded_by_reason"].items()):
            lines.append("| %s | %d |" % (reason, count))
    _group_section(lines, "## By format", document.get("by_format", {}))
    _group_section(lines, "## By source", document.get("by_source", {}))
    if document.get("by_topic"):
        _group_section(lines, "## By topic", document["by_topic"])
    lines += [
        "",
        "## Per scenario",
        "",
        "| Scenario | Label | Format | Status | Alert | Verdict | Score | Evidence | Latency | Exclusion |",
        "|---|---|---|---|---:|---|---:|---:|---:|---|",
    ]
    for item in document["scenarios"]:
        lines.append(
            "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |"
            % (
                item["scenario_id"],
                item["label"],
                item["format"],
                item.get("evaluation_status", "n/a"),
                "yes" if item.get("predicted_alert") else "no",
                item["verdict"],
                item.get("score") if item.get("score") is not None else "-",
                item.get("evidence_count", "-"),
                ("%.3f ms" % item["latency_ms"]) if item.get("latency_ms") is not None else "-",
                item.get("exclusion_reason", "") or "",
            )
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", default=os.path.join(ROOT, "datasets", "manifest.csv"))
    parser.add_argument("--threshold", type=int, default=ALERT_THRESHOLD)
    parser.add_argument("--allowlist", default=None)
    parser.add_argument("--layers", default=None)
    parser.add_argument("--window-seconds", type=float, default=DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--include-partial", action="store_true")
    parser.add_argument("--out", default=os.path.join(ROOT, "reports", "evaluation.json"))
    parser.add_argument("--markdown", default=os.path.join(ROOT, "reports", "evaluation.md"))
    args = parser.parse_args(argv)
    allowlist = load_allowlist(args.allowlist)
    layers = (
        [name.strip() for name in args.layers.split(",") if name.strip()]
        if args.layers
        else None
    )
    try:
        rows = load_manifest(args.manifest)
    except ValueError as exc:
        parser.error(str(exc))
    results = [
        run_row(
            row,
            allowlist,
            args.threshold,
            layers,
            args.window_seconds,
            args.include_partial,
        )
        for row in rows
    ]
    version = detector_version()
    has_topic = any(str(row.get("topic") or "").strip() for row in rows)
    document = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "manifest": os.path.relpath(args.manifest, ROOT),
        "manifest_sha256": manifest_digest(args.manifest),
        "detector_commit": version["commit"],
        "detector_working_tree": version["working_tree"],
        "threshold": args.threshold,
        "window_seconds": args.window_seconds,
        "layers": args.layers,
        "include_partial": bool(args.include_partial),
        "metrics": compute_metrics(results),
        "by_format": group_metrics(results, "format"),
        "by_source": group_metrics(results, "source"),
        "by_source_kind": group_metrics(results, "source_kind"),
        "by_topic": group_metrics(results, "topic") if has_topic else {},
        "scenarios": results,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2)
        handle.write("\n")
    with open(args.markdown, "w", encoding="utf-8") as handle:
        handle.write(render_markdown(document))
    metrics = document["metrics"]
    print(
        "evaluated=%d excluded=%d total=%d tp=%d fp=%d tn=%d fn=%d "
        "precision=%s recall=%s f1=%s fpr=%s"
        % (
            metrics["evaluated"], metrics["excluded"], metrics["total"],
            metrics["tp"], metrics["fp"], metrics["tn"], metrics["fn"],
            _fmt(metrics["precision"]), _fmt(metrics["recall"]),
            _fmt(metrics["f1"]), _fmt(metrics["fpr"]),
        )
    )
    if metrics["evaluated"] == 0:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
