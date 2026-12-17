#!/usr/bin/env python3
"""Compare two directories of per-run detector outputs (step 1 vs step 2).

Usage:
    python tools/compare_runs.py --before reports/step1-runs \
        --after reports/step2-runs --out reports/step2-diff.md
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, Dict, List


def summarize(document: Dict[str, Any]) -> Dict[str, Any]:
    alert = document.get("alert")
    evaluation = document.get("evaluation") if isinstance(document.get("evaluation"), dict) else {}
    evidence = document.get("evidence", [])
    results = document.get("results")
    if isinstance(alert, dict):
        score = alert.get("score")
    elif isinstance(results, list) and results:
        score = max(int(item.get("score") or 0) for item in results)
    else:
        score = sum(
            int(item.get("weight", 0)) for item in evidence if isinstance(item, dict)
        )
    return {
        "verdict": document.get("verdict", "unknown"),
        "score": score,
        "alert": alert is not None,
        "status": evaluation.get("status", "n/a"),
        "reasons": ", ".join(evaluation.get("reasons", [])),
        "groups": len(results) if isinstance(results, list) else None,
        "evidence_ids": sorted(
            str(item.get("evidence_id")) for item in evidence if isinstance(item, dict)
        ),
    }


def main(argv: List[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True)
    parser.add_argument("--after", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    before_files = {
        name[:-5] for name in os.listdir(args.before) if name.endswith(".json")
    }
    after_files = {
        name[:-5] for name in os.listdir(args.after) if name.endswith(".json")
    }
    run_ids = sorted(before_files | after_files)

    lines = [
        "# Detector output comparison (step 1 -> step 2)",
        "",
        "| Run | Verdict before | Verdict after | Score before | Score after | Status after | Groups | Reasons | Change |",
        "|---|---|---|---:|---:|---|---:|---|---|",
    ]
    changed = 0
    for run_id in run_ids:
        before = after = None
        if run_id in before_files:
            with open(os.path.join(args.before, run_id + ".json"), encoding="utf-8") as handle:
                before = summarize(json.load(handle))
        if run_id in after_files:
            with open(os.path.join(args.after, run_id + ".json"), encoding="utf-8") as handle:
                after = summarize(json.load(handle))
        notes = []
        if before is None or after is None:
            notes.append("missing on one side")
        else:
            if before["verdict"] != after["verdict"]:
                notes.append("verdict changed")
            if before["score"] != after["score"]:
                notes.append("score changed")
            if before["evidence_ids"] != after["evidence_ids"]:
                notes.append("evidence changed")
            if not notes:
                notes.append("unchanged")
            if notes != ["unchanged"]:
                changed += 1
        lines.append(
            "| %s | %s | %s | %s | %s | %s | %s | %s | %s |"
            % (
                run_id,
                before["verdict"] if before else "-",
                after["verdict"] if after else "-",
                before["score"] if before else "-",
                after["score"] if after else "-",
                after["status"] if after else "-",
                after["groups"] if after and after["groups"] is not None else "-",
                (after["reasons"] if after else "") or "",
                "; ".join(notes),
            )
        )
    lines += [
        "",
        "Runs compared: %d; changed: %d." % (len(run_ids), changed),
        "",
    ]
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))
    print("compared %d runs, %d changed -> %s" % (len(run_ids), changed, args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(__import__("sys").argv[1:]))
