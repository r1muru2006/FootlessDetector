"""Step-2 regression tests (PIPELINE.md 2.1-2.5, 2.10).

Covers the parser/BOM fixes, coverage metadata, per-run_id / per-pair
isolation, correlation window and the evaluator denominator rules.  The
scenario fixtures come from datasets/ (generated deterministically).
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import evaluate
import main as cli
from detection.engine import analyze_path

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TELEMETRY = os.path.join(REPO, "datasets", "telemetry")
INVALID = os.path.join(TELEMETRY, "invalid")
REGRESSION = os.path.join(REPO, "datasets", "regression")
PE = os.path.join(REPO, "datasets", "pe")

FULL_SYSMON_METADATA = {
    "run_id": "D09-B01-vm-test",
    "source_kind": "vm_capture",
    "sensor": {
        "name": "Sysmon",
        "version": "15.x-test",
        "channel": "Microsoft-Windows-Sysmon/Operational",
        "status": "collected",
        "event_classes_configured": [1, 5, 7, 8, 10],
    },
    "window": {
        "start_utc": "2026-11-13T01:00:00Z",
        "end_utc": "2026-11-13T01:05:00Z",
    },
}


def path_in(root, name):
    return os.path.join(root, name)


def detectors_of(document):
    return {item["detector"] for item in document.get("evidence", [])}


class TestParserAndBom(unittest.TestCase):
    def test_empty_input_is_not_evaluated(self):
        document = analyze_path(path_in(INVALID, "C01_empty.jsonl"))
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertIsNone(document["alert"])
        self.assertEqual(document["evaluation"]["status"], "not_evaluated")
        self.assertIn("empty_input", document["evaluation"]["reasons"])
        self.assertEqual(document["evaluation"]["records_read"], 0)

    def test_corrupt_jsonl_is_not_evaluated_with_warnings(self):
        document = analyze_path(path_in(INVALID, "C02_corrupt.jsonl"))
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertIsNone(document["alert"])
        evaluation = document["evaluation"]
        self.assertEqual(evaluation["status"], "not_evaluated")
        self.assertIn("parse_error_all_records", evaluation["reasons"])
        self.assertEqual(evaluation["records_read"], 3)
        self.assertEqual(evaluation["records_parsed"], 0)
        self.assertEqual(evaluation["parse_errors"], 3)
        self.assertEqual(len(document["warnings"]), 3)

    def test_utf8_bom_is_read_like_plain_utf8(self):
        source = path_in(TELEMETRY, "P02_nt.jsonl")
        with tempfile.TemporaryDirectory() as directory:
            bom_path = os.path.join(directory, "bom.jsonl")
            with open(source, "rb") as handle:
                data = handle.read()
            with open(bom_path, "wb") as handle:
                handle.write(b"\xef\xbb\xbf" + data)
            plain = analyze_path(source)
            bom = analyze_path(bom_path)
        self.assertEqual(plain["verdict"], bom["verdict"])
        self.assertEqual(plain["evaluation"]["event_count"],
                         bom["evaluation"]["event_count"])
        self.assertEqual(bom["evaluation"]["records_parsed"], 5)
        self.assertEqual(bom["evaluation"]["parse_errors"], 0)

    def test_partial_jsonl_keeps_valid_evidence_and_marks_partial(self):
        source = path_in(TELEMETRY, "P02_nt.jsonl")
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "partial.jsonl")
            with open(source, "r", encoding="utf-8") as handle:
                lines = [line for line in handle if line.strip()]
            with open(path, "w", encoding="utf-8") as handle:
                handle.writelines(lines[:4])
                handle.write("{broken line\n")
            document = analyze_path(path)
        self.assertEqual(document["evaluation"]["status"], "partial")
        self.assertIn("parse_error_partial", document["evaluation"]["reasons"])
        self.assertEqual(document["evaluation"]["parse_errors"], 1)
        self.assertTrue(document["evidence"])
        self.assertEqual(document["verdict"], "alert")

    def test_decode_error_is_not_evaluated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bad_utf8.jsonl")
            with open(path, "wb") as handle:
                handle.write(b"\xff\xfe{\xff}")
            document = analyze_path(path)
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertIn("decode_error", document["evaluation"]["reasons"])
        self.assertTrue(document["warnings"])

    def test_invalid_pe_is_not_evaluated(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "fake.exe")
            with open(path, "wb") as handle:
                handle.write(b"MZ" + b"\x00" * 64)
            document = analyze_path(path)
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertIn("pe_parse_error", document["evaluation"]["reasons"])
        self.assertTrue(document["warnings"])

    def test_benign_pe_without_evidence_is_evaluated_clean(self):
        benign = path_in(PE, "benign_app.exe")
        if not os.path.exists(benign):
            self.skipTest("lab PE samples not built")
        document = analyze_path(benign)
        self.assertEqual(document["evaluation"]["status"], "evaluated")
        self.assertEqual(document["verdict"], "clean")
        self.assertIsNone(document["alert"])
        self.assertEqual(document["results"][0]["kind"], "pe")


class TestCoverageMetadata(unittest.TestCase):
    def test_c03_without_metadata_is_coverage_unknown(self):
        document = analyze_path(path_in(INVALID, "C03_missing_coverage.jsonl"))
        self.assertEqual(document["verdict"], "not_evaluated")
        evaluation = document["evaluation"]
        self.assertEqual(evaluation["status"], "not_evaluated")
        self.assertIn("coverage_unknown", evaluation["reasons"])
        coverage = evaluation["coverage"]
        self.assertEqual(coverage["status"], "unknown")
        self.assertEqual(coverage["sensor_status"], "unknown")
        self.assertEqual(coverage["required_event_classes"], [8, 10])
        self.assertEqual(coverage["observed_event_classes"], [1])

    def test_sensor_collection_failure_is_not_evaluated(self):
        metadata = json.loads(json.dumps(FULL_SYSMON_METADATA))
        metadata["sensor"]["status"] = "failed"
        document = analyze_path(
            path_in(INVALID, "C03_missing_coverage.jsonl"), metadata=metadata
        )
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertIn(
            "sensor_collection_failed", document["evaluation"]["reasons"]
        )

    def test_required_event_class_unavailable_is_not_evaluated(self):
        metadata = json.loads(json.dumps(FULL_SYSMON_METADATA))
        metadata["sensor"]["event_classes_configured"] = [1, 7]
        document = analyze_path(
            path_in(INVALID, "C03_missing_coverage.jsonl"), metadata=metadata
        )
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertIn(
            "required_event_class_unavailable",
            document["evaluation"]["reasons"],
        )

    def test_verified_benign_capture_without_injection_events_is_evaluated(self):
        """Full coverage + no EID 8/10 event is a valid true negative."""
        document = analyze_path(
            path_in(INVALID, "C03_missing_coverage.jsonl"),
            metadata=json.loads(json.dumps(FULL_SYSMON_METADATA)),
        )
        self.assertEqual(document["evaluation"]["status"], "evaluated")
        self.assertEqual(document["verdict"], "clean")
        self.assertIsNone(document["alert"])
        self.assertEqual(document["evaluation"]["sources"], ["sysmon"])
        self.assertEqual(document["results"][0]["run_id"], "D09-B01-vm-test")

    def test_metadata_run_id_groups_sysmon_events(self):
        document = analyze_path(
            path_in(TELEMETRY, "P08_sysmon_mixed.jsonl"),
            metadata=json.loads(json.dumps(FULL_SYSMON_METADATA)),
        )
        self.assertEqual(document["verdict"], "alert")
        run_ids = {item["run_id"] for item in document["results"]}
        self.assertEqual(run_ids, {"D09-B01-vm-test"})


class TestIsolationAndCorrelation(unittest.TestCase):
    def test_c04_merged_file_does_not_alert(self):
        document = analyze_path(
            path_in(REGRESSION, "B08_benign_trio_shared_scan.jsonl")
        )
        self.assertIsNone(document["alert"])
        self.assertNotEqual(document["verdict"], "alert")
        self.assertEqual(len(document["results"]), 3)
        for result in document["results"]:
            self.assertIsNone(result["alert"])
        run_ids = {item["run_id"] for item in document["results"]}
        self.assertEqual(
            run_ids, {"B03_benign_app", "B05_jit_rwx", "B06_weak_query"}
        )

    def test_c04_directory_scan_matches_merged_file(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in (
                "B03_benign_app.jsonl",
                "B05_jit_rwx.jsonl",
                "B06_weak_query.jsonl",
            ):
                shutil.copy2(path_in(TELEMETRY, name), directory)
            document = analyze_path(directory)
        self.assertIsNone(document["alert"])
        self.assertEqual(len(document["results"]), 3)
        for result in document["results"]:
            self.assertIsNone(result["alert"])

    def test_d09_b03_keeps_two_pairs_separate(self):
        document = analyze_path(path_in(TELEMETRY, "B07_disjoint_pairs.jsonl"))
        self.assertIsNone(document["alert"])
        pairs = {
            (item["source_pid"], item["target_pid"])
            for item in document["results"]
        }
        self.assertEqual(pairs, {(6310, 6311), (6320, 6321)})
        for result in document["results"]:
            self.assertIsNone(result["alert"])
            self.assertEqual(result["verdict"], "clean")

    def test_pid_reuse_across_runs_does_not_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "two_runs.jsonl")
            records = [
                {
                    "utc": "2026-11-13T01:00:00.000Z", "tick_ms": 1,
                    "run_id": "runA", "scenario_id": "runA",
                    "pid": 4210, "tid": 4211, "event": "process_open",
                    "operation": "open_process", "api": "NtOpenProcess",
                    "source_pid": 4210, "target_pid": 3312,
                    "requested_access": ["PROCESS_QUERY_INFORMATION"],
                },
                {
                    "utc": "2026-11-13T01:00:01.000Z", "tick_ms": 10,
                    "run_id": "runB", "scenario_id": "runB",
                    "pid": 4210, "tid": 4211, "event": "memory_allocate",
                    "operation": "allocate_memory", "base_address": "0x1f0000",
                    "memory_protection": "RW", "source_pid": 4210,
                    "target_pid": 3312,
                },
                {
                    "utc": "2026-11-13T01:00:01.100Z", "tick_ms": 11,
                    "run_id": "runB", "scenario_id": "runB",
                    "pid": 4210, "tid": 4211, "event": "memory_write",
                    "operation": "write_memory", "base_address": "0x1f0000",
                    "source_pid": 4210, "target_pid": 3312,
                },
            ]
            with open(path, "w", encoding="utf-8") as handle:
                for record in records:
                    handle.write(json.dumps(record) + "\n")
            document = analyze_path(path)
        self.assertIsNone(document["alert"])
        self.assertNotIn("injection_behavior", detectors_of(document))
        self.assertEqual(len(document["results"]), 2)
        self.assertEqual(
            {item["run_id"] for item in document["results"]}, {"runA", "runB"}
        )

    def test_cross_pair_chain_is_not_stitched(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "cross.jsonl")
            records = [
                {"utc": "2026-11-13T01:00:00.000Z", "run_id": "X",
                 "tick_ms": 1, "event": "process_open", "pid": 100, "tid": 1,
                 "source_pid": 100, "target_pid": 200,
                 "operation": "open_process", "api": "OpenProcess",
                 "requested_access": ["PROCESS_QUERY_INFORMATION"]},
                {"utc": "2026-11-13T01:00:00.100Z", "run_id": "X",
                 "tick_ms": 2, "event": "memory_allocate", "pid": 100, "tid": 1,
                 "source_pid": 100, "target_pid": 300,
                 "operation": "allocate_memory", "base_address": "0x1000",
                 "memory_protection": "RW"},
                {"utc": "2026-11-13T01:00:00.200Z", "run_id": "X",
                 "tick_ms": 3, "event": "memory_protect", "pid": 100, "tid": 1,
                 "source_pid": 100, "target_pid": 300,
                 "operation": "protect_memory", "base_address": "0x1000",
                 "memory_protection": "RX"},
                {"utc": "2026-11-13T01:00:00.300Z", "run_id": "X",
                 "tick_ms": 4, "event": "remote_thread", "pid": 400, "tid": 1,
                 "source_pid": 400, "target_pid": 200,
                 "operation": "create_remote_thread", "api": "NtCreateThreadEx",
                 "new_tid": 201, "start_address": "0x1000"},
            ]
            with open(path, "w", encoding="utf-8") as handle:
                for record in records:
                    handle.write(json.dumps(record) + "\n")
            document = analyze_path(path)
        self.assertNotIn("injection_behavior", detectors_of(document))
        self.assertNotIn("process_graph", detectors_of(document))
        self.assertIsNone(document["alert"])

    def test_reversed_line_order_matches_timestamp_order(self):
        source = path_in(TELEMETRY, "P03_stub.jsonl")
        with open(source, "r", encoding="utf-8") as handle:
            lines = [line for line in handle if line.strip()]
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "reversed.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.writelines(reversed(lines))
            reversed_doc = analyze_path(path)
        normal_doc = analyze_path(source)
        self.assertEqual(reversed_doc["verdict"], normal_doc["verdict"])
        self.assertEqual(
            reversed_doc["alert"]["score"], normal_doc["alert"]["score"]
        )
        self.assertEqual(
            sorted(item["evidence_id"] for item in reversed_doc["evidence"]),
            sorted(item["evidence_id"] for item in normal_doc["evidence"]),
        )

    def test_chain_outside_correlation_window_is_not_created(self):
        source = path_in(TELEMETRY, "P03_stub.jsonl")
        with open(source, "r", encoding="utf-8") as handle:
            records = [json.loads(line) for line in handle if line.strip()]
        stamps = [
            "2026-11-13T01:00:00.000Z",
            "2026-11-13T01:00:00.050Z",
            "2026-11-13T01:00:15.000Z",
            "2026-11-13T01:00:16.000Z",
            "2026-11-13T01:00:17.000Z",
            "2026-11-13T01:00:18.000Z",
        ]
        self.assertEqual(len(records), len(stamps))
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "slow.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                for stamp, record in zip(stamps, records):
                    record = dict(record)
                    record["utc"] = stamp
                    handle.write(json.dumps(record) + "\n")
            narrow = analyze_path(path, window_seconds=10.0)
            wide = analyze_path(path, window_seconds=30.0)
        self.assertNotIn("injection_behavior", detectors_of(narrow))
        self.assertNotIn("process_graph", detectors_of(narrow))
        self.assertEqual(narrow["evaluation"]["window_seconds"], 10.0)
        self.assertIn("injection_behavior", detectors_of(wide))
        self.assertEqual(wide["evaluation"]["window_seconds"], 30.0)

    def test_positive_and_benign_in_same_directory_keep_verdicts(self):
        with tempfile.TemporaryDirectory() as directory:
            shutil.copy2(path_in(TELEMETRY, "P02_nt.jsonl"), directory)
            shutil.copy2(path_in(TELEMETRY, "B01_target_only.jsonl"), directory)
            document = analyze_path(directory)
        self.assertEqual(document["verdict"], "alert")
        self.assertIsNotNone(document["alert"])
        alert_groups = [
            item for item in document["results"] if item["alert"] is not None
        ]
        self.assertEqual(len(alert_groups), 1)
        self.assertEqual(alert_groups[0]["source_pid"], 4210)
        self.assertEqual(alert_groups[0]["target_pid"], 3312)


class TestPositiveAndStaticSamples(unittest.TestCase):
    def test_p02_and_p09_alert_with_their_own_pair(self):
        for name, source_pid, target_pid in (
            ("P02_nt.jsonl", 4210, 3312),
            ("P09_nt_other_ids.jsonl", 9421, 7302),
        ):
            document = analyze_path(path_in(TELEMETRY, name))
            self.assertEqual(document["verdict"], "alert")
            self.assertEqual(document["alert"]["score"], 12)
            self.assertEqual(len(document["results"]), 1)
            result = document["results"][0]
            self.assertEqual(
                (result["source_pid"], result["target_pid"]),
                (source_pid, target_pid),
            )
            for item in document["evidence"]:
                details = item["details"]
                self.assertEqual(details.get("source_pid"), source_pid)
                self.assertEqual(
                    details.get("target_pid", details.get("owner_pid")),
                    target_pid,
                )

    def test_p03_keeps_injection_and_rx_evidence(self):
        document = analyze_path(path_in(TELEMETRY, "P03_stub.jsonl"))
        self.assertEqual(document["verdict"], "alert")
        self.assertEqual(document["alert"]["score"], 17)
        detectors = detectors_of(document)
        self.assertIn("injection_behavior", detectors)
        self.assertIn("rx_anomaly", detectors)

    def test_checksum_sample_stays_no_alert_and_keeps_suspicious_info(self):
        sample = path_in(PE, "benign_checksum.exe")
        if not os.path.exists(sample):
            self.skipTest("lab PE samples not built")
        document = analyze_path(sample)
        self.assertIsNone(document["alert"])
        self.assertNotEqual(document["verdict"], "alert")
        self.assertEqual(document["evaluation"]["status"], "evaluated")
        self.assertIn("hash_loop", detectors_of(document))


def _eval_item(positive, predicted, excluded=False, latency=1.0, reason=""):
    return {
        "label_positive": positive,
        "predicted_alert": predicted,
        "excluded": excluded,
        "exclusion_reason": reason,
        "latency_ms": latency,
    }


class TestEvaluatorStep2(unittest.TestCase):
    def test_f1_is_zero_when_tp_is_zero_with_positive_denominator(self):
        metrics = evaluate.compute_metrics(
            [_eval_item(True, False), _eval_item(False, True)]
        )
        self.assertEqual(metrics["tp"], 0)
        self.assertEqual(metrics["precision"], 0.0)
        self.assertEqual(metrics["recall"], 0.0)
        self.assertEqual(metrics["f1"], 0.0)

    def test_zero_denominators_are_none(self):
        metrics = evaluate.compute_metrics([_eval_item(False, False)])
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertIsNone(metrics["f1"])
        self.assertEqual(metrics["fpr"], 0.0)

    def test_excluded_rows_are_reported_with_reason(self):
        results = [
            _eval_item(True, True),
            _eval_item(False, False, excluded=True, reason="missing file"),
        ]
        metrics = evaluate.compute_metrics(results)
        self.assertEqual(metrics["total"], 2)
        self.assertEqual(metrics["evaluated"], 1)
        self.assertEqual(metrics["excluded"], 1)
        self.assertEqual(metrics["evaluated_fraction"], 0.5)
        self.assertEqual(metrics["excluded_by_reason"], {"missing file": 1})

    def test_c01_c03_manifest_evaluates_zero_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = os.path.join(directory, "manifest.csv")
            with open(manifest, "w", encoding="utf-8", newline="") as handle:
                handle.write("scenario_id,label,format,path\n")
                for name in (
                    "C01_empty.jsonl",
                    "C02_corrupt.jsonl",
                    "C03_missing_coverage.jsonl",
                ):
                    handle.write(
                        "D09-%s,benign,jsonl,datasets/telemetry/invalid/%s\n"
                        % (name[:3], name)
                    )
            rows = evaluate.load_manifest(manifest)
            results = [evaluate.run_row(row, [], None, None) for row in rows]
        metrics = evaluate.compute_metrics(results)
        self.assertEqual(metrics["evaluated"], 0)
        self.assertEqual(metrics["excluded"], 3)
        for result in results:
            self.assertTrue(result["excluded"])
            self.assertEqual(result["observed_verdict"], "not_evaluated")
            self.assertTrue(result["exclusion_reason"])
            self.assertEqual(result["evaluation_status"], "not_evaluated")

    def test_partial_row_excluded_by_default_and_kept_with_flag(self):
        source = path_in(TELEMETRY, "P02_nt.jsonl")
        with open(source, "r", encoding="utf-8") as handle:
            lines = [line for line in handle if line.strip()]
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "partial.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.writelines(lines[:4])
                handle.write("{broken\n")
            row = {
                "scenario_id": "PARTIAL",
                "label": "malicious",
                "format": "jsonl",
                "path": path,
            }
            strict = evaluate.run_row(row, [], None, None)
            lenient = evaluate.run_row(row, [], None, None, include_partial=True)
        self.assertTrue(strict["excluded"])
        self.assertTrue(strict["exclusion_reason"].startswith("partial:"))
        self.assertFalse(lenient["excluded"])
        self.assertTrue(lenient["predicted_alert"])

    def test_manifest_with_bom_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = os.path.join(directory, "manifest.csv")
            with open(manifest, "wb") as handle:
                handle.write(b"\xef\xbb\xbfscenario_id,label,format,path\n")
                handle.write(
                    b"D09-B01,benign,jsonl,"
                    b"datasets/telemetry/B01_target_only.jsonl\n"
                )
            rows = evaluate.load_manifest(manifest)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["scenario_id"], "D09-B01")

    def test_unsupported_label_is_excluded(self):
        row = {
            "scenario_id": "X",
            "label": "maybe",
            "format": "jsonl",
            "path": "datasets/telemetry/B01_target_only.jsonl",
        }
        result = evaluate.run_row(row, [], None, None)
        self.assertTrue(result["excluded"])
        self.assertIn("unsupported label", result["exclusion_reason"])


class TestCliStep2(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, os.path.join(REPO, "main.py")] + list(args),
            cwd=REPO, capture_output=True, text=True,
        )

    def test_c02_cli_is_not_evaluated_and_out_file_matches(self):
        with tempfile.TemporaryDirectory() as directory:
            out_path = os.path.join(directory, "c02.json")
            proc = self._run(
                path_in(INVALID, "C02_corrupt.jsonl"), "--out", out_path
            )
            self.assertEqual(proc.returncode, 0)
            document = json.loads(proc.stdout)
            with open(out_path, "r", encoding="utf-8") as handle:
                saved = json.load(handle)
        self.assertEqual(saved, document)
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertEqual(document["evaluation"]["status"], "not_evaluated")
        self.assertIsNone(document["alert"])
        self.assertEqual(len(document["warnings"]), 3)

    def test_cli_metadata_option_changes_coverage_outcome(self):
        with tempfile.TemporaryDirectory() as directory:
            meta_path = os.path.join(directory, "metadata.json")
            with open(meta_path, "w", encoding="utf-8") as handle:
                json.dump(FULL_SYSMON_METADATA, handle)
            proc = self._run(
                path_in(INVALID, "C03_missing_coverage.jsonl"),
                "--metadata", meta_path,
            )
        self.assertEqual(proc.returncode, 0)
        document = json.loads(proc.stdout)
        self.assertEqual(document["evaluation"]["status"], "evaluated")
        self.assertEqual(document["verdict"], "clean")

    def test_cli_window_seconds_is_recorded(self):
        proc = self._run(
            path_in(TELEMETRY, "P03_stub.jsonl"), "--window-seconds", "0.001"
        )
        self.assertEqual(proc.returncode, 0)
        document = json.loads(proc.stdout)
        self.assertEqual(document["evaluation"]["window_seconds"], 0.001)
        self.assertNotIn("injection_behavior", detectors_of(document))
        self.assertEqual(document["verdict"], "alert")

    def test_cli_unknown_option_and_missing_target_exit_2(self):
        self.assertEqual(
            self._run(path_in(TELEMETRY, "P02_nt.jsonl"), "--bogus").returncode, 2
        )
        self.assertEqual(self._run().returncode, 2)

    def test_cli_internal_failure_exits_1(self):
        with mock.patch.object(
            cli, "analyze_path", side_effect=RuntimeError("boom")
        ):
            code = cli.main(["main.py", path_in(INVALID, "C01_empty.jsonl")])
        self.assertEqual(code, 1)
