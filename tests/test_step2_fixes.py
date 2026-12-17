"""Regression tests for the six review findings on the step-2 flow.

Covers: collector-format JSONL through the telemetry pipeline, cross-file
correlation within one run_id, duplicate-record removal, evaluator metadata /
scoring unit / per-group score, atomic sync_samples commit and static checks
for the PowerShell mapping + Sysmon config reader.
"""

import importlib.util
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

import evaluate
from detection.engine import analyze_path

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(REPO)
LOADER = os.path.join(REPO_ROOT, "FootlessLoader")

META = {
    "run_id": "RUN-1",
    "source_kind": "vm_capture",
    "required_event_classes": [8, 10],
    "sensor": {
        "name": "Sysmon",
        "status": "collected",
        "event_classes_configured": [1, 5, 7, 8, 10],
    },
}


def collector_record(event_id, record_id, source_pid, target_pid):
    data = {
        "SourceProcessId": str(source_pid),
        "TargetProcessId": str(target_pid),
        "SourceImage": "C:\\Lab\\a.exe",
        "TargetImage": "C:\\Lab\\b.exe",
    }
    if event_id == 10:
        data["GrantedAccess"] = "0x1F1FFF"
    if event_id == 8:
        data["NewThreadId"] = "500"
        data["StartAddress"] = "0x1f1000"
    return {
        "event_id": event_id,
        "record_id": record_id,
        "utc": "2026-11-13T01:00:0%d.000Z" % record_id,
        "provider": "Microsoft-Windows-Sysmon",
        "data": data,
    }


def load_tool(name):
    candidates = [
        os.path.join(REPO, "tools", name + ".py"),
        os.path.join(LOADER, "tools", name + ".py"),
    ]
    path = next((item for item in candidates if os.path.exists(item)), candidates[0])
    spec = importlib.util.spec_from_file_location("tool_" + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestCollectorFormatRouting(unittest.TestCase):
    def test_collector_jsonl_uses_telemetry_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "collector.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(collector_record(10, 1, 100, 200)) + "\n")
                handle.write(json.dumps(collector_record(8, 2, 300, 400)) + "\n")
            document = analyze_path(path, metadata=dict(META))
        self.assertEqual(document["evaluation"]["status"], "evaluated")
        self.assertEqual(document["evaluation"]["event_count"], 2)
        self.assertEqual(document["evaluation"]["sources"], ["sysmon"])
        self.assertEqual(len(document["results"]), 2)
        groups = {
            (item["run_id"], item["source_pid"], item["target_pid"]): item["score"]
            for item in document["results"]
        }
        self.assertEqual(
            groups,
            {("RUN-1", 100, 200): 4, ("RUN-1", 300, 400): 5},
        )
        self.assertIsNone(document["alert"])
        self.assertEqual(document["verdict"], "suspicious")
        for item in document["results"]:
            self.assertEqual(item["kind"], "telemetry")

    def test_collector_sensor_failed_stays_not_evaluated(self):
        metadata = json.loads(json.dumps(META))
        metadata["sensor"]["status"] = "failed"
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "collector.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(collector_record(10, 1, 100, 200)) + "\n")
            document = analyze_path(path, metadata=metadata)
        self.assertEqual(document["verdict"], "not_evaluated")
        self.assertEqual(document["evaluation"]["status"], "not_evaluated")
        self.assertIn("sensor_collection_failed", document["evaluation"]["reasons"])
        self.assertEqual(document["results"], [])
        self.assertEqual(document["evidence"], [])

    def test_dict_without_run_id_keeps_local_group(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "collector.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(collector_record(10, 1, 100, 200)) + "\n")
            document = analyze_path(path)
        self.assertEqual(document["evaluation"]["status"], "evaluated")
        self.assertEqual(document["evaluation"]["event_count"], 1)
        self.assertIsNone(document["results"][0]["run_id"])
        self.assertEqual(document["results"][0]["source_pid"], 100)


class TestRecordIdentityDedupe(unittest.TestCase):
    @staticmethod
    def _sysmon_event(event_id, access=None, record_id=None, index=0):
        system = {
            "Provider": {"Name": "Microsoft-Windows-Sysmon"},
            "EventID": event_id,
        }
        if record_id is not None:
            system["EventRecordID"] = record_id
        data = {
            "SourceProcessId": "100",
            "TargetProcessId": "200",
            "SourceImage": "C:\\Lab\\a.exe",
            "TargetImage": "C:\\Lab\\b.exe",
            "UtcTime": "2026-11-13T01:00:0%d.000Z" % index,
        }
        if event_id == 10:
            data["GrantedAccess"] = access
        if event_id == 8:
            data["NewThreadId"] = "500"
            data["StartAddress"] = "0x1f1000"
        return {"System": system, "EventData": data}

    def _analyze(self, events):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "events.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                for event in events:
                    handle.write(json.dumps(event) + "\n")
            return analyze_path(path)

    def test_events_without_record_id_are_not_collapsed(self):
        document = self._analyze(
            [
                self._sysmon_event(10, "0x1000", None, 1),
                self._sysmon_event(10, "0x1F1FFF", None, 2),
                self._sysmon_event(8, None, None, 3),
            ]
        )
        self.assertEqual(document["evaluation"]["event_count"], 3)
        self.assertEqual(document["verdict"], "alert")
        self.assertEqual(document["alert"]["score"], 8)

    def test_events_with_record_ids_use_sensor_identity(self):
        document = self._analyze(
            [
                self._sysmon_event(10, "0x1000", 1, 1),
                self._sysmon_event(10, "0x1F1FFF", 2, 2),
                self._sysmon_event(8, None, 3, 3),
            ]
        )
        self.assertEqual(document["evaluation"]["event_count"], 3)
        self.assertEqual(document["verdict"], "alert")
        self.assertEqual(document["alert"]["score"], 8)

    def test_exact_duplicate_without_record_id_still_deduplicated(self):
        event = self._sysmon_event(10, "0x1F1FFF", None, 1)
        document = self._analyze([event, json.loads(json.dumps(event))])
        self.assertEqual(document["evaluation"]["event_count"], 1)
        self.assertEqual(document["verdict"], "suspicious")

    def test_record_identity_requires_valid_record_id(self):
        from detection.engine import _record_identity

        first = {"System": {"EventID": 10}, "EventData": {"a": 1}}
        second = {"System": {"EventID": 10}, "EventData": {"a": 2}}
        self.assertNotEqual(_record_identity(first), _record_identity(second))
        self.assertEqual(_record_identity(first), _record_identity(dict(first)))
        self.assertNotIn("sensor", _record_identity(first))
        for invalid in (None, "", "  ", "0", 0, "null"):
            record = {
                "provider": "Microsoft-Windows-Sysmon",
                "event_id": 10,
                "record_id": invalid,
                "data": {"x": 1},
            }
            self.assertNotIn(
                "sensor", _record_identity(record), "record_id=%r" % (invalid,)
            )
        valid = {
            "provider": "Microsoft-Windows-Sysmon",
            "event_id": 10,
            "record_id": 42,
            "data": {"x": 1},
        }
        self.assertEqual(
            _record_identity(valid),
            ("sensor", "Microsoft-Windows-Sysmon", 10, "42"),
        )


class TestCrossFileCorrelation(unittest.TestCase):
    def test_same_run_split_across_files_correlates_like_one_file(self):
        with tempfile.TemporaryDirectory() as directory:
            first = os.path.join(directory, "a.jsonl")
            second = os.path.join(directory, "b.jsonl")
            merged = os.path.join(directory, "merged.jsonl")
            event10 = collector_record(10, 1, 100, 200)
            event8 = collector_record(8, 2, 100, 200)
            with open(first, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(event10) + "\n")
            with open(second, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(event8) + "\n")
            with open(merged, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(event10) + "\n")
                handle.write(json.dumps(event8) + "\n")
            split_doc = analyze_path(directory, metadata=dict(META))
            merged_doc = analyze_path(merged, metadata=dict(META))
        self.assertEqual(split_doc["verdict"], "alert")
        self.assertEqual(merged_doc["verdict"], "alert")
        self.assertEqual(split_doc["alert"]["score"], merged_doc["alert"]["score"])
        self.assertEqual(split_doc["alert"]["score"], 8)
        self.assertEqual(len(split_doc["results"]), 1)
        self.assertEqual(split_doc["evaluation"]["event_count"], 2)

    def test_duplicate_records_are_removed_before_scoring(self):
        with tempfile.TemporaryDirectory() as directory:
            first = os.path.join(directory, "a.jsonl")
            second = os.path.join(directory, "b.jsonl")
            event10 = collector_record(10, 1, 100, 200)
            event8 = collector_record(8, 2, 100, 200)
            with open(first, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(event10) + "\n")
            with open(second, "w", encoding="utf-8") as handle:
                handle.write(json.dumps(event8) + "\n")
                handle.write(json.dumps(event10) + "\n")
            document = analyze_path(directory, metadata=dict(META))
        self.assertEqual(document["evaluation"]["records_parsed"], 3)
        self.assertEqual(document["evaluation"]["event_count"], 2)
        self.assertEqual(document["alert"]["score"], 8)


class TestEvaluatorMetadataAndUnit(unittest.TestCase):
    def test_manifest_metadata_column_is_passed_to_detector(self):
        with tempfile.TemporaryDirectory() as directory:
            meta_path = os.path.join(directory, "metadata.json")
            with open(meta_path, "w", encoding="utf-8") as handle:
                json.dump(META, handle)
            row = {
                "scenario_id": "D09-B01",
                "label": "benign",
                "format": "jsonl",
                "path": "datasets/telemetry/invalid/C03_missing_coverage.jsonl",
                "metadata": meta_path,
            }
            result = evaluate.run_row(row, [], None, None)
        self.assertFalse(result["excluded"])
        self.assertEqual(result["evaluation_status"], "evaluated")
        self.assertEqual(result["verdict"], "clean")
        self.assertEqual(result["observed_verdict"], "no_alert")
        self.assertEqual(result["metadata"], meta_path)

    def test_c03_without_metadata_stays_excluded(self):
        row = {
            "scenario_id": "D09-C03",
            "label": "benign",
            "format": "jsonl",
            "path": "datasets/telemetry/invalid/C03_missing_coverage.jsonl",
        }
        result = evaluate.run_row(row, [], None, None)
        self.assertTrue(result["excluded"])
        self.assertEqual(result["observed_verdict"], "not_evaluated")

    def test_missing_metadata_file_excludes_row(self):
        row = {
            "scenario_id": "D09-C03",
            "label": "benign",
            "format": "jsonl",
            "path": "datasets/telemetry/invalid/C03_missing_coverage.jsonl",
            "metadata": "datasets/does-not-exist.json",
        }
        result = evaluate.run_row(row, [], None, None)
        self.assertTrue(result["excluded"])
        self.assertEqual(result["exclusion_reason"], "missing metadata file")

    def test_multi_run_input_is_excluded_and_score_is_per_group(self):
        row = {
            "scenario_id": "D09-C04",
            "label": "benign",
            "format": "jsonl",
            "path": "datasets/regression/B08_benign_trio_shared_scan.jsonl",
        }
        result = evaluate.run_row(row, [], None, None)
        self.assertTrue(result["excluded"])
        self.assertIn("multiple runs", result["exclusion_reason"])
        self.assertEqual(result["score"], 4)
        self.assertEqual(
            result["run_ids"],
            ["B03_benign_app", "B05_jit_rwx", "B06_weak_query"],
        )

    def test_single_run_multi_group_row_is_kept_with_group_score(self):
        row = {
            "scenario_id": "D09-B03",
            "label": "benign",
            "format": "jsonl",
            "path": "datasets/telemetry/B07_disjoint_pairs.jsonl",
        }
        result = evaluate.run_row(row, [], None, None)
        self.assertFalse(result["excluded"])
        self.assertEqual(result["run_ids"], ["B07_disjoint_pairs"])
        self.assertEqual(result["score"], 2)
        self.assertEqual(result["group_count"], 2)


class TestSyncSamplesAtomicity(unittest.TestCase):
    LOADER_FILES = (
        "footless_loader.exe",
        "footless_loader_seeded.exe",
        "footless_loader_module_api.exe",
        "footless_loader_quiet.exe",
        "footless_loader_seed_alt.exe",
        "benign_app.exe",
        "benign_checksum.exe",
        "footless_target.exe",
        "footless_marker.dll",
    )

    def _make_loader_dist(self, root):
        dist = os.path.join(root, "dist")
        os.makedirs(dist)
        for index, name in enumerate(self.LOADER_FILES):
            with open(os.path.join(dist, name), "wb") as handle:
                handle.write(("new-%d-%s" % (index, name)).encode("ascii"))
        return dist

    def test_failed_copy_leaves_existing_dataset_untouched(self):
        sync_samples = load_tool("sync_samples")
        with tempfile.TemporaryDirectory() as root:
            dist = self._make_loader_dist(root)
            out = os.path.join(root, "out")
            os.makedirs(out)
            with open(os.path.join(out, "benign_app.exe"), "wb") as handle:
                handle.write(b"old-benign")
            old_hash = "0" * 64 + "  benign_app.exe\n"
            with open(
                os.path.join(out, "SHA256.txt"), "w", encoding="utf-8"
            ) as handle:
                handle.write(old_hash)
            real_copy = shutil.copy2
            calls = {"count": 0}

            def flaky_copy(src, dst, *args, **kwargs):
                calls["count"] += 1
                if calls["count"] == 2:
                    raise OSError("simulated copy failure")
                return real_copy(src, dst, *args, **kwargs)

            with mock.patch.object(
                sync_samples.shutil, "copy2", side_effect=flaky_copy
            ):
                code = sync_samples.main(
                    [
                        "--loader-dist", dist,
                        "--injection-dist", os.path.join(root, "missing"),
                        "--out", out,
                    ]
                )
            self.assertEqual(code, 1)
            self.assertEqual(sorted(os.listdir(out)), ["SHA256.txt", "benign_app.exe"])
            with open(os.path.join(out, "benign_app.exe"), "rb") as handle:
                self.assertEqual(handle.read(), b"old-benign")
            with open(os.path.join(out, "SHA256.txt"), encoding="utf-8") as handle:
                self.assertEqual(handle.read(), old_hash)
            leftovers = [
                name for name in os.listdir(root) if name.startswith(".sync-")
            ]
            self.assertEqual(leftovers, [])

    def test_successful_sync_replaces_set_with_matching_hashes(self):
        sync_samples = load_tool("sync_samples")
        with tempfile.TemporaryDirectory() as root:
            dist = self._make_loader_dist(root)
            out = os.path.join(root, "out")
            os.makedirs(out)
            with open(os.path.join(out, "stale.exe"), "wb") as handle:
                handle.write(b"stale")
            code = sync_samples.main(
                [
                    "--loader-dist", dist,
                    "--injection-dist", os.path.join(root, "missing"),
                    "--out", out,
                ]
            )
            self.assertEqual(code, 0)
            self.assertNotIn("stale.exe", os.listdir(out))
            with open(os.path.join(out, "SHA256.txt"), encoding="utf-8") as handle:
                lines = handle.read().splitlines()
            self.assertEqual(len(lines), len(self.LOADER_FILES))
            for line in lines:
                digest_hex, name = line.split(maxsplit=1)
                from pathlib import Path

                self.assertEqual(
                    sync_samples.digest(Path(out) / name.strip()),
                    digest_hex,
                )

    def test_failed_restore_keeps_backup_and_reports_path(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout

        sync_samples = load_tool("sync_samples")
        with tempfile.TemporaryDirectory() as root:
            dist = self._make_loader_dist(root)
            out = os.path.join(root, "out")
            os.makedirs(out)
            with open(os.path.join(out, "benign_app.exe"), "wb") as handle:
                handle.write(b"old-benign")
            old_hash = "0" * 64 + "  benign_app.exe\n"
            with open(
                os.path.join(out, "SHA256.txt"), "w", encoding="utf-8"
            ) as handle:
                handle.write(old_hash)
            real_replace = os.replace

            def failing_replace(src, dst, *args, **kwargs):
                source = str(src)
                if ".sync-staging-" in source:
                    raise OSError("simulated commit failure")
                if ".sync-backup-" in source:
                    raise OSError("simulated restore failure")
                return real_replace(src, dst, *args, **kwargs)

            stdout, stderr = io.StringIO(), io.StringIO()
            with mock.patch.object(
                sync_samples.os, "replace", side_effect=failing_replace
            ):
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    code = sync_samples.main(
                        [
                            "--loader-dist", dist,
                            "--injection-dist", os.path.join(root, "missing"),
                            "--out", out,
                        ]
                    )
            self.assertEqual(code, 2)
            backups = [
                name
                for name in os.listdir(root)
                if name.startswith(".sync-backup-")
            ]
            self.assertEqual(len(backups), 1)
            backup = os.path.join(root, backups[0])
            with open(os.path.join(backup, "benign_app.exe"), "rb") as handle:
                self.assertEqual(handle.read(), b"old-benign")
            with open(
                os.path.join(backup, "SHA256.txt"), encoding="utf-8"
            ) as handle:
                self.assertEqual(handle.read(), old_hash)
            staging = [
                name
                for name in os.listdir(root)
                if name.startswith(".sync-staging-")
            ]
            self.assertEqual(staging, [])
            errors = stderr.getvalue()
            self.assertIn(
                "rollback incomplete; previous dataset backup kept at: " + backup,
                errors,
            )
            self.assertIn(
                "restore manually from that directory into: " + out, errors
            )
            self.assertNotIn("existing dataset left unchanged", errors)


class TestLoaderScriptContracts(unittest.TestCase):
    def _read(self, relative):
        path = os.path.join(LOADER, relative)
        if not os.path.exists(path):
            self.skipTest("FootlessLoader not present next to FootlessDetector")
        with open(path, encoding="utf-8") as handle:
            return handle.read()

    def test_run_lab_mapping_matches_matrix_and_rejects_mismatch(self):
        script = self._read("scripts/run_lab.ps1")
        for expected in (
            "'D09-P01' = @{ mode = 'inject'; method = 'crt'",
            "'D09-P02' = @{ mode = 'inject'; method = 'nt'",
            "'D09-P03' = @{ mode = 'inject'; method = 'stub'",
            "'D09-S01' = @{ mode = 'inject'; method = 'apc'",
            "'D09-S02' = @{ mode = 'inject'; method = 'section'",
        ):
            self.assertIn(expected, script)
        self.assertNotIn("'D09-P04'", script)
        self.assertNotIn("'D09-P05'", script)
        self.assertIn("is ambiguous: D09-P04/D09-P05 are replay", script)
        self.assertIn("requires -Method $($case.method)", script)
        self.assertIn("takes no -Method", script)
        self.assertIn("$effectiveMethod = $case.method", script)
        self.assertNotIn("$Method = 'crt'", script)

    def test_collect_sysmon_maps_rule_names_to_event_classes(self):
        script = self._read("scripts/collect_sysmon.ps1")
        self.assertIn("$sysmonRuleClasses", script)
        for rule in (
            "ProcessCreate",
            "ImageLoad",
            "CreateRemoteThread",
            "ProcessAccess",
            "ProcessTampering",
        ):
            self.assertIn("'%s'" % rule, script)
        self.assertIn("$filtering.ChildNodes", script)
        self.assertIn("config_verification", script)
        self.assertIn("event_classes_configured", script)

    def test_sysmon_config_covers_required_classes(self):
        config_path = os.path.join(LOADER, "telemetry", "sysmon-footless.xml")
        if not os.path.exists(config_path):
            self.skipTest("sysmon-footless.xml not present")
        checker = load_tool("check_sysmon_config")
        parsed = checker.parse_config(config_path)
        self.assertEqual(parsed["classes"], [1, 5, 7, 8, 10])
        self.assertIn("CreateRemoteThread", parsed["rules"])
        self.assertIn("ProcessAccess", parsed["rules"])


