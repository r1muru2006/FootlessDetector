import csv
import json
from pathlib import Path
import tempfile
import unittest

import evaluate


class TestStep5Evaluation(unittest.TestCase):
    def test_duplicate_run_ids_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'manifest.csv'
            path.write_text('scenario_id,run_id,path\nB01,RUN,a.jsonl\nP01,RUN,b.jsonl\n')
            with self.assertRaisesRegex(ValueError, 'duplicate run_id'):
                evaluate.load_manifest(str(path))

    def test_retries_with_distinct_ids_are_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'manifest.csv'
            path.write_text('scenario_id,run_id,path\nP01,RUN-1,a.jsonl\nP01,RUN-2,b.jsonl\n')
            self.assertEqual(len(evaluate.load_manifest(str(path))), 2)

    def test_excluded_row_keeps_declared_provenance(self):
        row = {'scenario_id':'D08-P01','run_id':'FAILED-RUN','source_kind':'vm_capture_instrumented',
               'label':'poc','path':'does-not-exist.jsonl','format':'jsonl'}
        result = evaluate.run_row(row, [], 6)
        self.assertTrue(result['excluded'])
        self.assertEqual(result['run_id'], 'FAILED-RUN')
        self.assertEqual(result['source_kind'], 'vm_capture_instrumented')

    def test_manifest_run_must_match_observed_run(self):
        path = Path(evaluate.ROOT)/'datasets/telemetry/P02_nt.jsonl'
        row = {'scenario_id':'D09-P02','run_id':'OTHER-RUN','source_kind':'synthetic_replay',
               'label':'poc','path':str(path),'format':'jsonl'}
        result = evaluate.run_row(row, [], 6)
        self.assertTrue(result['excluded'])
        self.assertEqual(result['exclusion_reason'], 'manifest_telemetry_run_id_mismatch')
        self.assertEqual(result['run_id'], 'OTHER-RUN')
