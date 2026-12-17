"""Coverage and provenance regressions for independent memory captures."""
import copy
import unittest

from detection.engine import Engine


class TestMemoryCapture(unittest.TestCase):
    def setUp(self):
        self.meta = dict(status='collected', errors=[], runner_exit=0,
                         run_id='RUN', session_id='SESSION', target_pid=200,
                         records=1, complete_scans=3,
                         started_utc='2026-12-17T12:00:00Z',
                         ended_utc='2026-12-17T12:00:03Z')
        self.row = dict(record_id=1, sample_id=1, owner_pid=200,
                        session_id='SESSION', utc='2026-12-17T12:00:01Z',
                        base_address='0x10000', size=4096, protect=32,
                        state='MEM_COMMIT', type='MEM_PRIVATE')
        self.payload = dict(schema='d09.memory.v1', run_id='RUN',
                            observations=[self.row], threads=[])

    def analyze(self):
        engine = Engine(metadata=self.meta)
        return engine.finalize(engine.analyze_payload(self.payload, 'fixture'))

    def test_rx_alone_is_clean(self):
        result = self.analyze()
        self.assertEqual(result['evaluation']['status'], 'evaluated')
        self.assertEqual(result['evaluation']['coverage']['status'], 'ok')
        self.assertEqual(result['evidence'], [])

    def test_rwx_has_evidence_without_alert(self):
        self.row['protect'] = 64
        result = self.analyze()
        self.assertEqual(result['evidence'][0]['detector'], 'rwx')
        self.assertIsNone(result['alert'])

    def test_private_rx_thread_has_record_provenance(self):
        self.payload['threads'] = [dict(event_id=8, record_id=42,
            utc='2026-12-17T12:00:01.05Z', data=dict(
                TargetProcessId='200', SourceProcessId='100', StartAddress='0x10010'))]
        result = self.analyze()
        evidence = result['evidence'][0]
        self.assertEqual(evidence['detector'], 'private_rx_thread_start')
        self.assertEqual(evidence['details']['record_id'], 1)
        self.assertEqual(evidence['details']['sysmon_record_id'], 42)
        self.assertIsNone(result['alert'])

    def test_invalid_coverage_never_becomes_clean(self):
        for key, value in [('status', 'failed'), ('records', 0),
                           ('run_id', 'OTHER'), ('complete_scans', 0),
                           ('target_pid', 201), ('ended_utc', 'invalid')]:
            with self.subTest(key=key):
                old = copy.deepcopy(self.meta)
                self.meta[key] = value
                result = self.analyze()
                self.assertEqual(result['verdict'], 'not_evaluated')
                self.assertEqual(result['evidence'], [])
                self.meta = old

    def test_outside_capture_window_is_not_evaluated(self):
        self.row['utc'] = '2026-12-17T12:01:00Z'
        self.assertIn('memory_outside_capture_window', self.analyze()['evaluation']['reasons'])

    def test_malformed_rows_do_not_crash(self):
        for key, value in [('base_address', None), ('size', 'bad'),
                           ('protect', None), ('record_id', True), ('utc', None)]:
            with self.subTest(key=key):
                old = copy.deepcopy(self.row)
                self.row[key] = value
                self.assertEqual(self.analyze()['verdict'], 'not_evaluated')
                self.row.clear()
                self.row.update(old)
