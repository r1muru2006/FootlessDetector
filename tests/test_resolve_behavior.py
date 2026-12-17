import copy
import unittest
from detection.engine import Engine


class TestResolveBehavior(unittest.TestCase):
    def setUp(self):
        self.metadata = {'run_id': 'RUN', 'sensor': {'status': 'collected', 'process_exit_observed': True, 'target_exit': 0, 'event_count': 3,
            'hooks_installed': ['api_name_lookup', 'module_hash_lookup', 'export_hash_lookup'],
            'target_sha256': 'a' * 64}}
        base = {'schema': 'd08.resolve.v1', 'source': 'frida', 'event': 'd08_observation', 'run_id': 'RUN', 'pid': 123, 'module_address': '0x7ffb0000'}
        self.events = [
            dict(base, utc='2026-12-17T12:00:00Z', operation='sensor_ready'),
            dict(base, utc='2026-12-17T12:00:01Z', operation='module_hash_lookup', result='success', hash_value=42),
            dict(base, utc='2026-12-17T12:00:02Z', operation='export_hash_lookup', result='success', api='RtlGetVersion', module='ntdll.dll', hash_value=100, function_address='0x123456')]

    def analyze(self, events=None, metadata=None):
        engine = Engine(metadata=self.metadata if metadata is None else metadata)
        return engine.finalize(engine.analyze_payload(self.events if events is None else events, 'fixture'))

    def test_observed_hash_chain_alerts(self):
        result = self.analyze()
        self.assertEqual(result['evaluation']['status'], 'evaluated')
        self.assertEqual(result['alert']['score'], 6)

    def test_by_name_is_clean(self):
        self.events = self.events[:1] + [dict(self.events[2], operation='api_name_lookup')]
        self.metadata['sensor']['event_count'] = 2
        self.assertEqual(self.analyze()['verdict'], 'clean')

    def test_truncated_capture_is_not_evaluated(self):
        result = self.analyze(self.events[:1])
        self.assertEqual(result['evaluation']['status'], 'not_evaluated')
        self.assertIn('event_count_mismatch', result['evaluation']['reasons'])
        self.assertEqual(result['evidence'], [])

    def test_wrong_metadata_run_is_not_evaluated(self):
        self.metadata['run_id'] = 'OTHER'
        result = self.analyze()
        self.assertEqual(result['evaluation']['status'], 'not_evaluated')
        self.assertIn('run_id_mismatch', result['evaluation']['reasons'])

    def test_missing_or_invalid_count_is_not_evaluated(self):
        for count in (None, True, '3', -1):
            with self.subTest(count=count):
                self.metadata['sensor']['event_count'] = count
                self.assertEqual(self.analyze()['evaluation']['status'], 'not_evaluated')

    def test_confirmed_benign_sensor_ready_is_clean(self):
        self.metadata['sensor']['event_count'] = 1
        result = self.analyze(self.events[:1])
        self.assertEqual(result['evaluation']['status'], 'evaluated')
        self.assertEqual(result['verdict'], 'clean')

    def test_missing_health_is_not_evaluated(self):
        self.assertEqual(self.analyze(metadata={})['evaluation']['status'], 'not_evaluated')

    def test_failed_sensor_is_not_evaluated(self):
        self.metadata['sensor']['status'] = 'failed'
        self.assertEqual(self.analyze()['evaluation']['status'], 'not_evaluated')

    def test_distinct_runs_do_not_correlate(self):
        other = copy.deepcopy(self.events)
        other[2]['run_id'] = 'OTHER'
        self.assertIsNone(self.analyze(other)['alert'])

    def test_distinct_pids_do_not_correlate(self):
        self.events[2]['pid'] = 999
        self.assertIsNone(self.analyze()['alert'])

    def test_window_is_respected(self):
        self.events[2]['utc'] = '2026-12-17T12:01:02Z'
        self.assertIsNone(self.analyze()['alert'])

    def test_different_modules_do_not_correlate(self):
        self.events[2]['module_address'] = '0x7ff90000'
        self.assertIsNone(self.analyze()['alert'])

    def test_nonzero_process_exit_is_not_evaluated(self):
        self.metadata['sensor']['target_exit'] = 5
        self.assertEqual(self.analyze()['evaluation']['status'], 'not_evaluated')

    def test_failure_and_invalid_time_do_not_alert(self):
        self.events[2]['result'] = 'failure'
        self.assertIsNone(self.analyze()['alert'])
        self.events[1]['utc'] = 'invalid'
        self.assertEqual(self.analyze()['evaluation']['status'], 'partial')
