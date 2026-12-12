"""Controller diagnostics with no listeners or changes to the host."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller import Controller
from test_control import FakeDeploy, FakeEngine


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.c = Controller(folder.name, FakeDeploy(), FakeEngine, background=False)
        self.addCleanup(self.c.close)

    def test_lock_reason_survives_traffic_and_is_a_snapshot(self):
        c = self.c
        c.perform('stop', {})
        for _ in range(104):
            c.engine_event(dict(kind='allow', message='ok', host='example.com'))
        c.engine_event(dict(kind='state', message='engine lock notification'))
        state = c.state()
        self.assertEqual(len(state['events']), 100)
        self.assertIn('手动', state['lastLock']['message'])
        state['lastLock']['message'] = 'not authoritative'
        self.assertIn('手动', c.state()['lastLock']['message'])
        c.deploy.healthy = False
        c.audit(c.config)
        self.assertIn('宿主隔离', c.state()['lastLock']['message'])

    def test_expiry_is_not_reported_as_a_manual_stop(self):
        c = self.c
        c.online = True
        c.deadlines = {'host':c.clock() - 1, 'upstream':c.clock() + 25}
        self.assertTrue(c.expire_if_due())
        self.assertIn('宿主隔离复核过期', c.state()['lastLock']['message'])
        self.assertEqual(c.state()['lastLock']['level'], 'error')

    def test_action_and_severity_are_independent_and_credentials_are_removed(self):
        c = self.c
        c.config['upstream']['password'] = 'sample-private'
        c.engine_event(dict(kind='allow', message='accepted', host='example.com'))
        c.engine_event(dict(kind='deny', message='blocked', host='example.com'))
        denied, allowed = c.state()['events'][:2]
        self.assertEqual((denied['action'], denied['level']), ('deny', 'warning'))
        self.assertEqual((allowed['action'], allowed['level']), ('allow', 'success'))
        c.log('error', 'sample-private https://u:pw@private.example/open?key=testvalue token=hidden')
        c.log('error', 'Authorization: Bearer private-ticket')
        text = json.dumps(c.state()['events'])
        for value in ('sample-private', 'private.example', 'testvalue', 'hidden', 'private-ticket'):
            self.assertNotIn(value, text)

    def test_failed_probe_records_only_known_stage_and_timings(self):
        c = self.c
        def fail(_):
            err = ValueError('probe failed https://example.invalid/?token=private-data')
            err.failed_stage = 'dns'
            err.timings_ms = {'dns':712, 'secret-label':123, 'exit':-23, 'total':960}
            raise err
        c.engine.probe = fail
        with self.assertRaises(ValueError):
            c.perform('probe', {})
        state = c.state()
        for item in (state['lastLock'], state['verification']['upstream']):
            self.assertEqual(item['failedStage'], 'dns')
            self.assertEqual(item['timingsMs'], {'dns':712, 'total':960})
            self.assertNotIn('private-data', json.dumps(item))
        self.assertNotIn('private-data', json.dumps(state['events']))
