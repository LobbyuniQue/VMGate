import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from deploy.history import DeploymentHistory


class HistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'deployments.json'
        self.cfg = dict(interfaceAlias='VMnet1', guestIp='192.168.163.20', listenIp='192.168.163.1',
                        listenPort=18443, prefixLength=24, upstream={'password':'dont-store'})
        self.guid = 'f23105ae-dcf0-45f6-9f8e-66886229ea3c'
        self.db = DeploymentHistory(self.path)

    def audit(self, owner='managed'):
        key = hashlib.sha256(b'vmnet1|192.168.163.20').hexdigest()[:18]
        return dict(ok=owner=='managed', deployment=dict(
            guid=self.guid, alias='VMnet1', guest='192.168.163.20', gateway='192.168.163.1',
            port=18443, prefix=24, id=key, pairingId='never-persist',
            rules=[dict(name=f'VMGate-{key}-{tag}', owner='absent' if tag=='Guard' else owner)
                   for tag in ('Guard', 'Gateway', 'TCP', 'UDP')]))

    def plan(self, **changes):
        return self.db.plan({**self.cfg, **changes}, [{'guid':self.guid, 'alias':'VMnet1', 'ip':'192.168.163.1'}])

    def interfaces(self):
        return [dict(alias=self.cfg["interfaceAlias"], ip=self.cfg["listenIp"], guid=self.guid)]

    def undo(self):
        return dict(self.audit("absent"), operation="undo-host", ok=True)

    def test_undo_removes_only_the_verified_target_and_survives_restart(self):
        self.db.observe(self.cfg, self.audit())
        old_guid = self.guid
        self.guid = 'c598d1aa-d903-4496-83de-5eb2ec17c503'
        self.db.observe(self.cfg, self.audit())
        other = dict(self.cfg, listenPort=18444)
        previous = self.audit()
        previous["deployment"]["port"] = other["listenPort"]
        self.db.observe(other, previous)
        self.db.begin(self.cfg, "undo-host", self.interfaces())
        self.db.observe(self.cfg, self.undo())
        self.db = DeploymentHistory(self.path)
        self.assertIsNone(self.plan()["pending"])
        self.assertEqual([(r["guid"], r["port"]) for r in self.plan()["items"]],
                         [(self.guid, 18444), (old_guid, 18443)])

    def test_incomplete_undo_readback_preserves_original_and_pending(self):
        self.db.observe(self.cfg, self.audit())
        self.db.begin(self.cfg, "undo-host", self.interfaces())
        before = self.path.read_bytes()
        for result in (dict(self.undo(), ok=False), self.audit("unknown"), dict(ok=False)):
            self.db.observe(self.cfg, result)
            self.assertEqual(self.path.read_bytes(), before)
        for result in (dict(ok=True, operation="undo-host"),
                       dict(self.audit(), operation="undo-host"),
                       dict(self.audit("unknown"), operation="undo-host", ok=True)):
            with self.assertRaises(ValueError):
                self.db.observe(self.cfg, result)
            self.assertEqual(self.path.read_bytes(), before)
        with patch("deploy.history.atomic_write", side_effect=OSError("disk full")), self.assertRaises(OSError):
            self.db.observe(self.cfg, self.undo())
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.plan()["pending"]["action"], "undo-host")
        self.assertTrue(self.plan()["items"][0]["ok"])
        self.db = DeploymentHistory(self.path)
        self.db.observe(self.cfg, self.audit("absent"))
        self.assertIsNone(self.plan()["pending"])
        self.assertEqual(self.plan()["items"], [])

    def test_pending_guid_rejects_recreated_adapter_and_cannot_forget_identity(self):
        self.assertEqual(self.db.begin(self.cfg, "undo-host", self.interfaces()), self.guid)
        before = self.path.read_bytes()
        self.db = DeploymentHistory(self.path)
        self.assertEqual(self.plan()["pending"]["guid"], self.guid)
        self.guid = 'c598d1aa-d903-4496-83de-5eb2ec17c503'
        for interfaces in (self.interfaces(), []):
            with self.assertRaises(ValueError):
                self.db.begin(self.cfg, "harden", interfaces)
        with self.assertRaises(ValueError):
            self.db.observe(self.cfg, self.undo())
        self.assertEqual(self.path.read_bytes(), before)

    def test_undo_cannot_remove_a_record_for_an_unrelated_pending_operation(self):
        self.db.observe(self.cfg, self.audit())
        self.db.begin(dict(self.cfg, listenPort=18444), "undo-host", self.interfaces())
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.db.observe(self.cfg, self.undo())
        self.assertEqual(self.path.read_bytes(), before)

    def test_changed_address_rename_rebuild_and_ownership_are_separate(self):
        self.db.observe(self.cfg, self.audit())
        self.assertEqual(self.plan()['items'][0]['change'], 'same')
        self.assertEqual(self.plan(guestIp='192.168.163.21')['items'][0]['change'], 'network')
        self.assertEqual(self.plan(interfaceAlias='Renamed')['items'][0]['change'], 'selection')
        renamed = self.db.plan(dict(self.cfg,interfaceAlias='Renamed'),[dict(guid=self.guid,alias='Renamed',ip=self.cfg['listenIp'])])
        self.assertEqual(renamed['items'][0]['change'], 'renamed')
        self.guid = 'c598d1aa-d903-4496-83de-5eb2ec17c503'
        self.assertEqual(self.plan()['items'][0]['change'], 'recreated')
        self.db.observe(self.cfg, self.audit('foreign'))
        self.assertEqual(len(self.plan()['items']), 2)
        self.assertEqual(self.plan()['items'][0]['rules'][1]['owner'], 'foreign')
        self.assertNotIn('dont-store', self.path.read_text('utf8'))
        self.assertNotIn('never-persist', self.path.read_text('utf8'))

    def test_interruption_reopens_pending_and_audit_resolves_only_the_same_target(self):
        self.db.observe(self.cfg, self.audit())
        self.db.begin(self.cfg, 'harden')
        self.db = DeploymentHistory(self.path)
        self.assertEqual(self.plan()['pending']['action'], 'harden')
        with self.assertRaises(ValueError):
            self.db.begin(dict(self.cfg, guestIp="192.168.163.21"), 'undo-host')
        self.assertEqual(self.plan()['pending']['guest'], self.cfg['guestIp'])
        self.db.observe(self.cfg, dict(ok=False))
        self.assertIsNotNone(self.plan()['pending'])
        self.db.observe(self.cfg, self.audit())
        self.assertIsNone(self.plan()['pending'])
        with patch('deploy.history.atomic_write', side_effect=AssertionError('duplicate journal write')):
            self.db.observe(self.cfg, self.audit())

    def test_corrupt_and_invalid_snapshots_never_replace_a_valid_file(self):
        self.db.observe(self.cfg, self.audit())
        before = self.path.read_bytes()
        invalid = self.audit()
        invalid['deployment']['rules'][0]['name'] = 'other-software'
        with self.assertRaises(ValueError):
            self.db.observe(self.cfg, invalid)
        self.assertEqual(before, self.path.read_bytes())
        self.path.write_bytes(b'{')
        self.db = DeploymentHistory(self.path)
        self.assertTrue(self.plan()['warning'])
        with self.assertRaises(ValueError):
            self.db.begin(self.cfg, 'harden')
        self.assertEqual(self.path.read_bytes(), b'{')
