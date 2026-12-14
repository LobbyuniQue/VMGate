"""Damaged data and unreadable profiles must never enter a save flow."""
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
import domain_policy
import settings
from controller import Controller, RevisionConflict
from test_control import FakeDeploy, FakeEngine
from test_expiry import enroll


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def open(self):
        c = Controller(self.folder, FakeDeploy(), FakeEngine, background=False)
        self.addCleanup(c.close)
        return c

    def test_missing_domain_table_preserves_profile_pairing_and_receipt_until_recheck(self):
        first = self.open()
        first.config["guestIp"] = "192.168.163.22"
        first.config["customRules"] = [dict(domain="docs.example.org", enabled=True)]
        enroll(first)
        settings.save(first.config_path, first.config, first.pairing)
        before = first.config_path.read_bytes(), first.receipt_path.read_bytes()
        with patch.object(domain_policy, "ASSET", self.folder/"missing.txt"):
            c = self.open()
            s = c.state()
            self.assertIn("域名库", s["profileError"])
            self.assertFalse(s["status"]["running"])
            revision = s["revision"]
            draft = s["config"]
            draft["upstream"]["port"] = 8889
            for action, data in (("preview", dict(target="save",draft=draft)), ("save",draft),
                                 ("save-rules",dict(customRules=[],allowedRuleIds=[])),
                                 ("region",dict(enabled=False)), ("kit",{}), ("start",{}),
                                 ("recheck-data",{})):
                with self.subTest(action=action), self.assertRaises(ValueError):
                    c.perform(action, dict(data,revision=revision))
            self.assertTrue(c.profile_error)
            self.assertEqual(before, (c.config_path.read_bytes(), c.receipt_path.read_bytes()))
        c.perform("recheck-data", dict(revision=revision))
        self.assertFalse(c.profile_error)
        self.assertEqual(c.pairing, first.pairing)
        self.assertEqual(c.config, first.config)
        self.assertTrue(c.state()["verification"]["guest"]["ok"])
        self.assertFalse(c.state()["status"]["running"])
        self.assertEqual(before, (c.config_path.read_bytes(), c.receipt_path.read_bytes()))
        with self.assertRaises(RevisionConflict):
            c.perform("save", dict(draft,revision=revision))

    def test_broken_config_stays_read_only_even_when_both_tables_are_valid(self):
        path = self.folder / "config.json"
        path.write_bytes(b"{")
        c = self.open()
        for action in ["save", "recheck-data"]:
            with self.assertRaises(ValueError):
                c.perform(action, dict(revision=c.revision, **(c.config if action=="save" else {})))
        self.assertTrue(c.profile_error)
        self.assertEqual(path.read_bytes(), b"{")
        path.unlink()
        with self.assertRaises(ValueError):
            c.perform("recheck-data", dict(revision=c.revision))
        self.assertFalse(path.exists())
        self.assertTrue(c.profile_error)

    def test_panel_recovery_is_scoped_and_leaves_repaired_guest_locked(self):
        path = self.folder / "config.json"
        path.write_bytes(b"{")
        c = self.open()
        self.assertTrue(c.state()["profileError"])
        old_revision = c.revision
        settings.save(path, dict(settings.DEFAULT, guestIp="192.168.163.28"), "A"*24)
        original = path.read_bytes()
        panel = app.LocalPanel(c)
        self.addCleanup(panel.server_close)
        threading.Thread(target=panel.serve_forever, daemon=True).start()
        self.addCleanup(panel.shutdown)

        def request(**data):
            conn = http.client.HTTPConnection("127.0.0.1", panel.server_port, timeout=4)
            try:
                conn.request("POST", "/api/recheck-data", json.dumps(data), {
                    "Cookie": panel.session_name + "=" + panel.cookie,
                    "Content-Type": "application/json", "X-VMGate-Token": panel.token})
                response = conn.getresponse()
                return response.status, json.loads(response.read())
            finally:
                conn.close()

        self.assertEqual(request()[0], 409)
        self.assertEqual(request(revision=old_revision, id="default")[0], 400)
        self.assertTrue(c.profile_error)
        status, result = request(revision=old_revision)
        self.assertEqual(status, 200)
        state = result["state"]
        self.assertFalse(state["profileError"])
        self.assertEqual(state["config"]["guestIp"], "192.168.163.28")
        self.assertFalse(state["status"]["running"])
        self.assertFalse(state["status"]["online"])
        self.assertEqual(request(revision=old_revision)[0], 409)
        self.assertEqual(path.read_bytes(), original)

    def test_policy_failure_reports_the_correct_asset_and_keeps_listener_off(self):
        c = self.open()
        with patch.object(domain_policy, "ASSET", self.folder/"missing.txt"):
            with self.assertRaisesRegex(ValueError, "地区域名库"):
                c.perform("probe", {})
            self.assertTrue(c.country["ready"])
            self.assertFalse(c.domain_info["ready"])
        c.perform("recheck-data", dict(revision=c.revision))
        self.assertTrue(c.domain_info["ready"])
        c.db_path = self.folder/"missing.csv"
        with self.assertRaisesRegex(ValueError, "IP 地区库"):
            c.perform("probe", {})
        self.assertFalse(c.engine.live)
        self.assertFalse(c.config_path.exists())
