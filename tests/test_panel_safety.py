"""Exercise maintenance decisions without calling Windows networking tools."""
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
from controller import Controller, RevisionConflict
from deploy import kit
from test_control import FakeDeploy, FakeEngine


class PanelSafetyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.c = Controller(self.folder, FakeDeploy(), FakeEngine, False)
        self.addCleanup(self.c.close)

    def test_stale_start_and_maintenance_cannot_act_on_changed_target(self):
        c = self.c
        old = c.revision
        c.perform("save", dict(c.config, revision=old, guestIp="192.168.163.35"))
        c.deploy.harden_host = Mock(return_value=dict(ok=True))
        c.deploy.undo_host = Mock(return_value=dict(ok=True))
        for name in ("start", "harden", "undo-host"):
            for payload in ({}, {"revision":old}):
                with self.subTest(action=name, draft=bool(payload)), self.assertRaises(RevisionConflict):
                    c.perform(name, payload)
        c.deploy.harden_host.assert_not_called()
        c.deploy.undo_host.assert_not_called()
        c.perform("stop", {})
        self.assertFalse(c.online)

    @unittest.skipUnless(os.name == "nt", "Windows deployment journal")
    def test_conflict_or_journal_io_precedes_host_changes(self):
        c = self.c
        c.deploy = kit
        with patch.object(kit, "harden_host", return_value={"ok":False}) as harden, \
             patch.object(kit, "undo_host", return_value={"ok":False}) as undo:
            for action in ("harden","undo-host"):
                for exc in (ValueError("pending target"), OSError("storage unavailable")):
                    with patch.object(c.history, "begin", side_effect=exc), self.assertRaises(ValueError):
                        c.perform(action, {"revision":c.revision})
            harden.assert_not_called()
            undo.assert_not_called()
            self.assertTrue(c.state()["historyError"])

    @unittest.skipUnless(os.name == "nt", "Windows deployment journal")
    def test_undo_must_have_evidence_and_durable_record(self):
        c = self.c
        c.deploy = kit
        with patch.object(c.history,"begin"), patch.object(kit,"undo_host") as undo:
            for result in (dict(ok=True), dict(ok=True,operation="undo-host",deployment={"rules":[]})):
                undo.return_value = result
                with patch.object(c.history, "observe", side_effect=OSError("storage unavailable")), \
                        self.assertRaises(ValueError):
                    c.perform("undo-host",{"revision":c.revision})
                self.assertTrue(c.state()["historyError"])
                self.assertFalse(c.state()["verification"]["host"]["ok"])

    def test_untrusted_exception_text_not_exposed_by_panel(self):
        self.c.engine.probe = Mock(side_effect=ValueError("probe https://example.invalid/?token=do-not-log"))
        server = app.LocalPanel(self.c)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        conn = http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=3)
        self.addCleanup(conn.close)
        conn.request("POST","/api/probe",b"{}",{
            "Cookie":server.session_name+"="+server.cookie, "Content-Type":"application/json",
            "X-VMGate-Token":server.token})
        response = conn.getresponse()
        data = json.loads(response.read())
        self.assertEqual(response.status,400)
        self.assertFalse("do-not-log" in json.dumps(data), "raw link in panel error")

    def test_close_joins_engine_and_rejects_queued_actions(self):
        c = Controller(self.folder, FakeDeploy(), background=False)
        self.addCleanup(c.engine.close)
        c.close()
        self.assertFalse(c.engine._thread.is_alive())
        self.assertTrue(c.engine._loop.is_closed())
        c.close()
        with self.assertRaises(ValueError):
            c.perform("probe",{})
