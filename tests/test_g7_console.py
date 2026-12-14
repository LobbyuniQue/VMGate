"""G7 host console checks. No VM, packet transmission or policy writes."""
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experimental import g7
from experimental.g7_console import G7Controller
from deploy import identity
import settings


@unittest.skipUnless(os.name == "nt", "Windows G7 profile")
class ConsoleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        cfg = dict(settings.DEFAULT, upstream=dict(settings.DEFAULT["upstream"], port=12450))
        t = g7.spec(cfg, "020000001234")
        self.receipt = dict(schema=2, mode=t["mode"], pairingId=t["pairingId"],
                            guestIp=t["guest"], listenIp=t["gateway"], prefix=t["prefix"],
                            mac=t["mac"], installed=True, platform="Windows", guestBuild=7,
                            checkedAt=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            proxyEnabled=False, tcp=[53, 80, 443], udp=[53],
                            dns=t["gateway"], defaultRoute=False)
        settings.save(root/"config.json", cfg, t["pairingId"])
        identity.save(root/"vmware-binding.json", dict(name="guest", binding="1"*64))
        (root/"g7.json").write_text(json.dumps(dict(target=t, guid="test")), encoding="utf8")
        self.ctrl = G7Controller(root, background=False)
        self.addCleanup(self.ctrl.close)

    def test_expiry_locks_even_with_live_link(self):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        self.assertTrue(c.state()["verification"]["guest"]["ok"])
        self.assertNotIn(self.receipt["pairingId"], json.dumps(c.state()))
        c.online = True
        c.deadlines = dict(host=c.clock()+60, upstream=c.clock()+60)
        self.assertTrue(c._admit())
        c.expires = c.clock()-1
        self.assertFalse(c._admit())
        self.assertTrue(c.expire_if_due())
        self.assertFalse(c.state()["verification"]["guest"]["ok"])
        self.assertFalse(c.online)

    def test_classic_operations_and_wrong_receipts_are_denied(self):
        c = self.ctrl
        for key in ("region", "save", "kit", "bind", "save-rules", "select-profile"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                c.perform(key, {"revision": c.revision})
        self.assertTrue(c.config["blockRegions"])
        for bad in (dict(guestBuild=6), dict(schema=1), dict(defaultRoute=True), dict(mac="020000001235")):
            with self.assertRaises(ValueError):
                c.accept_receipt(dict(self.receipt, **bad))
        with patch.object(c.engine, "start") as start:
            with self.assertRaises(ValueError):
                c.perform("start", {"revision": c.revision})
            start.assert_not_called()

    def test_identity_and_maintenance(self):
        c = self.ctrl
        with patch.object(c.deploy, "call") as call:
            with self.assertRaises(ValueError):
                c.perform("harden", {"revision": c.revision})
            call.assert_not_called()
        with patch("controller.Controller._confirm_vm", return_value={"device": "vmnet1", "mac": "fake"}):
            with self.assertRaises(identity.IdentityError):
                c._confirm_vm(c.config, c.epoch)
