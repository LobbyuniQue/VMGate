import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from controller import RevisionConflict
from experimental import g7_setup as setup


@unittest.skipUnless(os.name == "nt", "G7 is Windows-only")
class PairingTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.vm = dict(name="Test guest", vm="a"*64, mac="020000001234")
        self.nic = dict(device="vmnet1", alias="VMnet1", platform="VMware", hostOnly=True, up=True,
                        ip="172.19.2.1", prefix=24, index=7, guid="11111111-1111-1111-1111-111111111111")
        self.inventory = dict(ok=True, interfaces=[self.nic])
        self.lease = dict(id="staticLease", ok=True)
        self.audit = dict(ok=False, checks=[self.lease], adapterIdentity=self.nic)
        def mock(obj, name, **kw):
            p = patch.object(obj, name, **kw)
            self.addCleanup(p.stop)
            return p.start()
        mock(setup.kit, "host_inventory", return_value=self.inventory)
        self.machine = mock(setup.identity, "running_machine", return_value=self.vm)
        self.peer = mock(setup.identity, "neighbor", return_value=None)
        self.host = mock(setup.Deployment, "audit_host", return_value=self.audit)
        self.panel = setup.open_panel(self.root, background=False)
        self.addCleanup(self.panel.close)

    def action(self, command, **kwargs):
        return self.panel.perform(command, dict(revision=self.panel.state()["revision"], **kwargs))

    def test_only_current_vm_and_valid_ip_can_enroll(self):
        with self.assertRaises(ValueError):
            self.action("enroll-g7", guestIp="172.19.2.21")
        stale = self.panel.state()["revision"]
        self.action("detect-g7")
        s = self.panel.state()
        self.assertNotIn(self.vm["mac"], json.dumps(s))
        self.assertEqual(s["detected"]["suggestedIp"], "172.19.2.21")
        with self.assertRaises(RevisionConflict):
            self.panel.perform("enroll-g7", dict(revision=stale, guestIp="172.19.2.21"))
        for guest in ("172.19.2.1", "172.19.3.20", "172.19.2.255", False, 5):
            with self.subTest(guest=guest), self.assertRaises(ValueError):
                self.action("enroll-g7", guestIp=guest)
        self.lease.update(ok=False, detail="occupied")
        with self.assertRaisesRegex(ValueError, "occupied"):
            self.action("enroll-g7", guestIp="172.19.2.21")
        self.lease["ok"] = True
        self.peer.return_value = "020000009999"
        with self.assertRaises(ValueError):
            self.action("enroll-g7", guestIp="172.19.2.21")
        self.machine.return_value = dict(self.vm, vm="b"*64)
        with self.assertRaises(RevisionConflict):
            self.action("enroll-g7", guestIp="172.19.2.21")
        self.assertFalse((self.root/"paired").exists())

    def test_last_moment_replacement_is_not_published(self):
        self.action("detect-g7")
        self.machine.side_effect = [self.vm, dict(self.vm, vm="b"*64)]
        with self.assertRaises(ValueError):
            self.action("enroll-g7", guestIp="172.19.2.21")
        self.assertFalse((self.root/"paired").exists())

    def test_interrupted_staging_survives_reopen_without_becoming_the_pairing(self):
        self.panel.close()
        legacy = self.root/"tmp12x_5678"/"paired"
        legacy.mkdir(parents=True)
        (legacy/"config.json").write_bytes(b"old config")
        (legacy/"tmp12345678").write_bytes(b"in progress")
        partial = self.root/".g7-stage-12345678"
        partial.mkdir()
        self.panel = setup.open_panel(self.root, background=False)
        self.addCleanup(self.panel.close)
        self.assertTrue(self.panel.web_guest_setup)
        self.action("detect-g7")
        self.action("enroll-g7", guestIp="172.19.2.21")
        actual = self.panel.actual
        self.assertFalse(actual.online)
        self.panel.close()
        reopened = setup.open_panel(self.root, background=False)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.pairing, actual.pairing)
        self.assertTrue(partial.is_dir())
        self.assertEqual((legacy/"config.json").read_bytes(), b"old config")
        self.assertEqual((legacy/"tmp12345678").read_bytes(), b"in progress")

    def test_temporary_name_alone_never_authorizes_an_unknown_directory(self):
        empty_root = self.root/"unknown"
        (empty_root/"tmp12345678").mkdir(parents=True)
        with self.assertRaises(ValueError):
            setup.open_panel(empty_root, background=False)
        (empty_root/".g7-panel").write_bytes(b"foreign data")
        with self.assertRaises(ValueError):
            setup.open_panel(empty_root, background=False)
        self.assertEqual((empty_root/".g7-panel").read_bytes(), b"foreign data")
        (empty_root/".g7-panel").write_bytes(b"1")
        unknown = empty_root/"tmp12345678"/"paired"/"user.txt"
        unknown.parent.mkdir()
        unknown.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            setup.open_panel(empty_root, background=False)
        self.assertEqual(unknown.read_bytes(), b"keep")

    def test_existing_pairing_is_never_replaced_after_detection(self):
        self.action("detect-g7")
        existing = self.root/"paired"
        existing.mkdir()
        (existing/"user.txt").write_bytes(b"keep")
        with self.assertRaises(ValueError):
            self.action("enroll-g7", guestIp="172.19.2.21")
        self.assertEqual([p.name for p in existing.iterdir()], ["user.txt"])
        self.assertEqual((existing/"user.txt").read_bytes(), b"keep")

    def test_first_run_locked_reopen_and_kit(self):
        self.action("detect-g7")
        self.action("enroll-g7", guestIp="172.19.2.21")
        panel = self.panel
        self.assertFalse(panel.web_guest_setup)
        state = panel.state()
        self.assertIsNone(state["proxy"]["upstream"]["port"])
        self.assertFalse(state["status"]["online"])
        self.assertFalse(state["modeSwitch"]["paired"])
        c = panel.actual
        self.assertTrue(c.config["blockRegions"])
        with self.assertRaises(ValueError):
            self.action("g7-kit")
        with self.assertRaises(ValueError):
            self.action("enroll-g7", guestIp="172.19.2.22")
        self.audit.update(ok=True)
        c.verification["host"] = self.audit
        data = self.action("g7-kit")
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            self.assertIn("VMGate-Guest-Remove-G7.zip", bundle.namelist())
            target = json.loads(bundle.read("gateway.json"))
            self.assertEqual(target["pairingId"], c.pairing)
            self.assertNotIn("upstream", target)
        self.machine.return_value = dict(self.vm, vm="b"*64)
        with self.assertRaises(ValueError):
            self.action("g7-kit")
        panel.close()
        reopened = setup.open_panel(self.root, background=False)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.pairing, c.pairing)
        self.assertFalse(reopened.online)

    def test_unknown_classic_profile_and_ambiguous_inventory(self):
        self.inventory["interfaces"].append(dict(self.nic))
        with self.assertRaises(ValueError):
            self.action("detect-g7")
        self.assertIsNone(self.panel.state()["detected"])
        file = self.root/"config.json"
        file.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            setup.open_panel(self.root, background=False)
        self.assertEqual(file.read_bytes(), b"keep")
