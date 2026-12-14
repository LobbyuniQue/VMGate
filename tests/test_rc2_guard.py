import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller import Controller, RevisionConflict
from deploy import identity
from test_control import FakeDeploy, FakeEngine
from test_expiry import enroll


ADAPTER = dict(platform="VMware", device="vmnet1", index=4,
               guid="1e58eac0-18b9-4008-a880-d503454e02ee")
VM = dict(name="Development", mac="005056112233", vm="vm-a")


class Host(FakeDeploy):
    def audit_host(self, cfg):
        return {**super().audit_host(cfg), "adapterIdentity":dict(ADAPTER)}


class GuestIdentity(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.now = 10.
        self.clock = lambda:self.now
        self.c = Controller(self.folder, Host(), FakeEngine, False, clock=self.clock)
        self.addCleanup(self.c.close)
        self.vm = self.enterContext(patch.object(identity, "running_machine", return_value=VM))
        self.arp = self.enterContext(patch.object(identity, "neighbor", return_value=VM["mac"]))
        self.receipt = enroll(self.c)

    def perform(self, action, **fields):
        rev = self.c._start_revision() if action == "start" else self.c.revision
        return self.c.perform(action, {"revision":rev, **fields})

    def bind(self):
        self.perform("identify")
        preview = self.c.state()["identity"]["preview"]
        self.assertEqual(preview["name"], "Development")
        self.assertNotIn("vm-a", json.dumps(preview))
        self.assertNotIn("mac", preview)
        self.perform("bind", candidate=preview["token"])

    def test_start_binding_and_receipt_end_the_previous_report_window(self):
        self.bind()
        for action in ("guest", "bind", "start"):
            self.perform("checkup")
            challenge = self.c._check_id
            if action == "guest":
                self.perform(action, receipt=self.receipt)
            elif action == "bind":
                self.bind()
            else:
                self.perform(action)
            self.assertIsNone(self.c.state()["checkup"])
            self.assertIsNone(self.c._check_id)
            with self.assertRaises(ValueError):
                self.perform("guest-test", report=self.report(challenge))
        self.assertTrue(self.c.engine.live)
        self.perform("stop")
        self.perform("checkup")
        self.perform("guest-test", report=self.report(self.c._check_id))
        self.perform("start")
        self.assertIsNone(self.c.state()["guestTest"])

    def test_an_explicit_replacement_requires_a_new_guest_pairing(self):
        self.bind()
        before = self.c.pairing
        cfg = self.c.config.copy()
        self.vm.return_value = dict(VM, vm="different")
        self.perform("identify")
        preview = self.c.state()["identity"]["preview"]
        self.assertTrue(preview["replacement"])
        self.perform("bind", candidate=preview["token"])
        self.assertNotEqual(before, self.c.pairing)
        self.assertEqual(cfg, self.c.config)
        with self.assertRaises(ValueError):
            self.perform("guest", receipt=self.receipt)
        with self.assertRaises(ValueError):
            self.perform("start")
        reopened = Controller(self.folder, Host(), FakeEngine, False)
        self.addCleanup(reopened.close)
        self.assertFalse(reopened.state()["verification"]["guest"]["ok"])
        enroll(reopened)
        reopened.perform("start", {"revision":reopened._start_revision()})
        self.assertTrue(reopened.engine.live)

    def test_no_default_fallback_after_profile_config_loss(self):
        self.perform("create-profile", name="other", guestIp="192.168.163.33")
        key = self.c.state()["profiles"]["items"][1]["id"]
        self.perform("select-profile", id=key)
        self.c.config_path.unlink()
        reopened = Controller(self.folder, Host(), FakeEngine, False)
        self.addCleanup(reopened.close)
        self.assertTrue(reopened.state()["identity"]["error"])
        with self.assertRaises(ValueError):
            reopened.perform("kit", {})
        self.assertFalse(reopened.config_path.exists())

    def test_diagnostic_report_cannot_clear_hold_after_restart_without_new_receipt(self):
        self.bind()
        self.perform("start")
        self.perform("checkup")
        bad = self.report(self.c._check_id, True)
        bad["boundary"] = False
        self.perform("guest-test", report=bad)
        reopened = Controller(self.folder, Host(), FakeEngine, False)
        self.addCleanup(reopened.close)
        self.assertTrue(reopened.state()["diagnosticHold"])
        self.assertFalse(reopened.state()["verification"]["guest"]["ok"])
        revision = reopened.revision
        reopened.perform("checkup", {"revision":revision})
        reopened.perform("guest-test", {"revision":revision, "report":self.report(reopened._check_id)})
        self.assertFalse(reopened.state()["verification"]["guest"]["ok"])
        self.assertFalse(reopened.state()["diagnosticHold"])
        rebooted = Controller(self.folder, Host(), FakeEngine, False)
        self.addCleanup(rebooted.close)
        self.assertFalse(rebooted.state()["verification"]["guest"]["ok"])
        with self.assertRaises(ValueError):
            rebooted.perform("start", {"revision":rebooted._start_revision()})

    def test_vm_change_while_downloading_locked_check_kit_is_rejected(self):
        self.bind()
        self.perform("checkup")
        self.vm.return_value = dict(VM, vm="different")
        with self.assertRaises(ValueError):
            self.perform("check-kit")
        self.assertFalse(self.c.engine.live)

    def test_legacy_actions_do_not_run_against_a_different_profile(self):
        previous = self.c.revision
        self.perform("create-profile", name="two", guestIp="192.168.163.33")
        for action in ("guest","kit","probe","audit"):
            for stale in ({}, {"revision":previous}):
                with self.subTest(action=action, stale=stale), self.assertRaises(RevisionConflict):
                    self.c.perform(action, stale)
        self.perform("guest", receipt=self.receipt)
        self.assertTrue(self.c.verification["guest"]["ok"])
        self.assertTrue(self.perform("kit"))
        self.c.perform("stop", {})
    def test_binding_persists_without_touching_receipt_or_config(self):
        originals = [self.c.receipt_path.read_bytes(), self.c.config_path.read_bytes()]
        with self.assertRaises(ValueError):
            self.perform("start")
        self.assertFalse(self.c.engine.live)
        self.bind()
        self.assertEqual(originals, [self.c.receipt_path.read_bytes(), self.c.config_path.read_bytes()])
        reopened = Controller(self.folder, Host(), FakeEngine, False)
        self.addCleanup(reopened.close)
        self.assertFalse(reopened.state()["status"]["online"])
        self.assertEqual(reopened.state()["identity"]["name"], "Development")
        self.vm.return_value = dict(VM, vm="different")
        with self.assertRaises(ValueError):
            reopened.perform("start", {"revision":reopened._start_revision()})
        self.assertFalse(reopened.engine.live)

    def test_confirmation_expiry_and_selection_race(self):
        self.perform("identify")
        token = self.c.state()["identity"]["preview"]["token"]
        self.now += 125
        with self.assertRaises(ValueError):
            self.perform("bind", candidate=token)
        self.perform("identify")
        token = self.c.state()["identity"]["preview"]["token"]
        self.vm.return_value = dict(VM, name="same IP", vm="other")
        with self.assertRaises(ValueError):
            self.perform("bind", candidate=token)
        self.assertFalse(self.c._vm_path.exists())

    def test_recheck_after_slow_start_and_lock_before_traffic(self):
        self.bind()
        self.vm.side_effect = [VM, dict(VM, vm="different")]
        with self.assertRaises(ValueError):
            self.perform("start")
        self.assertFalse(self.c.engine.live)
        self.assertFalse(self.c.engine.admit_gate())

    def test_peer_check_revokes_before_admission_and_worker_closes_old_connections(self):
        self.bind()
        self.perform("start")
        self.assertTrue(self.c.engine.peer_gate())
        self.arp.return_value = "005056998877"
        stopped = threading.Event()
        stop = self.c.engine.stop
        self.c.engine.stop = lambda:(stop(), stopped.set())
        self.assertFalse(self.c.engine.peer_gate())
        self.assertFalse(self.c.engine.admit_gate())
        self.assertTrue(stopped.wait(2))
        self.assertFalse(self.c.engine.live)

    def test_identity_worker_loss_or_late_answer_locks(self):
        self.bind()
        self.perform("start")
        self.vm.side_effect = identity.IdentityError("missing VM")
        self.c._renew_vm()
        self.assertFalse(self.c.engine.live)
        self.vm.side_effect = None
        self.perform("start")
        self.now += identity.LIVE_SECONDS
        self.assertFalse(self.c.engine.admit_gate())
        self.c._renew_vm()
        self.assertFalse(self.c.engine.live)

    def test_expiry_guard_independent_of_maintenance(self):
        self.bind()
        self.perform("start")
        self.now += identity.LIVE_SECONDS + 1
        with self.c.operation:
            self.assertTrue(self.c.expire_if_due())
        self.assertFalse(self.c.engine.live)

    def test_isolated_profiles_unique_addresses_and_stale_revision(self):
        self.bind()
        self.perform("start")
        with self.assertRaises(ValueError):
            self.perform("create-profile", name="other", guestIp="192.168.163.33")
        self.perform("stop")
        with self.assertRaises(ValueError):
            self.perform("create-profile", name="other", guestIp=self.c.config["guestIp"])
        before = self.c.config_path.read_bytes()
        self.perform("create-profile", name="other", guestIp="192.168.163.33")
        new_id = self.c.state()["profiles"]["items"][1]["id"]
        old = self.c._start_revision()
        self.perform("select-profile", id=new_id)
        self.assertFalse(self.c.verification["guest"]["ok"])
        self.assertFalse(self.c.state()["identity"]["name"])
        self.assertIsNone(self.c.config["secondHop"])
        self.assertTrue(self.c.config["blockRegions"])
        self.assertFalse(self.c.config["allowedRuleIds"])
        with self.assertRaises(ValueError):
            self.c.perform("guest", {"receipt":self.receipt})
        with self.assertRaises(RevisionConflict):
            self.c.perform("start", {"revision":old})
        with self.assertRaises(ValueError):
            self.c.perform("save", dict(self.c.config, guestIp="192.168.163.20", revision=self.c.revision))
        self.perform("select-profile", id="default")
        self.assertEqual(before, self.c.config_path.read_bytes())
        self.assertTrue(self.c.verification["guest"]["ok"])
        self.assertEqual(self.c.state()["identity"]["name"], "Development")
        self.assertFalse(self.c.engine.live)

    def test_locked_tcp_results_never_confirm_a_listening_or_ambiguous_gateway(self):
        self.bind()
        for outcome in ("refused", "timeout", "connected"):
            self.perform("checkup")
            report = self.report(self.c._check_id)
            for invalid in ({"tcp":"unknown"}, {"tcp":"connected", "connect":0, "code":28, "https":0}):
                with self.assertRaises(ValueError):
                    self.perform("guest-test", report=dict(report, gateway=invalid))
            self.perform("guest-test", report=dict(report, gateway={"tcp":outcome}))
            self.assertEqual(self.c.guest_test["passed"], outcome != "connected")
            self.assertFalse(self.c.engine.live)
        self.assertTrue(self.c.state()["diagnosticHold"])
        self.assertFalse(self.c.state()["verification"]["guest"]["ok"])

    def test_report_kit_reuse_and_no_secrets(self):
        self.bind()
        self.perform("checkup")
        with zipfile.ZipFile(io.BytesIO(self.perform("check-kit"))) as z:
            self.assertEqual(set(z.namelist()), {"check.json","guest-check.ps1","Windows-Check.cmd"})
            self.assertNotIn(self.c.pairing.encode(), z.read("check.json"))
            spec = json.loads(z.read("check.json"))
            self.assertNotIn("upstream", spec)
            self.assertFalse(spec["online"])
            self.assertNotIn(b"VMGATE_SHARED", z.read("guest-check.ps1"))
            self.assertNotIn(b"Set-Net", z.read("guest-check.ps1"))
        with self.assertRaises(ValueError):
            self.perform("guest-test", report=self.report("mismatch"))
        self.perform("guest-test", report=self.report(spec["challenge"]))
        self.assertTrue(self.c.guest_test["passed"])
        self.assertIsNone(self.c.guest_test["checks"]["mo"])
        with self.assertRaises(ValueError):
            self.perform("guest-test", report=self.report(spec["challenge"]))
        self.perform("checkup")
        self.now += 601
        with self.assertRaises(ValueError):
            self.perform("check-kit")

    def report(self, challenge, online=False):
        data = dict(schema=1, challenge=challenge, adapter=True, boundary=True, proxy=True, dns=True,
                    checkedAt=datetime.now(timezone.utc).isoformat(),
                    gateway=dict(connect=0,https=0,code=7))
        if online:
            data["gateway"] = dict(connect=200,https=200,code=0)
            for region in ("cn", "hk", "mo"):
                data[region] = dict(connect=403,https=0,code=56)
        return data

    def test_missing_host_evidence_fails_and_no_guest_report_can_start_the_listener(self):
        self.bind()
        self.perform("start")
        self.perform("checkup")
        self.perform("guest-test", report=self.report(self.c._check_id, True))
        self.assertFalse(self.c.engine.live)
        self.assertTrue(self.c._hold_path.exists())
        with self.assertRaises(ValueError):
            self.perform("start")
        self.perform("checkup")
        self.perform("guest-test", report=self.report(self.c._check_id))
        self.assertFalse(self.c.engine.live)
        self.assertFalse(self.c._hold_path.exists())
        self.assertFalse(self.c.verification["guest"]["ok"])

    def test_trusted_region_denials_and_guest_clock(self):
        self.bind()
        self.perform("start")
        self.perform("checkup")
        data = self.report(self.c._check_id, True)
        data["checkedAt"] = "2001-01-01T00:00:00Z"
        for domain in ("www.baidu.com","www.gov.hk","www.gov.mo"):
            self.c.engine_event(dict(kind="deny", host=domain, message="目标域名属于已封锁地区 CN/HK/MO"))
        self.perform("guest-test", report=data)
        self.assertTrue(self.c.guest_test["passed"])
        self.assertTrue(self.c.guest_test["clockSkew"])
        self.assertTrue(self.c.engine.live)


class VMXTests(unittest.TestCase):
    sample = b'''displayName = "demo"
uuid.bios = "56 4d 11 12 23 34 11 11-22 33 44 55 66 77 88 99"
ethernet0.connectionType = "custom"
ethernet0.vnet = "VMnet1"
ethernet0.addressType = "generated"
ethernet0.generatedAddress = "00:50:56:00:01:02"
ethernet0.present = "TRUE"
'''
    def test_vm_identity_and_adapter_scope(self):
        sample = identity.parse_vmx(self.sample, "a", "vmnet1")
        self.assertNotEqual(sample["vm"], identity.parse_vmx(self.sample, "b", "vmnet1")["vm"])
        for invalid in (self.sample+b'ethernet1.present = "TRUE"', self.sample.replace(b"VMnet1",b"vmnet2"),
                        self.sample.replace(b"custom", b"nat"), self.sample.replace(b"custom", b"bridged"),
                        self.sample.replace(b"uuid.bios", b"uuid.invalid"), self.sample+b'ethernet0.vnet = "vmnet1"'):
            with self.assertRaises(ValueError):
                identity.parse_vmx(invalid, "a", "vmnet1")
