"""G7 host console checks. No VM, packet transmission or policy writes."""
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import sys
import threading
import tempfile
import unittest
import zipfile
from unittest.mock import patch
from functools import lru_cache

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experimental import g7, g7_switch
from experimental.g7_console import G7Controller
from deploy import identity
import settings
import mihomo
from controller import RevisionConflict
from core import Countries


@lru_cache(maxsize=1)
def _countries(path):
    return Countries(path)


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
        self.assertEqual(c.state()["lastLock"]["lockReason"], "receiptExpired")
        self.assertFalse(c.online)

    def timed(self):
        self.base = 1800000000
        self.wall, self.tick = self.base, 10000
        self.ctrl.clock = lambda: self.tick
        self.enterContext(patch("experimental.g7_console.time")).time.side_effect = lambda: self.wall
        return self.ctrl

    def at(self, seconds):
        stamp = datetime.fromtimestamp(self.base + seconds, timezone.utc)
        return dict(self.receipt, checkedAt=stamp.strftime("%Y-%m-%dT%H:%M:%SZ"))

    def advance(self, seconds):
        self.wall += seconds
        self.tick += seconds

    def reopen(self):
        self.ctrl.close()
        self.ctrl = G7Controller(self.ctrl.directory, background=False, clock=lambda: self.tick)
        self.addCleanup(self.ctrl.close)
        self.assertFalse(self.ctrl.online)
        return self.ctrl

    def test_900_second_receipt_locks_rejects_reuse_then_requires_manual_start(self):
        c = self.timed()
        receipt = self.at(0)
        c.accept_receipt(receipt)
        c.online = True
        c.deadlines = dict(host=c.clock() + 1200, upstream=c.clock() + 1200)
        self.advance(899)
        self.assertTrue(c._admit())
        self.advance(1)
        self.assertFalse(c._admit())
        self.assertTrue(c.expire_if_due())
        self.assertFalse(c.online)
        self.assertEqual(c.state()["lastLock"]["lockReason"], "receiptExpired")
        with self.assertRaises(ValueError):
            c.accept_receipt(receipt)
        with self.assertRaisesRegex(ValueError, "G7 回执"):
            c.perform("start", {"revision": c._start_revision()})
        c.accept_receipt(self.at(900))
        self.assertFalse(c.online)
        self.assertFalse(c._admit())
        self.assertEqual(c.state()["remaining"], 900)

        # Exercise real controller admission and explicit start. Keep all I/O simulated.
        def audit(cfg):
            c.deadlines["host"] = c.clock() + 60
            return {"ok": True}

        view = dict(running=True, modeReady=True, ingressMode=c.engine.desired_mode)
        with patch.object(c, "audit", audit), patch.object(c, "_confirm_vm", return_value=None), \
                patch.object(c, "_sample_link", return_value=None), patch.object(c, "_require_region_data"), \
                patch.object(c.engine, "start", return_value=dict(exitCountry="US")) as start, \
                patch.object(c.engine, "wait_mode"), patch.object(c.engine, "status", return_value=view):
            c.perform("start", {"revision": c._start_revision()})
            start.assert_called_once()
            self.assertTrue(c.online)
            self.assertTrue(c._admit())
            self.advance(900)
            self.assertFalse(c._admit())

    def test_receipt_positive_skew_duplicate_and_restart_keep_first_deadline(self):
        c = self.timed()
        receipt = self.at(119)
        c.accept_receipt(receipt)
        self.assertEqual(c.state()["remaining"], 900)
        fixed = c.expires, c.wall_deadline, c.receipt_path.read_bytes(), c._start_revision()
        self.advance(119)
        with patch.object(settings, "atomic_write") as write:
            result = c.perform("guest", dict(receipt=receipt, revision=c.revision))
            self.assertIn("截止时间不变", result)
            write.assert_not_called()
        self.assertEqual(fixed, (c.expires, c.wall_deadline, c.receipt_path.read_bytes(), c._start_revision()))
        c = self.reopen()
        self.assertEqual(c.state()["remaining"], 781)
        self.advance(781)
        self.assertFalse(c._fresh())
        for restart in (False, True):
            instance = self.reopen() if restart else c
            with self.assertRaises(ValueError):
                instance.accept_receipt(receipt)
            self.assertFalse(instance.state()["verification"]["guest"]["ok"])
        self.ctrl.accept_receipt(self.at(900))
        self.assertEqual(self.ctrl.state()["remaining"], 900)

    def test_receipt_bad_replacements_preserve_valid_state_and_do_not_renew(self):
        c = self.timed()
        c.accept_receipt(self.at(-100))
        original = c.receipt_path.read_bytes()
        self.advance(40)
        for bad in (self.at(-101), self.at(-860), self.at(161), dict(self.at(1), defaultRoute=True),
                    dict(self.at(1), receivedAt=self.wall), json.loads(original)):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "原有效回执"):
                c.accept_receipt(bad)
            self.assertEqual(c.receipt_path.read_bytes(), original)
            self.assertTrue(c.state()["verification"]["guest"]["ok"])
            self.assertEqual(c.state()["remaining"], 760)
        self.assertEqual(self.reopen().state()["remaining"], 760)

    def test_receipt_legacy_pairing_uses_host_write_time_once(self):
        c = self.timed()
        prior = {p: p.read_bytes() for p in (c.config_path, c._vm_path, c.directory/"g7.json")}
        receipt = self.at(119)
        c.receipt_path.write_text(json.dumps(receipt), encoding="utf-8")
        os.utime(c.receipt_path, (self.wall, self.wall))
        self.advance(119)
        c = self.reopen()
        self.assertEqual(c.state()["remaining"], 781)
        saved = json.loads(c.receipt_path.read_bytes())
        self.assertEqual(saved["receivedAt"], self.base)
        self.assertEqual(saved["g7Receipt"], receipt)
        self.advance(20)
        self.assertEqual(self.reopen().state()["remaining"], 761)
        self.assertEqual(prior, {p: p.read_bytes() for p in prior})

    def test_receipt_rollback_or_reset_requires_guest_recheck(self):
        c = self.timed()
        c.accept_receipt(self.at(0))
        self.advance(120)
        self.wall -= 70
        self.assertFalse(c._fresh())
        c = self.reopen()
        self.assertFalse(c._fresh())
        with self.assertRaises(ValueError):
            c.accept_receipt(self.at(0))
        c.accept_receipt(self.at(50))
        self.assertTrue(c._fresh())
        self.tick = 10
        self.assertFalse(self.reopen()._fresh())

    def test_receipt_write_error_never_revives_old_file(self):
        c = self.timed()
        c.accept_receipt(self.at(0))
        old = c.receipt_path.read_bytes()
        self.advance(3)
        with patch.object(settings, "atomic_write", side_effect=OSError), self.assertRaisesRegex(
                ValueError, "保存未完成"):
            c.accept_receipt(self.at(3))
        self.assertEqual(old, c.receipt_path.read_bytes())
        self.assertFalse(c._fresh())
        c = self.reopen()
        self.assertFalse(c.state()["verification"]["guest"]["ok"])
        with self.assertRaises(ValueError):
            c.accept_receipt(self.at(0))
        self.advance(1)
        c.accept_receipt(self.at(4))
        self.assertFalse(c._pending_receipt.exists())
        self.assertTrue(self.reopen()._fresh())

    def test_receipt_invalid_host_anchors_and_late_commit_are_rejected(self):
        c = self.timed()
        c.accept_receipt(self.at(-899))
        valid = json.loads(c.receipt_path.read_bytes())
        for changes in (dict(receivedAt=True), dict(receivedTick=-1), dict(receivedAt=float("nan")),
                        dict(receivedTick=self.tick+1), dict(receivedAt=self.wall+1), dict(extra=True)):
            c.receipt_path.write_text(json.dumps(dict(valid, **changes)), encoding="utf-8")
            c = self.reopen()
            self.assertFalse(c._fresh())
            with self.assertRaises(ValueError):
                c.accept_receipt(self.at(-899))
        saved = settings.atomic_write

        def delayed(*args):
            saved(*args)
            self.advance(3)

        with patch.object(settings, "atomic_write", side_effect=delayed), self.assertRaises(ValueError):
            c.accept_receipt(self.at(-898))
        self.assertFalse(c._fresh())
        self.assertFalse(self.reopen()._fresh())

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

    def proxy_request(self):
        return dict(revision=self.ctrl.revision, proxy=dict(
            upstream=dict(scheme="http", host="127.0.0.1", port=12450, auth="none"),
            secondHop=dict(scheme="socks5", host="8.8.8.8", port=1080, auth="none")))

    @unittest.skipUnless(os.getenv("VMGATE_TEST_CORE"), "opt-in Windows component")
    def test_mihomo_save_keep_reject_and_return_to_external(self):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        pin = c.pairing, c.expires, c._vm_path.read_bytes(), c.receipt_path.read_bytes()
        source = self.proxy_request()
        up = dict(scheme="mihomo", node="trojan://example-key@1.1.1.1:443?sni=test.example.org")
        source["proxy"]["upstream"] = up
        with (patch.object(mihomo, "EXE", Path(os.environ["VMGATE_TEST_CORE"])),
              patch("experimental.g7_console.core.Countries") as countries):
            countries.return_value.lookup.return_value = "US"
            c.perform("save", source)
            self.assertTrue(mihomo.enabled(c.config))
            self.assertEqual(c.state()["proxy"]["upstream"]["nodeType"], "trojan")
            self.assertNotIn("example-key", json.dumps(c.state()) + c.config_path.read_text("utf8"))
            keep = self.proxy_request()
            keep["proxy"]["upstream"] = dict(scheme="mihomo", keepNode=True)
            c.perform("save", keep)
            self.assertEqual(settings.load(c.config_path)[0]["upstream"]["node"]["password"], "example-key")
            before = c.config_path.read_bytes()
            countries.return_value.lookup.return_value = "HK"
            with self.assertRaisesRegex(ValueError, "第一跳节点"):
                c.perform("save", dict(source, revision=c.revision))
            self.assertEqual(c.config_path.read_bytes(), before)
            countries.return_value.lookup.return_value = "US"
            c.perform("save", self.proxy_request())
        self.assertFalse(c.online or c.kernel or mihomo.enabled(c.config))
        self.assertEqual(pin, (c.pairing, c.expires, c._vm_path.read_bytes(), c.receipt_path.read_bytes()))

    @patch("experimental.g7_console.core.Countries", _countries)
    def test_g7_proxy_save_keeps_binding_and_hides_secrets(self):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        deadline = c.expires
        pin = c._vm_path.read_bytes(), c.receipt_path.read_bytes(), c.pairing
        c.verification["upstream"] = {"ok": True}
        payload = self.proxy_request()
        for label, hop in payload["proxy"].items():
            hop.update(auth="replace", username="user-"+label, password="secret-"+label)
        with patch.object(c.engine, "probe") as probe, patch.object(c.engine, "start") as start:
            c.perform("save", payload)
            probe.assert_not_called()
            start.assert_not_called()
        view = c.state()
        self.assertFalse(view["status"]["online"])
        self.assertTrue(view["verification"]["guest"]["ok"])
        self.assertFalse(view["verification"]["upstream"]["ok"])
        self.assertEqual(c.expires, deadline)
        self.assertEqual(pin, (c._vm_path.read_bytes(), c.receipt_path.read_bytes(), c.pairing))
        self.assertNotEqual(payload["revision"], c.revision)
        with self.assertRaises(RevisionConflict):
            c.perform("save", payload)
        for key in ("upstream", "secondHop"):
            self.assertTrue(view["proxy"][key]["hasAuth"])
            self.assertNotIn("secret-"+key, json.dumps(view))
            self.assertNotIn("user-"+key, json.dumps(view))
            self.assertNotIn("secret-"+key, c.config_path.read_text("utf8"))
        keep = self.proxy_request()
        for hop in keep["proxy"].values():
            hop["auth"] = "keep"
        c.perform("save", keep)
        reloaded, pairing = settings.load(c.config_path)
        self.assertEqual(pairing, pin[2])
        for key in ("upstream", "secondHop"):
            self.assertEqual(reloaded[key]["password"], "secret-"+key)
        for key in ("upstream", "secondHop"):
            keep["revision"] = c.revision
            keep["proxy"][key]["port"] += 1
            with self.assertRaisesRegex(ValueError, "重新填写"):
                c.perform("save", keep)
            keep["proxy"][key]["port"] -= 1
        c.perform("save", self.proxy_request())
        self.assertFalse(c.state()["proxy"]["secondHop"]["hasAuth"])
        self.assertFalse(c.config["upstream"]["password"])

    @patch("experimental.g7_console.core.Countries", _countries)
    def test_only_fixed_https_single_and_valid_second(self):
        c = self.ctrl
        body = self.proxy_request()
        body["proxy"]["secondHop"] = None
        with self.assertRaisesRegex(ValueError, "单跳"):
            c.perform("save", body)
        first = body["proxy"]["upstream"]
        first.update(scheme="https", port=443)
        with self.assertRaises(ValueError):
            c.perform("save", body)
        first["host"] = "8.8.8.8"
        c.perform("save", body)
        self.assertIsNone(c.state()["proxy"]["secondHop"])
        body = self.proxy_request()
        second = body["proxy"]["secondHop"]
        second["scheme"] = "http-basic"
        with self.assertRaisesRegex(ValueError, "账号登录"):
            c.perform("save", body)
        second.update(auth="replace", username="test", password="fixture")
        c.perform("save", body)
        self.assertEqual(c.state()["proxy"]["secondHop"]["scheme"], "http-basic")
        self.assertTrue(c.config["blockRegions"])

    @patch("experimental.g7_console.core.Countries", _countries)
    def test_proxy_rejects_unsafe_changes_without_writes(self):
        c = self.ctrl
        before = c.config_path.read_bytes()
        for invalid in ("example.com", "127.0.0.1", "192.168.1.1", "223.5.5.5", "1.32.192.0", "17.91.136.0"):
            body = self.proxy_request()
            body["proxy"]["secondHop"]["host"] = invalid
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                c.perform("save", body)
        for area in ("top", "proxy", "upstream"):
            body = self.proxy_request()
            where = {"top":body, "proxy":body["proxy"], "upstream":body["proxy"]["upstream"]}[area]
            where["blockRegions"] = False
            with self.assertRaises(ValueError):
                c.perform("save", body)
        for field, value in (("port", 0), ("port", None), ("scheme", "socks5")):
            body = self.proxy_request()
            body["proxy"]["upstream"][field] = value
            with self.assertRaises(ValueError):
                c.perform("save", body)
        c.online = True
        with self.assertRaisesRegex(ValueError, "断网"):
            c.perform("save", self.proxy_request())
        self.assertTrue(c.online)
        c.online = False
        self.assertEqual(before, c.config_path.read_bytes())

    @patch("experimental.g7_console.core.Countries", _countries)
    def test_check_before_save_never_commits_failed_expired_or_cancelled_drafts(self):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        original = c.config_path.read_bytes()
        request = dict(self.proxy_request(), testFirst=True)
        c.link_snapshot = lambda cfg: "local"
        def probe_failure(_):
            raise ValueError("offline")
        def expire(_):
            c.expires = 0
            return dict(ok=True, exitCountry="US")
        def cancel(_):
            c.perform("stop", {})
            return dict(ok=True, exitCountry="US")
        with patch.object(c, "audit", return_value={"ok": True}), patch.object(c, "_confirm_vm"):
            now = datetime.now(timezone.utc)
            for index, simulate in enumerate((probe_failure, expire, cancel), 1):
                stamp = (now + timedelta(seconds=index)).strftime("%Y-%m-%dT%H:%M:%SZ")
                c.accept_receipt(dict(self.receipt, checkedAt=stamp))
                with patch.object(c.engine, "probe", side_effect=simulate), self.assertRaises(ValueError):
                    c.perform("save", request)
                self.assertEqual(original, c.config_path.read_bytes())
                self.assertEqual(request["revision"], c.revision)
                self.assertFalse(c.online)
            c.accept_receipt(dict(self.receipt, checkedAt=stamp))
            with patch.object(c.engine, "probe", return_value=dict(ok=True, exitCountry="US")):
                c.perform("save", request)
            self.assertTrue(c.verification["upstream"]["ok"])
            self.assertFalse(c.online)
            self.assertNotEqual(original, c.config_path.read_bytes())

    @patch("experimental.g7_switch.helper", return_value=b"MZ fixture")
    def test_helper_kit_separate_key_and_no_automatic_activation(self, helper):
        c = self.ctrl
        before = c.config_path.read_bytes()
        rev = c.revision
        with self.assertRaises(ValueError):
            c.perform("switch-mode", dict(revision=rev, mode="proxy"))
        data = c.perform("switch-kit", dict(revision=rev))
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            self.assertEqual(set(z.namelist()), {"G7Switch.ini", "G7Switch.exe", "使用说明.txt"})
            text = z.read("G7Switch.ini").decode("ascii")
            self.assertNotIn(c.pairing, text)
            self.assertNotIn(c.config["upstream"]["host"], text)
            secret = text.splitlines()[-1]
        self.assertNotIn(secret, json.dumps(c.state()))
        self.assertNotIn(secret.encode(), (c.directory/g7_switch.MARKER).read_bytes())
        self.assertRaises(ValueError, g7_switch.load, c.directory, "wrong")
        with self.assertRaises(RevisionConflict):
            c.perform("switch-mode", dict(revision=rev, mode="proxy"))
        with patch.object(c.engine, "switch_mode") as switch:
            c.perform("switch-mode", dict(revision=c.revision, mode="proxy"))
            switch.assert_not_called()
        self.assertEqual(g7_switch.load(c.directory,c.pairing), (bytes.fromhex(secret), "proxy"))
        self.assertEqual(c.state()["modeSwitch"]["selected"], "proxy")
        self.assertIsNone(c.state()["modeSwitch"]["active"])
        self.assertFalse(c.online)
        self.assertEqual(c.config_path.read_bytes(), before)
        with self.assertRaises(ValueError):
            c.perform("start", dict(revision=c.revision))

    def test_pause_requires_fresh_revision_and_cannot_renew_or_bypass_lock(self):
        c = self.ctrl
        request = lambda value: dict(revision=c.revision, paused=value)
        with self.assertRaises(ValueError):
            c.perform("pause-traffic", request(True))
        c.accept_receipt(self.receipt)
        c.online = True
        c.deadlines = dict(host=c.clock()+60, upstream=c.clock()+60)
        c.engine.switch_key = b"a"*32
        limits = c.deadlines.copy(), c.expires
        config = c.config_path.read_bytes()
        view = dict(running=True, modeReady=True, helperActive=True, ingressMode="transparent",
                    trafficPaused=False, active=0)
        with patch.object(c.engine, "status", return_value=view), patch.object(
                c.engine, "pause_traffic", side_effect=lambda flag: view.update(trafficPaused=flag)) as pause:
            for value in (1, "true", None):
                with self.assertRaises(ValueError):
                    c.perform("pause-traffic", request(value))
            pause.assert_not_called()
            first = request(True)
            c.perform("pause-traffic", first)
            state = c.state()["modeSwitch"]
            self.assertTrue(state["paused"] and state["canPause"])
            self.assertFalse(state["canSwitch"])
            with self.assertRaises(ValueError):
                c.perform("switch-mode", dict(revision=c.revision, mode="proxy"))
            with self.assertRaises(RevisionConflict):
                c.perform("pause-traffic", first)
            resume = request(False)
            c.perform("pause-traffic", resume)
            self.assertFalse(c.state()["modeSwitch"]["paused"])
            c.perform("pause-traffic", request(True))
            with self.assertRaises(RevisionConflict):
                c.perform("pause-traffic", resume)
            self.assertEqual(limits, (c.deadlines, c.expires))
            pause.side_effect = lambda _: c.perform("stop", {})
            with self.assertRaises(ValueError):
                c.perform("pause-traffic", request(False))
            self.assertFalse(c.online)
            self.assertFalse(c.state()["modeSwitch"]["canPause"])
            self.assertEqual(config, c.config_path.read_bytes())

    def test_late_watchdog_cancellation_does_not_hide_helper_loss(self):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        c.online = True

        def interrupted(cfg):
            c._link_failed(c.epoch, "切换助手已失联", "guest")
            raise ValueError("该次复核已取消。")

        with patch.object(c.done, "wait", side_effect=[False, True]), patch.object(
                c, "audit", side_effect=interrupted):
            c.watchdog()
        view = c.state()
        self.assertEqual(view["lastLock"]["message"], "切换助手已失联")
        self.assertEqual(view["events"][0], view["lastLock"])
        self.assertFalse(view["status"]["online"])
        self.assertFalse(c.operation.locked())

    def test_stop_overtaking_start_invalidates_only_the_old_start(self):
        c = self.ctrl
        before_import = c.state()["startRevision"]
        c.accept_receipt(self.receipt)
        pending = c.state()
        self.assertNotEqual(before_import, pending["startRevision"])
        c.perform("stop", {})
        current = c.state()
        self.assertEqual(pending["revision"], current["revision"])
        self.assertNotEqual(pending["startRevision"], current["startRevision"])
        with patch.object(c, "activate") as activate:
            for stale in (before_import, pending["startRevision"], current["revision"], None):
                with self.subTest(stale=stale), self.assertRaises(RevisionConflict):
                    c.perform("start", dict(revision=stale))
            activate.assert_not_called()
            self.assertFalse(c.online)
            c.perform("start", dict(revision=current["startRevision"]))
            activate.assert_called_once_with(c.config, c.epoch)

    def test_resume_confirmation_failure_revokes_session(self):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        c.online = True
        c.deadlines = dict(host=c.clock()+60, upstream=c.clock()+60)
        view = dict(running=True, modeReady=True, helperActive=False, ingressMode="transparent",
                    trafficPaused=True)
        with patch.object(c.engine, "status", return_value=view), patch.object(
                c.engine, "pause_traffic"), self.assertRaises(ValueError):
            c.perform("pause-traffic", dict(revision=c.revision, paused=False))
        self.assertFalse(c.online)

    @patch("experimental.g7_switch.helper", return_value=b"MZ fixture")
    def test_stop_preempts_slow_mode_persistence(self, helper):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        c.perform("switch-kit", dict(revision=c.revision))
        c.online = True
        c.deadlines = dict(host=c.clock()+60, upstream=c.clock()+60)
        entered, resume = threading.Event(), threading.Event()
        saved = settings.protect
        def pause(*args):
            entered.set()
            resume.wait(4)
            return saved(*args)
        def change():
            try:
                c.perform("switch-mode", dict(revision=c.revision, mode="proxy"))
            except ValueError:
                return
            errors.append("mode change committed after stop")
        errors = []
        view = dict(running=True, modeReady=True, helperActive=True, ingressMode="transparent")
        with patch.object(c.engine, "status", return_value=view), patch.object(
                c.engine, "switch_mode", side_effect=lambda _: view.update(ingressMode="proxy")), patch.object(
                settings, "protect", side_effect=pause):
            worker = threading.Thread(target=change)
            worker.start()
            try:
                self.assertTrue(entered.wait(2))
                c.perform("stop", {})
                self.assertFalse(c.online)
                self.assertTrue(worker.is_alive())
            finally:
                resume.set()
                worker.join(5)
        self.assertFalse(errors)
        self.assertFalse(worker.is_alive())
        self.assertEqual(c.engine.desired_mode, "transparent")
        self.assertEqual(g7_switch.load(c.directory, c.pairing)[1], "transparent")
        self.assertFalse(list(c.directory.glob(".mode-switch.dat-*")))

    @patch("experimental.g7_switch.helper", return_value=b"MZ fixture")
    def test_online_switch_preserves_current_checks_and_stop_has_priority(self, helper):
        c = self.ctrl
        c.accept_receipt(self.receipt)
        c.perform("switch-kit", dict(revision=c.revision))
        c.online = True
        c.deadlines = dict(host=c.clock()+60, upstream=c.clock()+60)
        deadlines, expires = c.deadlines.copy(), c.expires
        prior = c.config_path.read_bytes()
        view = dict(running=True, modeReady=True, helperActive=True, ingressMode="transparent")
        def confirm(mode):
            view["ingressMode"] = mode
        def cancel(mode):
            c.perform("stop", {})
        with patch.object(c.engine, "status", return_value=view):
            with self.assertRaises(ValueError):
                c.perform("switch-kit", dict(revision=c.revision))
            c.reviewing_link = True
            with patch.object(c.engine, "switch_mode", side_effect=confirm):
                c.perform("switch-mode", dict(revision=c.revision, mode="proxy"))
            self.assertEqual(c.state()["modeSwitch"]["active"], "proxy")
            self.assertEqual(c.expires, expires)
            self.assertEqual(c.deadlines, deadlines)
            with patch.object(c.engine, "switch_mode", side_effect=cancel), self.assertRaises(ValueError):
                c.perform("switch-mode", dict(revision=c.revision, mode="transparent"))
        self.assertFalse(c.online)
        self.assertEqual(c.engine.desired_mode, "proxy")
        self.assertEqual(c.config_path.read_bytes(), prior)
