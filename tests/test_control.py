import copy
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
from controller import Controller, RevisionConflict
from settings import DEFAULT, display, validate


def configured(port=8888):
    """Explicit test proxy. A newly created production profile has no port."""
    cfg = copy.deepcopy(DEFAULT)
    cfg["upstream"]["port"] = port
    return cfg


class FakeEngine:
    def __init__(self, **kwargs): self.live = False
    def start(self, cfg): self.live = True
    def stop(self): self.live = False
    def status(self): return dict(running=self.live, active=0)
    def probe(self, cfg): return {"ok": True}


class FakeDeploy:
    link_snapshot = None  # Uses synthetic interfaces. Real monitor integration has its own loopback test.
    healthy = True
    def audit_host(self, cfg): return {"ok":self.healthy,"checks":[]}
    def build_kit(self, cfg):
        assert "upstream" not in cfg and "secondHop" not in cfg
        self.spec = cfg
        return b"test"


class ControlTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.deploy = FakeDeploy()
        self.ctrl = Controller(self.dir, self.deploy, FakeEngine, False)

    def enroll(self):
        self.ctrl.perform("kit", {})
        spec = self.deploy.spec
        receipt = {k: spec[k] for k in ("pairingId","listenIp","listenPort","guestIp")}
        receipt.update(schema=1, platform="Windows", installed=True)
        self.ctrl.perform("guest", {"receipt":receipt})
        return receipt

    def test_only_start_with_preflight_then_relock(self):
        c = self.ctrl
        self.assertFalse(c.state()["status"]["online"])
        with self.assertRaises(ValueError): c.perform("start", {"revision":c._start_revision()})
        with self.assertRaises(ValueError): c.perform("guest", {"confirmed": True})
        self.enroll()
        self.deploy.healthy = False
        with self.assertRaises(ValueError): c.perform("start", {"revision":c._start_revision()})
        self.deploy.healthy = True
        c.perform("start", {"revision":c._start_revision()})
        self.assertTrue(c.state()["status"]["online"])
        c.perform("stop", {})
        self.assertFalse(c.state()["status"]["online"])
        c.perform("start", {"revision":c._start_revision()})
        self.deploy.healthy = False
        with self.assertRaises(ValueError): c.perform("audit", {})
        self.assertFalse(c.state()["status"]["online"])

    def test_delayed_start_after_stop_needs_new_approval_but_drafts_stay_valid(self):
        c = self.ctrl
        self.enroll()
        shown = c.state()
        c.perform("stop", {})
        current = c.state()
        self.assertEqual(shown["revision"], current["revision"])
        self.assertNotEqual(shown["startRevision"], current["startRevision"])
        for stale in (shown["startRevision"], shown["revision"], None):
            with self.assertRaises(RevisionConflict):
                c.perform("start", {"revision": stale})
            self.assertFalse(c.online or c.engine.live)
        c.perform("start", {"revision": current["startRevision"]})
        self.assertTrue(c.online and c.engine.live)
        c.perform("stop", {})

    def test_listener_loss_locks_and_cannot_interrupt_the_next_session(self):
        c = self.ctrl
        self.enroll()
        c.perform("start", {"revision": c.state()["startRevision"]})
        callback = c.engine.link_failure
        callback("firstHop", "ingress")
        self.assertFalse(c.online or c.engine.live)
        self.assertEqual(c.last_lock["failedStage"], "ingress")
        self.assertEqual(c.verification["upstream"]["failedStage"], "ingress")
        c.perform("start", {"revision": c.state()["startRevision"]})
        callback("firstHop", "ingress")
        self.assertTrue(c.online and c.engine.live)
        c.perform("stop", {})

    def test_persist_without_auto_online_and_invalidate_receipt(self):
        c = self.ctrl
        old = self.enroll()
        c.perform("start", {"revision":c._start_revision()})
        reopened = Controller(self.dir, self.deploy, FakeEngine, False)
        self.assertFalse(reopened.state()["status"]["online"])
        self.assertTrue(reopened.state()["verification"]["guest"]["ok"])
        updated = copy.deepcopy(DEFAULT)
        updated["guestIp"] = "192.168.163.129"
        c.perform("save", {**updated, "revision":c.revision})
        self.assertFalse(c.state()["status"]["online"])
        with self.assertRaises(ValueError): c.perform("guest", {"receipt":old})
        self.assertFalse(c.state()["verification"]["guest"]["ok"])

    def test_unconfigured_port_stays_offline_and_old_port_is_preserved(self):
        import core
        import link_guard
        from settings import load, save
        c = self.ctrl
        self.assertIsNone(c.state()["config"]["upstream"]["port"])
        c.perform("save-rules", dict(revision=c.revision, allowedRuleIds=[],
                                    customRules=[dict(domain="docs.example.org", enabled=True)]))
        cfg, pairing = load(c.config_path)
        self.assertIsNone(cfg["upstream"]["port"])
        with self.assertRaisesRegex(link_guard.Unavailable, "端口"):
            link_guard.sample(cfg)
        for enabled in (False, True):
            with self.assertRaisesRegex(core.Denied, "上游代理端口"):
                core.Config.read(dict(cfg, blockRegions=enabled))
        for invalid in (0, -1, 65536, ""):
            with self.assertRaises(ValueError):
                validate(dict(cfg, upstream=dict(cfg["upstream"], port=invalid)))
        previous = dict(cfg, upstream=dict(cfg["upstream"], port=12450))
        save(c.config_path, previous, pairing)
        reopened = Controller(self.dir, self.deploy, FakeEngine, False)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.config, previous)
        self.assertEqual(reopened.pairing, pairing)
        self.assertFalse(reopened.state()["status"]["running"])

    def test_credentials_scope_and_non_public_second_hop(self):
        cfg = copy.deepcopy(DEFAULT)
        cfg["upstream"].update(username="login", password="example")
        shown = display(cfg)
        self.assertNotIn("example", str(shown))
        self.assertEqual(validate(shown,cfg)["upstream"]["password"], "example")
        shown["upstream"]["port"] = 12340
        self.assertEqual(validate(shown,cfg)["upstream"]["password"], "")
        shown["secondHop"] = {**shown["upstream"],"host":"192.168.1.2"}
        with self.assertRaises(ValueError): validate(shown,cfg)

    def test_http_basic_second_hop_requires_credentials_and_never_moves_them(self):
        from core import Config, Denied
        hop = dict(scheme="http-basic",host="8.8.4.4",port=1080,username="test-login",password="dummy-only")
        cfg = validate({**configured(), "secondHop":hop})
        parsed = Config.read(cfg)
        self.assertEqual(parsed.second.scheme, "http")
        self.assertTrue(parsed.second.auth)
        self.assertFalse(parsed.auth)
        shown = display(cfg)
        self.assertNotIn("test-login",str(shown))
        self.assertNotIn("dummy-only",str(shown))
        self.assertEqual(validate(shown,cfg)["secondHop"],hop)
        for change in [dict(port=8000),dict(host="1.1.1.1"),dict(username="new-login"),dict(clearPassword=True)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate({**shown,"secondHop":dict(shown["secondHop"],**change)},cfg)
        for field in ("username","password"):
            bad = {**cfg, "secondHop":dict(hop,**{field:""})}
            with self.assertRaises(ValueError):
                validate(bad)
            with self.assertRaises(Denied):
                Config.read(bad)
        with self.assertRaises(ValueError):
            validate({**DEFAULT, "upstream":hop})
        self.assertEqual(validate({**DEFAULT, "secondHop":dict(hop,scheme="http",username="",password="")})
                         ["secondHop"]["scheme"],"http")

    def test_legacy_disk_rules_migrate_without_enabling_other_hosts(self):
        c = self.ctrl
        self.enroll()
        doc = json.loads(c.config_path.read_text("utf-8"))
        self.assertEqual(doc["config"].pop("allowedRuleIds"), [])
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                doc["config"]["claudeEch"] = enabled
                c.config_path.write_text(json.dumps(doc), encoding="utf-8")
                state = Controller(self.dir, self.deploy, FakeEngine, False).state()
                expected = {"claude.ai", "api.anthropic.com"} if enabled else set()
                self.assertEqual(set(state["config"]["allowedRuleIds"]), expected)
                self.assertEqual(state["config"]["claudeEch"], enabled)
                self.assertFalse(state["status"]["online"])

    def test_rule_selection_persists_and_old_saves_preserve_it(self):
        c = self.ctrl
        self.enroll()
        state = c.state()
        self.assertEqual(state["config"]["allowedRuleIds"], [])
        self.assertTrue(all({"id", "domain", "match", "purpose", "port", "ipPolicy"} <= row.keys()
                            for row in state["ruleCatalog"]))
        selected = ["js.hcaptcha.com", "claude.ai"]
        self.assertLessEqual(set(selected), {row["id"] for row in state["ruleCatalog"]})
        c.perform("start", {"revision":c._start_revision()})
        c.perform("save", {**state["config"], "revision":state["revision"], "allowedRuleIds": selected})
        self.assertFalse(c.state()["status"]["online"])
        self.assertTrue(c.state()["verification"]["guest"]["ok"])
        again = Controller(self.dir, self.deploy, FakeEngine, False)
        legacy = again.state()["config"]
        self.assertEqual(set(legacy.pop("allowedRuleIds")), set(selected))
        self.assertFalse(legacy["claudeEch"])
        again.perform("save", {**legacy, "revision":again.revision})
        self.assertEqual(set(again.config["allowedRuleIds"]), set(selected))
        with self.assertRaises(ValueError):
            again.perform("save", {**legacy, "revision":again.revision, "claudeEch": True})
        legacy.pop("claudeEch")
        self.assertEqual(set(validate(legacy, again.config)["allowedRuleIds"]), set(selected))
        for invalid in (["*.hcaptcha.com"], ["unknown"], [True], "claude.ai", None):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                again.perform("save", {**legacy, "revision":again.revision, "allowedRuleIds": invalid})
        self.assertEqual(set(Controller(self.dir, self.deploy, FakeEngine, False).config["allowedRuleIds"]),
                         set(selected))
        again.perform("save", {**legacy, "revision":again.revision, "allowedRuleIds": [], "claudeEch": True})
        self.assertEqual(again.config["allowedRuleIds"], [])
        self.assertFalse(again.config["claudeEch"])

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_manual_proxy_change_relocks_preserves_pairing_and_hides_fixed_relay_login(self):
        self.enroll()
        self.ctrl.perform("start", {"revision":self.ctrl._start_revision()})
        old_pairing = self.ctrl.pairing
        hop = dict(scheme="socks5",host="8.8.8.8",port=1080,username="fixture-user",password="fixture-secret")
        draft = dict(display(self.ctrl.config), secondHop=hop)
        draft["upstream"]["port"] = 8888
        revision = self.ctrl.revision
        plan = self.ctrl.perform("preview", dict(target="save", revision=revision, draft=draft))
        self.assertNotIn("fixture-", str(plan))
        self.ctrl.perform("save", dict(draft, revision=revision), review=plan["proof"])
        state = self.ctrl.state()
        self.assertFalse(state["status"]["online"])
        self.assertTrue(state["verification"]["guest"]["ok"])
        self.assertEqual(self.ctrl.pairing,old_pairing)
        shown = state["config"]
        self.assertTrue(shown["secondHop"]["usernameSet"])
        self.assertTrue(shown["secondHop"]["passwordSet"])
        self.assertNotIn("fixture-", str(state))
        self.assertNotIn("fixture-", self.ctrl.config_path.read_text("utf-8"))
        self.assertEqual(validate(shown,self.ctrl.config)["secondHop"],hop)
        self.ctrl.perform("save",{**shown, "revision":state["revision"]})
        self.assertEqual(Controller(self.dir,self.deploy,FakeEngine,False).config["secondHop"],hop)
        shown["secondHop"]["port"] += 1
        cleared = validate(shown,self.ctrl.config)["secondHop"]
        self.assertEqual((cleared["username"],cleared["password"]),("",""))

    def test_corrupt_country_keeps_port_closed(self):
        self.enroll()
        self.ctrl.db_path = self.dir/"bad.csv"
        self.ctrl.db_path.write_bytes(b"0.0.0.0,255.255.255.255,US")
        with self.assertRaises(ValueError): self.ctrl.perform("start", {"revision":self.ctrl._start_revision()})
        self.assertFalse(self.ctrl.state()["status"]["running"])

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_both_proxy_credentials_round_trip_without_plaintext(self):
        cfg=copy.deepcopy(DEFAULT)
        cfg["upstream"].update(username="first", password="fixture-secret-one")
        cfg["secondHop"]=dict(scheme="https", host="8.8.8.8", port=443,
                              username="second", password="fixture-secret-two")
        self.ctrl.perform("save", {**cfg, "revision":self.ctrl.revision})
        disk = self.ctrl.config_path.read_text("utf-8")
        self.assertNotIn("fixture-secret", disk)
        again = Controller(self.dir,self.deploy,FakeEngine,False)
        self.assertEqual(again.config["secondHop"]["password"], "fixture-secret-two")
        self.assertEqual(again.config["upstream"]["password"], "fixture-secret-one")
        self.assertNotIn("fixture-secret", str(again.state()))

    def test_one_click_region_resumes_only_a_previously_online_verified_gateway(self):
        c = self.ctrl
        c.perform("region", {"enabled":False, "revision":c.revision})
        self.assertFalse(c.state()["status"]["online"])
        self.enroll()
        c.perform("start", {"revision":c._start_revision()})
        c.perform("region", {"enabled":True, "revision":c.revision})
        self.assertTrue(c.state()["status"]["online"])
        self.deploy.healthy = False
        with self.assertRaises(ValueError): c.perform("region", {"enabled":False, "revision":c.revision})
        self.assertFalse(c.state()["status"]["online"])

    def test_kit_held_until_host_boundary_is_verified(self):
        self.deploy.healthy = False
        with self.assertRaises(ValueError): self.ctrl.perform("kit", {})
        self.assertFalse(hasattr(self.deploy, "spec"))

    def test_local_admin_session_and_csrf(self):
        server = app.LocalPanel(self.ctrl)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        def get(method, path, headers=None, body=None):
            c = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=2)
            try:
                c.request(method, path, body=body, headers=headers or {})
                r = c.getresponse()
                return r.status, dict(r.getheaders()), r.read()
            finally: c.close()
        self.assertEqual(get("GET", "/api/state")[0], 403)
        status, headers, _ = get("GET", "/open?key="+server.ticket)
        self.assertEqual(status, 303)
        head = {"Cookie":headers["Set-Cookie"].split(";")[0]}
        status, _, body = get("GET", "/api/state", head)
        self.assertEqual(status, 200)
        token = json.loads(body)["token"]
        self.assertEqual(get("POST", "/api/stop", head, b"{}")[0],403)
        head.update({"X-VMGate-Token":token,"Content-Type":"application/json"})
        self.assertEqual(get("POST", "/api/stop", {**head,"Origin":"https://example.org"}, b"{}")[0],403)
        self.assertEqual(get("POST", "/api/stop", {**head,"Host":"other.invalid"}, b"{}")[0],403)
        self.assertEqual(get("POST", "/api/stop", head, b"{}")[0],200)
        state = json.loads(body)
        payload = json.dumps({**state["config"], "revision":state["revision"]}).encode()
        self.assertEqual(get("POST", "/api/save", head, payload)[0], 200)
        current = self.ctrl.revision
        self.assertEqual(get("POST", "/api/import-hop", head, json.dumps({"revision":current}).encode())[0], 404)
        self.assertEqual(self.ctrl.revision, current)
        for action in ("save", "region", "start", "undo-host", "harden"):
            for draft in (payload, b"{}"):
                code, _, conflict = get("POST", "/api/"+action, head, draft)
                self.assertEqual(code, 409)
                self.assertEqual(json.loads(conflict)["state"]["revision"], self.ctrl.revision)
