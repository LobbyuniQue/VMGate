"""Reviews are local, rule history is opt-in on restore. No real NIC or proxy used."""
from copy import deepcopy
import http.client
import io
import zipfile
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from test_control import Controller, FakeDeploy, FakeEngine
import app
import changes
from deploy import kit
from controller import RevisionConflict
import settings


class ChangeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.c = self.start_controller()
        self.c.perform("kit", {})

    def start_controller(self):
        c = Controller(self.path, FakeDeploy(), FakeEngine, False)
        self.addCleanup(c.close)
        return c

    def online(self):
        c = self.c
        receipt = {k:c.deploy.spec[k] for k in ("pairingId", "listenIp", "listenPort", "guestIp")}
        c.perform("guest", {"receipt":dict(receipt, schema=1, platform="Windows", installed=True)})
        c.perform("start", {"revision":c._start_revision()})
        self.assertTrue(c.online)

    def draft(self, *domains, selected=()):
        return dict(allowedRuleIds=list(selected), customRules=[
            dict(domain=name, enabled=True) for name in domains])

    def preview(self, draft, target="save-rules"):
        return self.c.perform("preview", dict(revision=self.c.revision, target=target, draft=draft))

    def save(self, draft, target="save-rules", proof=None):
        return self.c.perform(target, dict(draft, revision=self.c.revision), review=proof)

    def history(self):
        return self.c.perform("rule-history", {"revision": self.c.revision})["items"]

    def test_preview_does_not_lock_write_probe_or_log(self):
        self.online()
        c = self.c
        before = c.config_path.read_bytes(), c.epoch, c.revision, list(c.events), deepcopy(c.config)
        draft = self.draft("Docs.Example.Com.", selected=["claude.ai"])
        with patch.object(c.engine, "probe", side_effect=AssertionError), patch("settings.save", side_effect=AssertionError):
            plan = self.preview(draft)
            self.assertNotEqual(plan["proof"], self.preview(draft)["proof"])
            self.assertFalse(plan["rebind"])
            self.assertIsNone(plan["adjustedPrefix"])
            self.assertEqual(plan["activeRules"], 2)
            self.assertEqual([r["label"] for r in plan["rows"]], ["claude.ai", "docs.example.com"])
            for wrong in (dict(draft, listenPort=18888), self.draft("*.example.com"),
                          self.draft("example.cn"), dict(draft, revision=c.revision), {}):
                with self.assertRaises(ValueError):
                    self.preview(wrong)
        self.assertTrue(c.online and c.engine.live)
        self.assertEqual(before, (c.config_path.read_bytes(), c.epoch, c.revision, list(c.events), c.config))
        self.save(draft, proof=plan["proof"])
        self.assertFalse(c.online or c.engine.live)
        self.assertTrue(c.verification["guest"]["ok"])

    def test_effective_prefix_requires_new_review_even_with_same_revision(self):
        self.online()
        c = self.c
        adapter = dict(alias=c.config["interfaceAlias"], ip=c.config["listenIp"], prefixLength=23)
        c.interfaces = [adapter]
        draft = settings.display(c.config)
        draft["upstream"]["port"] = 8889
        plan = self.preview(draft, "save")
        self.assertTrue(plan["rebind"])
        self.assertEqual(plan["adjustedPrefix"],23)
        self.assertEqual(plan["rows"][0]["after"],"23")
        old_pairing = c.pairing
        adapter["prefixLength"] = 22
        with self.assertRaisesRegex(ValueError, "重新核对"):
            self.save(draft,"save",plan["proof"])
        self.assertTrue(c.online)
        self.assertEqual(c.pairing,old_pairing)
        self.save(draft,"save",self.preview(draft,"save")["proof"])
        self.assertNotEqual(c.pairing,old_pairing)
        self.assertFalse(c.verification["guest"]["ok"])
        self.assertEqual(c.config["prefixLength"],22)

    def test_rules_review_ignores_nic_discovery(self):
        c = self.c
        c.interfaces = [dict(alias=c.config["interfaceAlias"],ip=c.config["listenIp"],prefixLength=23)]
        data = self.draft("one.example.org")
        rev, pairing = c.revision, c.pairing
        p = self.preview(data)
        self.assertFalse(p["rebind"])
        self.save(data, proof=p["proof"])
        self.assertEqual((c.config["prefixLength"], c.pairing),(24,pairing))
        self.assertNotEqual(c.revision,rev)

    def test_review_cannot_be_reused_across_payloads_scopes_or_profiles(self):
        c = self.c
        body = self.draft("a.example.org")
        p = self.preview(body)
        rev = c.revision
        for bad in ("", "a"*88, "口"*88, 1, None):
            with self.assertRaises(ValueError):
                self.save(self.draft("b.example.org"),proof=p["proof"] if bad is None else bad)
        with self.assertRaises(ValueError):
            self.save(dict(settings.display(c.config),**body), "save", p["proof"])
        self.save(body, proof=p["proof"])
        with self.assertRaises(ValueError):
            self.save(body,proof=p["proof"])
        with self.assertRaises(RevisionConflict):
            c.perform("rule-history", dict(revision=rev))
        with self.assertRaises(RevisionConflict):
            c.perform("preview",dict(draft=body, target="save-rules",revision=rev))

    def test_no_credentials_in_review_or_history_no_secret_comparison(self):
        c = self.c
        c.config["upstream"].update(username="private-a",password="pw-local")
        c.config["secondHop"] = dict(scheme="https",host="8.8.8.8",port=443,
                                     username="private-b",password="pw-saved")
        draft = settings.display(c.config)
        draft["upstream"].update(username="private-new",password="pw-changed")
        draft["secondHop"].update(username="private-b",password="pw-saved")
        draft["allowedRuleIds"] = ["claude.ai"]
        plan = self.preview(draft, "save")
        self.assertEqual(len([r for r in plan["rows"] if r["kind"] == "auth"]),2)
        edited = deepcopy(draft)
        edited["secondHop"]["password"]="guess"
        self.assertEqual(plan["rows"], self.preview(edited,"save")["rows"])
        with self.assertRaises(ValueError):
            self.save(edited,"save",plan["proof"])
        with patch("settings.protect",return_value="encrypted"):
            self.save(draft,"save",plan["proof"])
        report = json.dumps([plan,list(c.events),self.history()])
        for value in ("private-a","private-b","pw-local","pw-saved","pw-changed","private-new",
                      c.pairing, "encryptedPassword", "secondHop", "username"):
            self.assertNotIn(value,report)
        items = json.loads(c.config_path.read_text("utf8"))["ruleHistory"]
        self.assertEqual(set(items[0]),{"allowedRuleIds","customRules","replacedAt"})

    def test_atomic_failure_leaves_no_uncommitted_version_and_ends_locked(self):
        self.online()
        c = self.c
        old = c.config_path.read_bytes(), deepcopy(c.config), c.revision
        with patch("settings.atomic_write", side_effect=OSError("full")):
            with self.assertRaises(OSError):
                self.save(self.draft("one.example.org"))
        self.assertEqual(old,(c.config_path.read_bytes(),c.config,c.revision))
        self.assertEqual(self.history(),[])
        self.assertFalse(c.online or c.engine.live)

    def test_history_persists_until_rebind_and_excludes_non_policy_edits(self):
        c = self.c
        old = self.draft("a.example.org","b.example.org", selected=["claude.ai"])
        self.save(old)
        self.save(self.draft("b.example.org","a.example.org", selected=["claude.ai"]))
        self.save(dict(settings.display(c.config), upstream={**c.config["upstream"], "port": 12000}),"save")
        c.perform("kit", {})
        c.perform("region",dict(revision=c.revision,enabled=False))
        self.assertEqual(len(self.history()),1)
        self.c = self.start_controller()
        c=self.c
        self.assertEqual(len(self.history()),1)
        self.assertNotIn("items",c.state()["ruleHistory"])
        self.assertEqual(self.history()[0]["allowedRuleIds"],[])
        self.save(dict(settings.display(c.config),listenPort=18555),"save")
        self.assertEqual(self.history(),[])
        self.assertNotIn("ruleHistory",json.loads(c.config_path.read_text("utf8")))

    def test_history_is_profile_local_and_previous_configuration_is_not_activated(self):
        c = self.c
        self.save(self.draft("a.example.org"))
        self.save(self.draft("b.example.org"))
        src = c.profiles.current
        c.perform("create-profile", dict(revision=c.revision, name="Lab",guestIp="192.168.163.30"))
        other = next(k for k in c.profiles.names if k != src)
        c.perform("select-profile",dict(revision=c.revision,id=other))
        self.assertEqual(self.history(),[])
        self.save(self.draft("other.example.org"))
        c.perform("select-profile",dict(revision=c.revision,id=src))
        self.assertEqual(len(self.history()),2)
        self.assertNotIn("other.example.org",json.dumps(self.history()))
        self.assertEqual(self.history()[0]["customRules"][0]["domain"],"a.example.org")
        self.assertEqual(c.config["customRules"][0]["domain"],"b.example.org")
        self.assertFalse(c.online)

    def test_retention_preview_disabled_and_delete_clear_only_locked(self):
        self.online()
        c = self.c
        with self.assertRaises(ValueError):
            c.perform("clear-rule-history",dict(revision=c.revision))
        self.assertTrue(c.online)
        for n in range(13):
            self.save(self.draft(f"test{n}.example.org"))
        self.assertEqual(len(self.history()),changes.HISTORY_LIMIT)
        self.assertEqual(self.history()[-1]["customRules"][0]["domain"],"test2.example.org")
        disabled = dict(allowedRuleIds=[], customRules=[dict(domain="test12.example.org",enabled=False)])
        self.save(disabled)
        self.assertEqual(self.history()[0]["rows"][0]["before"],"停用")
        self.save(self.draft())
        self.assertEqual(self.history()[0]["rows"][0]["before"],"未添加")
        self.assertEqual(self.history()[0]["rows"][0]["after"],"停用")
        current = deepcopy(c.config)
        rev=c.revision
        c.perform("clear-rule-history",dict(revision=rev))
        self.assertNotEqual(rev,c.revision)
        self.assertFalse(c.online)
        self.assertEqual(self.history(),[])
        self.assertEqual(current,c.config)
        self.assertNotIn("ruleHistory",json.loads(c.config_path.read_text("utf8")))

    def test_malformed_history_never_changes_current_rules(self):
        self.save(self.draft("a.example.org"))
        c=self.c
        before=deepcopy(c.config)
        raw=json.loads(c.config_path.read_text("utf8"))
        raw["ruleHistory"][0]["upstream"]="should-not-leak"
        c.config_path.write_text(json.dumps(raw),encoding="utf8")
        self.c=self.start_controller()
        self.assertTrue(self.c.state()["ruleHistory"]["invalid"])
        self.assertNotIn("should-not-leak",json.dumps(self.c.state()))
        self.assertEqual(self.history(),[])
        self.assertFalse(self.c.online)
        self.assertEqual(self.c.config,before)

    def test_newer_guest_prevents_old_host_from_exporting_a_downgrade(self):
        c = self.c
        fields = {k:c.deploy.spec[k] for k in ("pairingId", "listenIp", "listenPort", "guestIp")}
        c.perform("guest", {"receipt": dict(fields, schema=1, platform="Windows", installed=True,
                                             guestBuild=kit.GUEST_BUILD+1)})
        before = c.config_path.read_bytes()
        for app in (c, self.start_controller()):
            with self.assertRaisesRegex(ValueError, "来宾版本较新"):
                app.perform("kit", {"revision":app.revision})
            self.assertEqual(app.config_path.read_bytes(), before)

    def test_guest_revision_and_removal_archive_use_the_same_persisted_profile(self):
        c = self.c
        self.assertEqual(c.state()["guestBuild"],kit.GUEST_BUILD)
        old = {k:c.deploy.spec[k] for k in ("pairingId", "listenIp", "listenPort", "guestIp")}
        original = dict(old, schema=1, platform="Windows", installed=True)
        c.perform("guest", {"receipt":original})
        self.assertEqual(c.state()["verification"]["guest"]["guestBuild"],0)
        with self.assertRaisesRegex(ValueError,"版本"):
            c.perform("removal-kit", {"revision":c.revision})
        for bad in (True, None, "1", -1, 0.5, 2**40):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError,"版本"):
                c.perform("guest", {"receipt":dict(original,guestBuild=bad)})
        c.perform("guest", {"receipt":dict(original,guestBuild=kit.GUEST_BUILD)})
        restored=self.start_controller()
        receipt=restored.state()["verification"]["guest"]
        self.assertTrue(receipt["ok"])
        self.assertEqual(receipt["guestBuild"],kit.GUEST_BUILD)
        self.assertEqual(receipt["platform"],"Windows")
        restored.deploy.removal_kit=kit.removal_kit
        with self.assertRaises(RevisionConflict):
            restored.perform("removal-kit", {"revision":"stale"})
        data=restored.perform("removal-kit", {"revision":restored.revision})
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            spec=json.loads(z.read("gateway.json"))
            self.assertTrue(spec["removalOnly"])
            self.assertEqual(spec["pairingId"],original["pairingId"])
            self.assertNotIn("upstream",spec)
        restored.perform("start", {"revision":restored._start_revision()})
        with self.assertRaisesRegex(ValueError,"锁定"):
            restored.perform("removal-kit", {"revision":restored.revision})

    def test_api_review_auth_shape_and_proof(self):
        server = app.LocalPanel(self.c)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        def call(path,body=None,headers=None):
            con = http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=3)
            try:
                con.request("POST" if body else "GET",path,body=json.dumps(body) if body else None,headers=headers or {})
                reply=con.getresponse()
                return reply.status, dict(reply.getheaders()), reply.read()
            finally:
                con.close()
        cookie=call("/open?key="+server.ticket)[1]["Set-Cookie"].split(";")[0]
        headers={"Cookie":cookie,"Content-Type":"application/json","X-VMGate-Token":server.token}
        data=dict(target="save-rules",revision=self.c.revision,draft=self.draft("example.org"))
        for endpoint in ("preview","rule-history","clear-rule-history","removal-kit"):
            self.assertEqual(call("/api/"+endpoint,data,{"Cookie":cookie})[0],403)
            self.assertEqual(call("/api/"+endpoint,data,{**headers,"Origin":"https://example.com"})[0],403)
        self.c.deploy.removal_kit=kit.removal_kit
        payload=dict(revision=self.c.revision)
        self.assertEqual(call("/api/removal-kit",payload,{**headers,"X-VMGate-Review":"invalid"})[0],400)
        status,meta,body=call("/api/removal-kit",payload,headers)
        self.assertEqual(status,200)
        self.assertIn("VMGate-Guest-Remove",meta["Content-Disposition"])
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            self.assertNotIn("Windows-Setup.cmd",archive.namelist())
            self.assertIn("Windows-Remove.cmd",archive.namelist())
        status,_,raw=call("/api/preview",data,headers)
        self.assertEqual(status,200)
        plan=json.loads(raw)
        self.assertNotIn("state",plan)
        self.assertNotIn("token",plan)
        body=dict(data["draft"],revision=self.c.revision)
        self.assertEqual(call("/api/save-rules",body,{**headers,"X-VMGate-Review":"incorrect"})[0],400)
        self.assertEqual(call("/api/save-rules",body,{**headers,"X-VMGate-Review":plan["proof"]})[0],200)
        self.assertEqual(call("/api/preview",data,headers)[0],409)
        status,_,raw=call("/api/rule-history",{"revision":self.c.revision},headers)
        self.assertEqual(status,200)
        self.assertEqual(len(json.loads(raw)["items"]),1)
