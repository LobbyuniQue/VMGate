"""Whitelist migration and transport policy. No external connections."""
import asyncio
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_allowed_rules import OUTER, EXPECTED
from test_strict_core import core, strict_session, output_stream, with_ech
from test_control import FakeDeploy, FakeEngine
from controller import Controller, RevisionConflict
import claude_rules
import settings


def custom(domain, on=True):
    return {"domain":domain, "enabled":on}


class Whitelist(unittest.TestCase):
    def test_normalized_exact_not_patterns_or_literals(self):
        self.assertEqual(claude_rules.custom_domain("  API.Example.com. "), "api.example.com")
        self.assertEqual(claude_rules.custom_domain("音乐.com"),"xn--fjq180p.com")
        for host in ["", "abc", "test.local", "a.test", "*.example.com", "127.0.0.1", "::1",
                     "8.8.8.8", "0x7f.1", "app.example.com:443", "user@host.net", "http://host.net/",
                     "host.net?x", "a..b.net", "a-.net", "a.b.net\n", "a b.net", "a%2Fb.net",
                     "a" * 64 + ".org", "a.cn", "a.hk", "a.mo", "a.香港", "a.中國", "a.澳门",
                     "www.baidu.com", "XN--a.net", "test\u200b.org", "faß.de", None, False, 10]:
            with self.subTest(host=host), self.assertRaises(ValueError):
                claude_rules.custom_domain(host)

    def test_no_shadowing_even_when_builtin_off(self):
        for name in [*EXPECTED, "0123456789ab.w.hcaptcha.com"]:
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    claude_rules.custom_domain(name.upper()+".")
                self.assertIsNone(claude_rules.match_host(name, [], [name]))
        self.assertIsNone(claude_rules.match_host("api.site.com", [], ["site.com"]))

    def test_strict_schema_and_size_on_both_boundaries(self):
        raw = deepcopy(settings.DEFAULT)
        raw["customRules"] = [custom("a" + str(i) + ".org") for i in range(claude_rules.MAX_CUSTOM_RULES)]
        self.assertEqual(len(core.Config.read(raw).custom_domains), claude_rules.MAX_CUSTOM_RULES)
        for wrong in [None,{},[1],[custom("host.net",1)],[{"domain":"host.net"}],
                      [dict(custom("host.net"),port=8443)], [custom("host.net"),custom("HOST.NET.",False)],
                      raw["customRules"]+[custom("last.org")]]:
            for validate in [core.Config.read,settings.validate]:
                with self.subTest(validate=validate,items=str(wrong)[:60]),self.assertRaises(ValueError):
                    validate(dict(raw,customRules=wrong))

    def test_legacy_selectors_roundtrip_and_omitted_custom_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"config.json"
            raw = deepcopy(settings.DEFAULT)
            del raw["customRules"],raw["allowedRuleIds"]
            raw["claudeEch"] = True
            settings.save(path,raw,"p"*30)
            config, pairing = settings.load(path)
            self.assertEqual(config["customRules"],[])
            self.assertEqual(set(config["allowedRuleIds"]),settings.LEGACY_CLAUDE_RULES)
            config["customRules"] = [custom("media.example.com", False),custom("www.example.com")]
            settings.save(path,config,pairing)
            loaded,_ = settings.load(path)
            old = settings.display(loaded)
            old.pop("customRules")
            self.assertEqual(settings.validate(old,loaded),config)

    def test_save_requires_revision_locks_and_keeps_pairing(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Controller(Path(tmp),FakeDeploy(),FakeEngine,False)
            old = c.pairing
            c.engine.live = True
            rev = c.revision
            payload = {**settings.display(c.config),"revision":rev,"customRules":[custom("Files.Example.com.")],
                       "allowedRuleIds":sorted(EXPECTED)}
            c.perform("save",payload)
            self.assertFalse(c.engine.live)
            self.assertEqual(c.pairing,old)
            self.assertEqual(c.config["customRules"],[custom("files.example.com")])
            self.assertEqual(set(c.config["allowedRuleIds"]),EXPECTED)
            self.assertTrue(c.config["blockRegions"])
            with self.assertRaises(RevisionConflict):
                c.perform("save",{**payload,"customRules":[]})
            self.assertEqual(settings.load(c.config_path)[0],c.config)
            self.assertNotIn("customRules",json.dumps(c.state()["events"]))


class CustomTransport(unittest.IsolatedAsyncioTestCase):
    async def check(self, name="files.example.com", enabled=True, sni=None, ips=("8.8.8.8",),
                    packet=True, port=443):
        s = strict_session()
        s.config = core.Config.read({**settings.DEFAULT,"customRules":[custom("files.example.com",enabled)]})
        reader = asyncio.StreamReader()
        reader.feed_data(f"CONNECT {name}:{port} HTTP/1.1\r\n\r\n".encode())
        if packet:
            reader.feed_data(with_ech(sni or name, OUTER))
        reader.feed_eof()
        eng = core.Engine.__new__(core.Engine)
        eng._emit = mock.Mock()
        async def dns(session, target, typ):
            return [core._public_ip(ip,session.countries) for ip in ips if (typ=="AAAA") == (":" in ip)]
        out = output_stream()
        out.get_extra_info.return_value = ("192.168.163.20",51234)
        with mock.patch.object(core,"_dns",dns), \
             mock.patch.object(core,"_tunnel",new=mock.AsyncMock(return_value=(mock.Mock(),output_stream()))) as conn, \
             mock.patch.object(core,"_relay",new_callable=mock.AsyncMock):
            await eng._client(s,reader,out)
        return conn,s.traffic.snapshot()["rows"][0] if s.traffic.history else None

    async def test_whitelisted_ech_selects_real_tunnel_address_and_rule(self):
        conn,row = await self.check(ips=("8.8.8.8","1.1.1.1"))
        self.assertEqual(conn.await_args.args[1:],("8.8.8.8",443))
        self.assertEqual(row["ip"],"8.8.8.8")
        self.assertEqual(row["rule"],"files.example.com")
        self.assertEqual(row["sourcePort"],51234)
        self.assertEqual(row["state"],"closed")
        self.assertGreater(row["uploaded"],0)
        self.assertGreaterEqual(row["connectMs"],0)

    async def test_no_auth_broadening(self):
        for kwargs in [{"enabled":False},{"name":"sub.files.example.com"},{"name":"other.org"},
                       {"name":"demo.cn"},{"name":"www.baidu.com"},{"sni":"www.example.com"},
                       {"sni":"test.hk"},{"port":8443},{"name":"1.1.1.1"},
                       *[{"ips":("8.8.8.8",ip)} for ip in ("1.2.3.4","1.2.3.5","1.2.3.6","2606:4700::1","192.168.1.1")]]:
            with self.subTest(kwargs=kwargs):
                conn,row = await self.check(**kwargs)
                conn.assert_not_awaited()
                if row:
                    self.assertEqual(row["state"],"blocked")
                    self.assertIsNone(row["connectMs"])
                    self.assertIsNone(row["ip"])
                    self.assertEqual(row["canSuggest"],"enabled" in kwargs or kwargs.get("name") in
                                     ("other.org","sub.files.example.com"))
