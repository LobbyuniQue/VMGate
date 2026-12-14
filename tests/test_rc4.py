"""RC4 regression cases. Only in-memory peers, an isolated profile and synthetic names."""
import asyncio
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_control import Controller, FakeDeploy, FakeEngine
from test_strict_core import core, strict_session, output_stream, hello
from controller import RevisionConflict
import settings


class RulesOnly(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.c = Controller(Path(temp.name), FakeDeploy(), FakeEngine, False)
        c = self.c
        c.perform("kit", {})
        receipt = {k:c.deploy.spec[k] for k in ("pairingId","listenIp","listenPort","guestIp")}
        c.perform("guest", {"receipt":dict(receipt, schema=1, platform="Windows", installed=True)})
        c.perform("start", {"revision":c._start_revision()})
        self.body = dict(revision=c.revision, allowedRuleIds=["claude.ai"],
                         customRules=[dict(domain="Docs.Example.org", enabled=True)])

    def test_rules_write_keeps_exact_network_credentials_receipt_binding_and_pair(self):
        c = self.c
        c.config["upstream"].update(username="local-only", password="test-a")
        c.config["secondHop"] = dict(host="8.8.8.8",port=443,scheme="https",username="first",password="test-b")
        before = deepcopy(c.config)
        c.interfaces = [dict(alias=before["interfaceAlias"],ip=before["listenIp"],prefixLength=23)]
        key = c.pairing
        receipt = c.receipt_path.read_bytes()
        c._vm_path.write_bytes(b"fixture")
        with mock.patch("settings.protect", side_effect=lambda text,*args,**kw:text):
            result = c.perform("save-rules",self.body)
            cfg, pair = settings.load(c.config_path)
        self.assertEqual(pair,key)
        self.assertEqual(c.receipt_path.read_bytes(),receipt)
        self.assertEqual(c._vm_path.read_bytes(),b"fixture")
        for field in ("upstream","secondHop","listenIp","listenPort","interfaceAlias","guestIp",
                      "prefixLength","blockRegions"):
            self.assertEqual(before[field],cfg[field])
        self.assertEqual(cfg["customRules"],[dict(domain="docs.example.org",enabled=True)])
        self.assertEqual(cfg["allowedRuleIds"],["claude.ai"])
        self.assertFalse(c.online)
        self.assertFalse(c.engine.live)
        self.assertTrue(c.verification["guest"]["ok"])
        self.assertNotEqual(c.revision,self.body["revision"])
        self.assertEqual(result["savedRevision"],c.revision)
        self.assertNotIn("test-a",json.dumps(result))
        with self.assertRaises(RevisionConflict):
            c.perform("save-rules",self.body)

    def test_invalid_partial_or_overbroad_rules_do_not_change_live_config(self):
        c=self.c
        old=deepcopy(c.config)
        for field in ("listenPort","upstream","interfaceAlias","secondHop","blockRegions","prefixLength","guestIp"):
            with self.assertRaises(ValueError):
                c.perform("save-rules",{**self.body,field:None})
        for bad in ({"revision":c.revision,"customRules":[]},{**self.body,"allowedRuleIds":None},
                    {**self.body,"customRules":[dict(domain="example.cn",enabled=True)]},
                    {**self.body,"customRules":[dict(domain="*.example.net",enabled=True)]}):
            with self.assertRaises(ValueError):
                c.perform("save-rules",bad)
        self.assertEqual(old,c.config)
        self.assertTrue(c.online)


class FailureChannels(unittest.IsolatedAsyncioTestCase):
    async def request(self, host="example.org", dns=None, hops=None, packet=None, observer=None):
        eng = core.Engine.__new__(core.Engine)
        eng._emit=mock.Mock()
        s=strict_session()
        r=asyncio.StreamReader()
        r.feed_data(packet or ("GET http://"+host+"/ HTTP/1.1\r\nHost: "+host+"\r\n\r\n").encode())
        w=output_stream()
        w.get_extra_info.return_value=("192.168.163.20",51234)
        if observer:
            await observer(s)
        async def simulate(peer, *a, **kw):
            up=asyncio.StreamReader()
            up.feed_data((hops or b"HTTP/1.1 502 offline\r\n")+b"Content-Length: 0\r\n\r\n")
            up.feed_eof()
            return up,output_stream()
        with mock.patch.object(core, "_resolve",return_value=["8.8.8.8"],side_effect=dns) as lookup, \
             mock.patch.object(asyncio,"open_connection",side_effect=simulate) as dial:
            await eng._client(s,r,w)
        row = s.traffic.snapshot()["rows"][0]
        kind = eng._emit.call_args.args[0]
        self.assertEqual(eng._emit.call_args.kwargs["stage"],row["stage"])
        self.assertIsNone(row["ip"])
        if kind=="deny":
            dial.assert_not_awaited()
        return row,kind,lookup.await_count

    async def test_policy_and_malfunction_are_distinct(self):
        for host,exc,stage,state,kind in [
            ("example.hk",None,"policy","blocked","deny"),
            ("example.org",core.Denied("加密 DNS 不可用"),"dns","error","error"),
            ("example.org",TimeoutError(),"dns","error","error"),
            ("example.org",None,"firstHop","error","error")]:
            row,action,_=await self.request(host,dns=exc)
            self.assertEqual((row["stage"],row["state"],action),(stage,state,kind))
            self.assertFalse(row["canSuggest"])

    async def test_second_hop_error_no_payload(self):
        with mock.patch.object(core.strict_upstream,"socks5_connect",side_effect=OSError("private details")):
            row,kind,_=await self.request(hops=b"HTTP/1.1 200 OK\r\n")
        self.assertEqual((row["stage"],row["state"],kind),("secondHop","error","error"))
        self.assertNotIn("private details",json.dumps(row))

    async def test_setup_timeout_retains_confirmed_hop_without_logging_transport_details(self):
        async def stalled(*args, **kwargs):
            await asyncio.Event().wait()

        with mock.patch.object(core, "SETUP_TIMEOUT", .1):
            with mock.patch.object(core,"_connect_request",side_effect=stalled):
                row,kind,_ = await self.request()
                self.assertEqual((row["stage"],kind),("firstHop","error"))
            with mock.patch.object(core.strict_upstream,"socks5_connect",side_effect=stalled):
                row,kind,_ = await self.request(hops=b"HTTP/1.1 200 OK\r\n")
                self.assertEqual((row["stage"],kind),("secondHop","error"))

    async def test_dns_policy_refusal_stays_policy(self):
        def deny(s,name):
            return [core._public_ip("1.2.3.4",s.countries)]
        row,kind,_=await self.request(dns=deny)
        self.assertEqual((row["stage"],kind),("policy","deny"))

    async def test_no_application_wait_or_dial_when_observer_absent(self):
        row,kind,n=await self.request("example.cn")
        self.assertEqual((kind,n),("deny",0))
        self.assertIsNone(row["pid"])
        self.assertEqual(row["attribution"],"offline")

    async def test_immediate_denial_captures_live_owner_without_access(self):
        async def start(s):
            monitor=s.traffic
            monitor.authorize(bytes(32))
            async def reply(reader,writer,key,nonce,seq,ports):
                return b"-" if ports==b"-" else b"51234:2701:Y3VybC5leGU="
            monitor._exchange=reply
            task=asyncio.create_task(monitor.observe(None,output_stream(),{b"nonce":[b"0"*32]}))
            async def stop():
                monitor.authorize(None)
                await asyncio.wait_for(task,1)
            self.addAsyncCleanup(stop)
            while not monitor.ready:
                await asyncio.sleep(0)
        row,kind,n=await self.request("example.mo",observer=start)
        self.assertEqual((kind,n),("deny",0))
        self.assertEqual((row["app"],row["pid"]),("curl.exe",2701))
        self.assertEqual(row["attribution"],"matched")

    async def test_missing_reply_is_bounded(self):
        async def stalled(s):
            s.traffic.ready=True
        row,kind,n=await asyncio.wait_for(self.request("example.mo",observer=stalled),.45)
        self.assertEqual((kind,n),("deny",0))
        self.assertIsNone(row["app"])
        self.assertEqual(row["attribution"],"unconfirmed")

    async def test_log_stores_only_expected_failure_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            ctrl=Controller(Path(temp),FakeDeploy(),FakeEngine,False)
            ctrl.engine_event(dict(kind="error",stage="secondHop",host="example.org",
                                   message="连接失败",raw="discard-me",pid=100))
            row=ctrl.state()["events"][0]
            self.assertEqual((row["action"],row["stage"]),("error","secondHop"))
            self.assertNotIn("discard-me",json.dumps(row))
            self.assertNotIn("pid",row)
