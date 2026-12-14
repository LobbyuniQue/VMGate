"""Isolated guest reporting, admission, session lifetime and control-plane boundaries."""
import asyncio
import base64
import http.client
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import zipfile

from test_control import app, Controller, FakeDeploy, FakeEngine
from test_strict_core import core, strict_session, output_stream
import traffic
from deploy import observer
from controller import RevisionConflict


class TrafficHistory(unittest.TestCase):
    def test_active_entries_not_evicted_by_denials_and_no_unbounded_history(self):
        now = 340
        monitor = traffic.Traffic(lambda:now)
        live = monitor.begin(41112, "example.org",443)
        live.connected("8.8.8.8",12.5,None)
        live.transferring(230)
        now += .023
        live.first_byte()
        live.first_byte()
        self.assertEqual(live.data["firstByteMs"],23)
        live.count("downloaded",2056)
        for i in range(400):
            flow = monitor.begin(42114+i,"denied.net",443)
            monitor.finish(flow,"blocked","test")
            monitor.finish(flow,"closed")
        view = monitor.snapshot()
        self.assertEqual(sum(view["samples"]),401)
        self.assertEqual(len(view["rows"]),1+traffic.HISTORY_LIMIT)
        self.assertEqual(view["rows"][0]["downloaded"],2056)
        self.assertEqual(view["rows"][1]["state"],"blocked")
        view["rows"][0]["app"] = "forged"
        now += 301
        view = monitor.snapshot()
        self.assertEqual(sum(view["samples"]),0)
        self.assertEqual(len(view["rows"]),1)
        self.assertEqual(view["rows"][0]["durationMs"],301023)
        self.assertIsNone(view["rows"][0]["app"])
        monitor.finish(live,"closed")
        now += 100
        self.assertEqual(monitor.snapshot()["rows"][0]["durationMs"],301023)
        now += 201
        self.assertFalse(monitor.snapshot()["rows"])

    def test_labels_only_known_ports_safe_names_and_unique(self):
        expected = b"51303:115:"+base64.b64encode("软件.exe".encode())
        req = {51303:None}
        self.assertEqual(traffic.parse_owners(expected,req),[(51303,115,"软件.exe")])
        for data in (expected+b","+expected, b"51303:1:????", b"1:1:YWJj", b"51303:0:YWJj",
                     b"51303:4294967296:YWJj", b"51303:2:", b"51303:2:AA==", b"invalid",
                     *(b"51303:2:"+base64.b64encode(v) for v in
                       [b"real\n",b"C:\\hidden",b"../name",b"<img>",b"x"*97,"abc\u202e.exe".encode()])):
            with self.subTest(data=data[:28]),self.assertRaises(ValueError):
                traffic.parse_owners(data,req)

    def test_key_binds_sequence_nonce_and_direction(self):
        key = os.urandom(32)
        signatures = {traffic.sign(key,n,d,s,b) for n in (b"aa",b"bb") for d in (b"S",b"C")
                      for s in (0,1) for b in (b"1", b"-")}
        self.assertEqual(len(signatures),16)


class MonitorEngine(FakeEngine):
    key = None
    def set_observer_key(self,key):
        self.key = key
    def connections(self):
        return {"rows":[],"session":"sample-id"} if self.live else None


class ObserverActions(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.dir = Path(root.name)
        self.ctrl = Controller(self.dir,FakeDeploy(),MonitorEngine,False)

    def perform(self,action,**args):
        rev = self.ctrl._start_revision() if action == "start" else self.ctrl.revision
        return self.ctrl.perform(action,dict(revision=rev, **args))

    def enroll(self):
        self.perform("kit")
        spec = self.ctrl.deploy.spec
        receipt = {k:spec[k] for k in ("pairingId","listenIp","listenPort","guestIp")}
        self.perform("guest",receipt=dict(receipt,schema=1,platform="Windows",installed=True))

    def test_kit_authentication_no_proxy_secrets_rotation_revoke_and_listener_lifetime(self):
        c = self.ctrl
        with self.assertRaises(ValueError):
            self.perform("observer-kit")
        self.enroll()
        c.config["upstream"].update(username="private-identity",password="no-copy-secret")
        rev = c.revision
        payload = self.perform("observer-kit")
        with zipfile.ZipFile(io.BytesIO(payload)) as z:
            self.assertEqual(set(z.namelist()),{"observer.ini","Observer.cs","Start-Observer.cmd","使用说明.txt"})
            raw = b"".join(z.read(f) for f in z.namelist())
            for secret in (c.pairing,"private-identity","no-copy-secret"):
                self.assertNotIn(secret.encode(),raw)
            self.assertNotIn(b"\n",z.read("Start-Observer.cmd").replace(b"\r\n",b""))
            key = bytes.fromhex(z.read("observer.ini").decode().splitlines()[-1])
        self.assertEqual(len(key),32)
        self.assertEqual(observer.load(self.dir,c.pairing),key)
        self.assertIsNone(observer.load(self.dir,"other-pair"))
        self.assertNotIn(key.hex(),json.dumps(c.state()))
        self.assertTrue(c.state()["observerIssued"])
        with self.assertRaises(RevisionConflict):
            c.perform("revoke-observer",{"revision":rev})
        self.perform("start")
        self.assertEqual(c.engine.key,key)
        self.assertTrue(c.connections()["online"])
        self.perform("observer-kit")
        self.assertNotEqual(c.engine.key,key)
        self.perform("revoke-observer")
        self.assertTrue(c.engine.live)
        self.assertIsNone(c.engine.key)
        self.assertFalse(c.state()["observerIssued"])
        self.perform("stop")
        self.assertFalse(c.connections()["online"])
        self.assertIsNone(c.connections()["traffic"])

    def test_isolated_profile_and_corrupt_marker_do_not_authenticate(self):
        c = self.ctrl
        self.enroll()
        self.perform("observer-kit")
        old = c.pairing
        p = self.dir / observer.FILE
        self.assertTrue(observer.load(self.dir,old))
        p.write_bytes(p.read_bytes()+b"1")
        self.assertIsNone(observer.load(self.dir,old))
        self.perform("observer-kit")
        self.perform("create-profile",name="Lab",guestIp="192.168.163.34")
        alt = next(k for k in c.profiles.names if k != c.profiles.current)
        self.perform("select-profile",id=alt)
        self.assertFalse(c.state()["observerIssued"])
        self.assertIsNone(c.connections()["traffic"])
        self.assertNotEqual(c.pairing,old)

    def test_connections_are_loopback_authenticated_check_rule_requires_token(self):
        c = self.ctrl
        server = app.LocalPanel(c)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        def req(path,headers=None,body=None):
            h = http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=4)
            try:
                h.request("GET" if body is None else "POST",path,headers=headers or {},
                          body=json.dumps(body).encode() if body is not None else None)
                response=h.getresponse()
                return response.status,dict(response.getheaders()),response.read()
            finally:
                h.close()
        self.assertEqual(req("/api/connections")[0],403)
        headers = {"Cookie":req("/open?key="+server.ticket)[1]["Set-Cookie"].split(";")[0]}
        self.assertEqual(req("/api/connections",{**headers,"Host":"other.invalid"})[0],403)
        status,head,body = req("/api/connections",headers)
        self.assertEqual((status,head["Cache-Control"],json.loads(body)["traffic"]),(200,"no-store",None))
        self.assertEqual(req("/api/check-rule",headers,{"domain":"example.org"})[0],403)
        rules = dict(allowedRuleIds=["claude.ai"],customRules=[],revision=c.revision)
        public = {"Content-Type":"application/json"}
        self.assertEqual(req("/api/save-rules",public,rules)[0],403)
        self.assertEqual(req("/api/save-rules",headers,rules)[0],403)
        headers.update({"X-VMGate-Token":server.token,"Content-Type":"application/json"})
        rev = c.revision
        self.assertEqual(json.loads(req("/api/check-rule",headers,{"domain":"EXAMPLE.ORG."})[2]),
                         {"domain":"example.org"})
        self.assertEqual(req("/api/check-rule",headers,{"domain":"*.example.org"})[0],400)
        self.assertEqual(c.revision,rev)
        self.enroll()
        status,meta,body = req("/api/observer-kit",headers,{"revision":c.revision})
        self.assertEqual(status,200)
        self.assertIn("VMGate-Observer.zip",meta["Content-Disposition"])
        self.assertTrue(zipfile.is_zipfile(io.BytesIO(body)))
        marker = c.state()["observerIssued"]
        self.assertTrue(marker)
        rules["revision"] = c.revision
        self.assertEqual(req("/api/save-rules",headers,{**rules,"upstream":{}})[0],400)
        status,meta,body = req("/api/save-rules",headers,rules)
        self.assertEqual((status,meta["Cache-Control"]),(200,"no-store"))
        saved = json.loads(body)
        self.assertEqual(saved["savedRevision"],c.revision)
        self.assertEqual(saved["state"]["config"]["allowedRuleIds"],["claude.ai"])
        self.assertEqual(saved["state"]["observerIssued"],marker)
        self.assertEqual(req("/api/save-rules",headers,rules)[0],409)
        self.assertEqual(req("/api/probe",headers,{"revision":rules["revision"]})[0],409)


class ObserverProtocol(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.mon = traffic.Traffic()
        self.key = os.urandom(32)
        self.mon.authorize(self.key)
        self.client = b"3489"*8
        self.reader = asyncio.StreamReader()
        self.writer = output_stream()
        self.sent = asyncio.Queue()
        self.writer.write.side_effect = self.sent.put_nowait
        self.task = asyncio.create_task(self.mon.observe(self.reader,self.writer,{b"nonce":[self.client]}))
        self.nonce = self.client + (await asyncio.wait_for(self.sent.get(),1)).strip()
        await self.frame(0,b"-")

    async def asyncTearDown(self):
        self.task.cancel()
        await asyncio.gather(self.task,return_exceptions=True)

    async def frame(self,seq,body):
        value = await asyncio.wait_for(self.sent.get(),1)
        self.assertEqual(value,traffic.sign(self.key,self.nonce,b"S",seq,body)+b" "+body+b"\n")

    def feed(self,seq,body):
        self.reader.feed_data(traffic.sign(self.key,self.nonce,b"C",seq,body)+b" "+body+b"\n")

    async def test_lock_releases_history_timer_and_observer_key(self):
        f = self.mon.begin(35555,"example.org",443)
        self.mon.finish(f,"closed")
        timer = self.mon._expiry
        self.assertTrue(timer)
        self.mon.clear()
        self.assertTrue(timer.cancelled())
        self.assertFalse(self.mon.snapshot()["rows"])
        self.assertIsNone(self.mon.key)

    async def test_rejected_replay_wrong_sequence(self):
        self.mon.begin(47474,"sample.org",443)
        self.feed(0,b"-")
        await self.frame(1,b"47474")
        self.feed(0,b"-")
        with self.assertRaisesRegex(ValueError,"signature"):
            await self.task
        self.assertFalse(self.mon.ready)
        self.assertIsNone(self.mon.snapshot()["rows"][0]["pid"])

    async def test_closed_or_reused_port_cannot_inherit_old_label(self):
        old = self.mon.begin(45678,"old.net",443)
        self.feed(0,b"-")
        await self.frame(1,b"45678")
        self.mon.finish(old,"closed")
        new = self.mon.begin(45678,"new.net",443)
        self.feed(1,b"45678:17:b2xkLmV4ZQ==")
        await self.frame(2,b"45678")
        self.assertIsNone(old.data["app"])
        self.assertIsNone(new.data["app"])
        self.feed(2,b"45678:25:bmV3LmV4ZQ==")
        await asyncio.sleep(.12)
        self.assertEqual(new.data["app"],"new.exe")
        self.assertEqual(new.data["pid"],25)

    async def test_revoke_releases_short_connection_without_waiting_for_the_grace_timer(self):
        self.feed(0,b"-")
        flow = self.mon.begin(45222,"example.hk",443)
        await self.frame(1,b"45222")
        with mock.patch("traffic.OWNER_GRACE",30):
            waiter = asyncio.create_task(self.mon.identify_denial(flow))
            await asyncio.sleep(0)
            self.assertIsNotNone(flow.owner_ready)
            self.mon.authorize(None)
            self.feed(1,b"45222:17:b2xkLmV4ZQ==")
            await asyncio.wait_for(waiter,1)
            await asyncio.wait_for(self.task,1)
        self.assertIsNone(flow.owner_ready)
        self.assertIsNone(flow.data["pid"])
        self.assertEqual(flow.data["attribution"],"offline")

    async def test_revoke_discards_pending_answer(self):
        flow = self.mon.begin(41111,"sample.org",443)
        self.feed(0,b"-")
        await self.frame(1,b"41111")
        self.mon.authorize(None)
        self.feed(1,b"41111:17:b2xkLmV4ZQ==")
        await asyncio.wait_for(self.task,1)
        self.assertIsNone(flow.data["pid"])
        self.assertFalse(self.mon.ready)
        self.writer.close.assert_called_once()

    async def test_unauthenticated_or_malformed_frames_are_never_proxied(self):
        eng = core.Engine.__new__(core.Engine)
        eng._emit,eng._snapshot = mock.Mock(),mock.Mock()
        s = strict_session()
        for malformed in (b"",b"Nonce: test\r\n",b"Nonce: "+self.client+b"\r\n"):
            reader = asyncio.StreamReader()
            reader.feed_data(traffic.HELLO+b"\r\n"+malformed+b"\r\n")
            reader.feed_eof()
            out = output_stream()
            with mock.patch.object(core,"_tunnel",new_callable=mock.AsyncMock) as tunnel:
                await eng._client(s,reader,out)
                tunnel.assert_not_awaited()
                out.write.assert_not_called()
                self.assertFalse(s.traffic.snapshot()["rows"])
                self.assertEqual(s.observers,0)
        eng._emit.assert_not_called()
