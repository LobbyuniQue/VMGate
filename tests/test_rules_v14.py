"""Offline regression checks for v1.4 rule lifetimes, accounting and failure classification."""
import asyncio
import contextlib
import http.client
import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app
import changes
import claude_rules as rules
from controller import Controller, RevisionConflict
import core
import domain_policy
import settings
from test_allowed_rules import OUTER
from test_control import FakeDeploy, FakeEngine
from test_core import hello
from test_strict_core import output_stream, strict_session, with_ech
from traffic import Traffic

HOST = "one.google.com"


def grant(end, domain=HOST):
    return dict(domain=domain, enabled=True, expiresAt=end)


class GrantSettings(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.c = Controller(self.folder, FakeDeploy(), FakeEngine, False)
        self.addCleanup(self.c.close)
        self.end = int(rules.grant_now()) + 900

    def preview(self, items):
        draft = dict(allowedRuleIds=self.c.config["allowedRuleIds"], customRules=items)
        plan = self.c.perform("preview", dict(target="save-rules", revision=self.c.revision, draft=draft))
        return dict(**draft, revision=self.c.revision), plan

    def save(self, items):
        body, plan = self.preview(items)
        self.c.perform("save-rules", body, review=plan["proof"])
        return plan

    def test_domain_and_duration_are_validated_including_type_confusion(self):
        with patch.object(rules, "grant_now", return_value=1800000000), patch.object(rules.time, "time", return_value=1800000000):
            for minutes in (15, 60):
                row = rules.check_custom(dict(domain="ONE.GOOGLE.COM.", minutes=minutes))
                self.assertEqual(row, dict(domain=HOST, expiresAt=1800000000 + minutes*60))
            self.assertEqual(rules.check_custom(dict(domain=HOST)), {"domain":HOST})
            for value in (True, "15", None, 60.0, -1, 14, 1440):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    rules.check_custom(dict(domain=HOST, minutes=value))
            for value in ("example.cn", "example.hk", "example.mo", "claude.ai", "*.google.com",
                          "https://one.google.com/", "1.1.1.1", "127.0.0.1"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    rules.check_custom(dict(domain=value, minutes=15))
            for end in (None, True, "1800000900", 1800000900.0, 0, -1, 1800003601):
                with self.subTest(end=end), self.assertRaises(ValueError):
                    rules.normalize_custom([grant(end)])

    def test_clock_rollback_does_not_extend_or_revive_a_grant(self):
        with patch.object(rules.time, "time", side_effect=[1000, 1005, 900, 2000, 1005]), \
             patch.object(rules.time, "monotonic", side_effect=[10,15,16,17,18]):
            clock = rules.GrantClock()
            self.assertEqual([clock() for _ in range(4)], [1005,1006,2000,2001])

    def test_preview_default_is_separate_from_stable_and_explicit_state_directory(self):
        with patch("deploy.kit.GUEST_RELEASES", ("v1.4-rc.1",)):
            preview=settings.local_directory()
        with patch("deploy.kit.GUEST_RELEASES", ("v1.3.1",)):
            stable=settings.local_directory()
        self.assertEqual(preview.name.lower(), "vmgate-preview")
        self.assertEqual(stable.name.lower(), "vmgate")
        self.assertEqual(self.c.directory, self.folder)

    def test_temporary_rules_never_enter_config_snapshots_or_a_restarted_app(self):
        permanent = {"domain":"static.example.com","enabled":True}
        self.save([permanent])
        history = self.c.rule_history.copy()
        plan = self.save([grant(self.end), permanent])
        self.assertEqual(plan["temporaryRules"], 1)
        self.assertEqual(plan["activeRules"], 2)
        self.assertIn("临时启用", plan["rows"][0]["after"])
        self.assertEqual(self.c.rule_history, history)
        self.assertEqual(self.c.state()["config"]["customRules"][0]["expiresAt"], self.end)
        self.assertFalse(self.c.state()["status"]["online"])
        self.assertTrue(self.c.config["blockRegions"])
        self.save([grant(self.end), dict(permanent,enabled=False)])
        self.assertNotIn(HOST, self.c.config_path.read_text("utf-8"))
        self.assertNotIn("expiresAt", json.dumps(self.c.rule_history))
        loaded = Controller(self.folder, FakeDeploy(), FakeEngine, False)
        self.addCleanup(loaded.close)
        self.assertEqual(loaded.config["customRules"], [dict(permanent,enabled=False)])
        self.assertEqual(loaded.pairing, self.c.pairing)
        self.assertNotIn(HOST, json.dumps(loaded.state()))
        self.assertEqual(loaded.rule_history[0]["customRules"], [permanent])
        forged = dict(loaded.rule_history[0],customRules=[grant(self.end)])
        self.assertEqual(changes.load_history([forged]), ([],True))

    def test_no_silent_renewal_or_promotion_and_expired_review_is_rejected(self):
        body,plan = self.preview([grant(self.end)])
        with self.assertRaises(ValueError):
            self.c.perform("save-rules",body)
        with self.assertRaises(ValueError):
            self.c.perform("save-rules",dict(body,customRules=[grant(self.end+5)]),review=plan["proof"])
        with patch.object(rules,"grant_now",return_value=self.end):
            with self.assertRaisesRegex(ValueError,"已到期"):
                self.c.perform("save-rules",body,review=plan["proof"])
        self.c.perform("save-rules",body,review=plan["proof"])
        with self.assertRaises(RevisionConflict):
            self.c.perform("save-rules",body,review=plan["proof"])
        stripped,review = self.preview([dict(domain=HOST,enabled=True)])
        self.assertIn("长期",review["rows"][0]["after"])
        with self.assertRaisesRegex(ValueError,"有效期"):
            self.c.perform("save-rules",stripped)
        with patch.object(rules,"grant_now",return_value=self.end+1):
            self.assertEqual(self.c.state()["expiredRules"],[HOST])
            _,same=self.preview([grant(self.end)])
            self.assertEqual(same["activeRules"],0)
            self.save([])
        self.assertEqual(self.c.config["customRules"],[])

    def test_rebind_or_change_of_profile_drops_permissions(self):
        self.save([grant(self.end)])
        c=self.c
        cfg=dict(settings.display(c.config),listenPort=c.config["listenPort"]+1)
        plan=c.perform("preview",dict(target="save",revision=c.revision,draft=cfg))
        self.assertTrue(plan["rebind"])
        self.assertEqual(plan["temporaryRules"],0)
        self.assertTrue(any(x["label"]==HOST and x["after"]=="未添加" for x in plan["rows"]))
        c.perform("save",dict(cfg,revision=c.revision),review=plan["proof"])
        self.assertEqual(c.config["customRules"],[])
        self.save([grant(self.end)])
        original=c.profiles.current
        c.perform("create-profile",dict(revision=c.revision,name="Lab",guestIp="192.168.163.44"))
        other=next(i for i in c.profiles.names if i!=original)
        for key in (other,original):
            c.perform("select-profile",dict(revision=c.revision,id=key))
            self.assertEqual(c.config["customRules"],[])
            self.assertIsNone(c.state()["ruleActivity"])

    def test_authenticated_check_during_watchdog_does_not_write_or_save(self):
        c=self.c
        panel=app.LocalPanel(c)
        threading.Thread(target=panel.serve_forever,daemon=True).start()
        self.addCleanup(panel.server_close)
        self.addCleanup(panel.shutdown)

        def call(path, headers=None, payload=None):
            h=http.client.HTTPConnection("127.0.0.1",panel.server_port,timeout=4)
            try:
                h.request("POST" if payload else "GET",path,headers=headers or {},
                          body=json.dumps(payload).encode() if payload else None)
                r=h.getresponse()
                return r.status,dict(r.getheaders()),r.read()
            finally:
                h.close()

        cookie=call("/open?key="+panel.ticket)[1]["Set-Cookie"].split(";")[0]
        headers={"Cookie":cookie,"X-VMGate-Token":panel.token,"Content-Type":"application/json"}
        self.assertEqual(call("/rules.js")[0],403)
        self.assertEqual(call("/rules.js",headers)[0],200)
        rev=c.revision
        with c.operation:
            c.reviewing_link=True
            self.assertTrue(c.state()["status"]["reviewingLink"])
            self.assertTrue(c.state()["status"]["busy"])
            payload=dict(domain=HOST,minutes=15)
            self.assertEqual(call("/api/check-rule",{},payload)[0],403)
            status,_,result=call("/api/check-rule",headers,payload)
            self.assertEqual(status,200)
            row=dict(json.loads(result),enabled=True)
            self.assertGreater(row["expiresAt"],rules.grant_now())
            draft=dict(allowedRuleIds=[],customRules=[row])
            self.assertEqual(call("/api/preview",headers,dict(target="save-rules",revision=rev,draft=draft))[0],400)
            self.assertFalse(c.config_path.exists())
            self.assertEqual(c.revision,rev)
            c.reviewing_link=False
        status,_,result=call("/api/preview",headers,dict(target="save-rules",revision=rev,draft=draft))
        self.assertEqual(status,200)
        headers["X-VMGate-Review"]=json.loads(result)["proof"]
        self.assertEqual(call("/api/save-rules",headers,dict(**draft,revision=rev))[0],200)
        self.assertEqual(c.config["customRules"],[row])
        self.assertNotIn(HOST,c.config_path.read_text("utf-8"))

    def test_damaged_name_list_fails_closed_and_has_no_success_label(self):
        with patch.object(domain_policy,"verify_policy",side_effect=domain_policy.DomainPolicyError("sample")):
            self.assertFalse(self.c.verify_country())
            self.assertFalse(self.c.state()["ruleSources"]["domains"]["ready"])
            with self.assertRaises(ValueError):
                self.c.probe(self.c.config)
            self.assertFalse(self.c.engine.live)

    def test_only_live_rule_identifiers_and_last_twelve_denied_domains_are_kept(self):
        traffic=Traffic()
        for i in range(30):
            traffic.ech_denied(f"site-{i}.example.org")
        traffic.ech_denied("site-27.example.org")
        for _ in range(7):
            traffic.rule_hit("rotating.w.hcaptcha.com")
        data=traffic.rule_snapshot()
        self.assertEqual(len(data["denied"]),12)
        self.assertEqual(data["denied"][0]["count"],2)
        self.assertEqual(data["hits"]["rotating.w.hcaptcha.com"]["count"],7)
        data["hits"].clear()
        self.assertTrue(traffic.rule_snapshot()["hits"])
        traffic.clear()
        self.assertEqual(traffic.rule_snapshot(),{"hits":{},"denied":[]})


class GrantTransport(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = core.Engine.__new__(core.Engine)
        self.engine._emit = Mock()
        self.session = strict_session()
        self.end = int(rules.grant_now()) + 900
        self.configure(self.end)

    def configure(self, until):
        self.session.config = core.Config.read(dict(settings.DEFAULT, customRules=[grant(until)]))

    async def handshake(self, packet=None, ips=("8.8.8.8",), *, resolve=None, tunnel=None, drain_error=False):
        incoming, writer = asyncio.StreamReader(), output_stream()
        incoming.feed_data(f"CONNECT {HOST}:443 HTTP/1.1\r\n\r\n".encode() + (packet or with_ech(HOST, OUTER)))
        incoming.feed_eof()

        async def dns(session, host, typ):
            return [core._public_ip(ip,session.countries) for ip in ips if (typ=="AAAA") == (":" in ip)]

        upstream = output_stream()
        if drain_error:
            upstream.drain.side_effect=ConnectionResetError()
        conn = tunnel or AsyncMock(return_value=(asyncio.StreamReader(), upstream))
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(core,"_dns",dns))
            if resolve:
                stack.enter_context(patch.object(core,"_resolve",resolve))
            stack.enter_context(patch.object(core,"_tunnel",conn))
            stack.enter_context(patch.object(core,"_relay",new_callable=AsyncMock))
            await self.engine._client(self.session,incoming,writer)
        return self.session.traffic.snapshot()["rows"][0], conn

    async def test_only_real_successful_ech_use_counts_and_ordinary_tls_remains_available(self):
        activity = self.session.traffic.rule_snapshot
        normal,_ = await self.handshake(packet=hello(HOST))
        self.assertIsNone(normal["rule"])
        self.assertEqual(activity()["hits"],{})
        failed,_ = await self.handshake(drain_error=True)
        self.assertEqual(failed["state"], "error")
        self.assertEqual(activity()["hits"],{})
        row,_ = await self.handshake()
        self.assertEqual(row["rule"], HOST)
        self.assertEqual(activity()["hits"][HOST]["count"],1)
        with patch.object(rules,"grant_now",return_value=self.end):
            blocked,conn = await self.handshake()
            conn.assert_not_awaited()
            self.assertEqual(blocked["stage"],"ech")
            self.assertEqual(activity()["denied"][0]["domain"],HOST)
            normal,conn = await self.handshake(packet=hello(HOST))
            conn.assert_awaited_once()
            self.assertIsNone(normal["rule"])
        self.assertEqual(activity()["hits"][HOST]["count"],1)
        self.session.cancel()
        self.assertEqual(activity(),{"hits":{},"denied":[]})

    async def test_timed_rules_do_not_change_sni_or_region_policy(self):
        for address in ("1.2.3.4","1.2.3.5","1.2.3.6","9.9.9.9","127.0.0.1"):
            with self.subTest(address=address):
                row,conn=await self.handshake(ips=("8.8.8.8",address))
                conn.assert_not_awaited()
                self.assertEqual(row["state"],"blocked")
        row,conn=await self.handshake(packet=with_ech("other.example.com", OUTER))
        conn.assert_not_awaited()
        self.assertEqual(row["state"],"blocked")
        self.assertEqual(self.session.traffic.rule_snapshot(),{"hits":{},"denied":[]})

    async def test_expiry_while_resolving_or_opening_never_forwards_the_hello(self):
        clock = Mock(return_value=self.end - 1)
        async def delayed_dns(*args):
            clock.return_value = self.end
            return ["8.8.8.8"]
        upstream=output_stream()
        async def delayed_open(*args):
            clock.return_value = self.end
            return asyncio.StreamReader(),upstream
        with patch.object(rules,"grant_now",clock):
            row,conn = await self.handshake(resolve=delayed_dns)
            conn.assert_not_awaited()
            self.assertIn("到期",row["reason"])
            clock.return_value=self.end-1
            row,_ = await self.handshake(tunnel=delayed_open)
            upstream.write.assert_not_called()
            upstream.transport.abort.assert_called_once()
            self.assertEqual(row["state"],"blocked")
            self.assertFalse(self.session.traffic.rule_snapshot()["hits"])

    async def test_setup_wait_is_interrupted_by_grant_deadline_without_an_idle_timeout(self):
        async def slow_resolve(*args):
            await asyncio.sleep(10)
        with patch.object(rules,"grant_now",return_value=self.end-.06):
            row,conn=await asyncio.wait_for(self.handshake(resolve=slow_resolve),1.5)
        conn.assert_not_awaited()
        self.assertIn("到期",row["reason"])
        self.assertEqual(row["state"],"blocked")

    async def test_expiry_rechecks_both_directions_and_cancels_a_stalled_write(self):
        for direction in ("uploaded", "downloaded"):
            with self.subTest(direction=direction):
                clock = Mock(return_value=self.end-1)
                async def read(_):
                    clock.return_value = self.end
                    return b"expired"
                target = output_stream()
                with patch.object(rules, "grant_now", clock), self.assertRaises(core.GrantExpired):
                    await core._copy(Mock(read=read), target, activity=core._TunnelActivity(0, expires_at=self.end),
                                     direction=direction)
                target.write.assert_not_called()

        # A stalled drain must not keep the other direction or the grant alive.
        started, cancelled = asyncio.Event(), asyncio.Event()
        async def stall():
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()
        incoming = asyncio.StreamReader()
        incoming.feed_data(b"already authorized")
        target = output_stream()
        target.drain = stall
        with patch.object(rules, "grant_now", return_value=self.end-.12), self.assertRaises(core.GrantExpired):
            # Use the real monotonic deadline for the wait; advance only the
            # synthetic grant clock when the writer starts to block.
            async def expire():
                await started.wait()
                rules.grant_now.return_value = self.end
            timer = asyncio.create_task(expire())
            try:
                await asyncio.wait_for(core._relay(incoming, output_stream(), asyncio.StreamReader(), target,
                                                   expires_at=self.end), 1.5)
            finally:
                timer.cancel()
                await asyncio.gather(timer, return_exceptions=True)
        self.assertTrue(cancelled.is_set())

    async def test_active_loopback_only_the_ech_tunnel_expires(self):
        """Two real TCP streams, synthetic TLS greetings, loopback-only upstream."""
        listener = self.session
        self.configure(int(rules.grant_now())+3)
        jobs=set()
        async def echo(reader,writer):
            try:
                while chunk:=await reader.read(4096):
                    writer.write(chunk)
                    await writer.drain()
            except ConnectionError:
                pass
            finally:
                writer.close()
        def serve(reader,writer):
            job=asyncio.create_task(self.engine._client(listener,reader,writer))
            jobs.add(job)

        async with await asyncio.start_server(echo,"127.0.0.1",0) as up, \
                   await asyncio.start_server(serve,"127.0.0.1",0) as guest:
            async def local(*args):
                return await asyncio.open_connection("127.0.0.1",up.sockets[0].getsockname()[1])

            async def open_tunnel(hello_bytes):
                r,w=await asyncio.open_connection("127.0.0.1",guest.sockets[0].getsockname()[1])
                self.addCleanup(w.close)
                w.write(f"CONNECT {HOST}:443 HTTP/1.1\r\n\r\n".encode()+hello_bytes)
                await w.drain()
                self.assertIn(b"200",await asyncio.wait_for(r.readuntil(b"\r\n\r\n"),2))
                self.assertEqual(await asyncio.wait_for(r.readexactly(len(hello_bytes)),2),hello_bytes)
                return r,w

            with patch.object(core,"_resolve",AsyncMock(return_value=["8.8.8.8"])), \
                 patch.object(core,"_tunnel",local):
                er,ew=await open_tunnel(with_ech(HOST,OUTER))
                nr,nw=await open_tunnel(hello(HOST))
                try:
                    with contextlib.suppress(ConnectionError):
                        self.assertEqual(await asyncio.wait_for(er.read(1),4),b"")
                    nw.write(b"still here")
                    await nw.drain()
                    self.assertEqual(await asyncio.wait_for(nr.readexactly(10),1),b"still here")
                    self.assertFalse(listener.closed)
                    self.assertEqual(listener.traffic.rule_snapshot()["hits"][HOST]["count"],1)
                    self.assertTrue(any("到期" in args.args[1] for args in self.engine._emit.call_args_list))
                finally:
                    ew.close()
                    nw.close()
                    listener.cancel()
                    await asyncio.wait_for(asyncio.gather(*jobs),2)


class HeartbeatReasons(unittest.IsolatedAsyncioTestCase):
    async def test_distinguish_timeouts_changes_unknowns_and_failures_without_raw_diagnostics(self):
        for failure,code in ((TimeoutError("private address"),"timeout"),(None,"changed"),
                             (core.ProxyAuthDenied("private token"),"auth"),
                             (core.Denied("private detail"),"unverified"),
                             (ConnectionResetError("private host"),"network")):
            with self.subTest(code=code):
                engine=core.Engine.__new__(core.Engine)
                engine._probes=set()
                live=engine._session=core.Session(core.Config.read(settings.DEFAULT))
                live.exit_country="US"
                live.exit_marker=b"one"
                live.guard_token=object()
                async def result(probe):
                    if failure:
                        raise failure
                    probe.exit_marker=b"two"
                    return "US"
                with patch.object(core,"_verify_exit",result),patch.object(core,"_check_chain"):
                    with self.assertRaises(core.HeartbeatError) as caught:
                        await engine._heartbeat(live.guard_token)
                self.assertEqual(caught.exception.code,code)
                self.assertNotIn("private",str(caught.exception))
                self.assertTrue(live.closed)
                self.assertFalse(engine._probes)


if __name__=="__main__":
    unittest.main()
