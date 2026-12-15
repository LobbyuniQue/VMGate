"""Failure-first network monitor. These tests require no machine network changes."""
from pathlib import Path
import sys
import tempfile
import ipaddress
import asyncio
import threading
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import link_guard
import core
from controller import Controller
from deploy.kit import GUEST_BUILD
from test_control import FakeDeploy, FakeEngine, configured
from test_expiry import enroll


class SafetyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = 101.
        self.c = Controller(tmp.name, FakeDeploy(), FakeEngine, False, clock=lambda: self.now)
        self.addCleanup(self.c.close)
        self.receipt = enroll(self.c)
        self.link = Mock(return_value=("default", "pid"))
        self.c.link_snapshot = self.link

    def start(self):
        self.c.perform("start", {"revision": self.c._start_revision()})

    def test_live_auth_failure_guides_to_credentials_without_exposing_details(self):
        self.start()
        self.c.engine.link_failure("secondHop", "auth")
        state = self.c.state()
        self.assertFalse(state["status"]["online"])
        self.assertFalse(state["status"]["running"])
        for item in (state["verification"]["upstream"], state["lastLock"]):
            self.assertEqual(item["failedStage"], "secondHop")
            self.assertEqual(item["heartbeatFailure"], "auth")
            self.assertIn("认证", item["message"])

    def test_receipt_cannot_replace_a_newer_build_even_after_clock_change(self):
        c = self.c
        c.accept_receipt(dict(self.receipt, guestBuild=GUEST_BUILD, checkedAt="2026-02-02T00:00:00Z"))
        before = c.receipt_path.read_bytes()
        for build in range(GUEST_BUILD):
            with self.assertRaisesRegex(ValueError, "旧版"):
                c.accept_receipt(dict(self.receipt, guestBuild=build, checkedAt="2026-02-03T00:00:00Z"))
            self.assertEqual(c.receipt_path.read_bytes(), before)

    def test_review_marker_overrides_cached_positive_receipt(self):
        self.c._receipt_review_path.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "回执"):
            self.start()
        self.assertFalse(self.c.engine.live)

    def test_route_change_during_start_cannot_open(self):
        self.link.side_effect = [("default", "pid"), ("changed", "pid")]
        with self.assertRaisesRegex(ValueError, "变化"):
            self.start()
        self.assertFalse(self.c.engine.live)
        self.assertFalse(self.c._admit())

    def test_change_interrupts_even_while_control_is_busy_and_stays_locked(self):
        self.start()
        with self.c.operation:
            self.link.return_value = ("new route", "pid")
            self.c._renew_link()
            self.assertFalse(self.c.engine.live)
            self.assertFalse(self.c._admit())
            self.assertFalse(self.c.verification["upstream"]["ok"])
            self.assertIn("变化", self.c.last_lock["message"])
            self.link.return_value = ("default", "pid")
            self.c._renew_link()
            self.assertFalse(self.c._admit())
        self.start()
        self.assertTrue(self.c._admit())

    def test_unreadable_route_is_terminal_and_errors_do_not_expose_config(self):
        self.start()
        self.link.side_effect = OSError("private value")
        self.c._renew_link()
        self.assertFalse(self.c.engine.live)
        self.assertNotIn("private value", str(self.c.state()))

    def test_late_link_sample_cannot_rearm_an_expired_lease(self):
        self.start()
        def late(cfg):
            self.now += 3
            self.assertFalse(self.c._admit())
            return ("default", "pid")
        self.link.side_effect = late
        self.c._renew_link()
        self.assertFalse(self.c.engine.live)

    def test_hung_sampler_does_not_block_expiry(self):
        self.start()
        with self.c.operation:
            self.now += 3
            self.assertFalse(self.c._admit())
            self.assertTrue(self.c.expire_if_due())
            self.assertFalse(self.c.engine.live)

    def test_previous_session_cannot_lock_a_new_session(self):
        self.start()
        old = self.c.engine.link_failure
        self.c.lock_gateway("test")
        self.start()
        old("firstHop")
        self.assertTrue(self.c._admit())
        self.c.engine.link_failure("firstHop")
        self.assertFalse(self.c._admit())
        self.assertEqual(self.c.verification["upstream"]["failedStage"], "firstHop")
        self.assertFalse(self.c.engine.live)

    def test_pending_receipt_review_keeps_the_build_floor_after_restart(self):
        self.c.accept_receipt(dict(self.receipt, guestBuild=GUEST_BUILD))
        self.c._receipt_review_path.write_bytes(b"{}")
        self.c.close()
        restored = Controller(self.c.directory, FakeDeploy(), FakeEngine, False)
        self.addCleanup(restored.close)
        self.assertFalse(restored.verification["guest"]["ok"])
        with self.assertRaisesRegex(ValueError, "旧版"):
            restored.accept_receipt(dict(self.receipt, guestBuild=GUEST_BUILD-1))
        self.assertTrue(restored._receipt_review_path.is_file())
        restored.accept_receipt(dict(self.receipt, guestBuild=GUEST_BUILD))
        self.assertTrue(restored.verification["guest"]["ok"])
        self.assertFalse(restored._receipt_review_path.exists())

    def test_heartbeat_lease_cannot_be_extended_by_local_successes(self):
        self.c.engine.heartbeat = Mock()
        self.start()
        for _ in range(link_guard.HEARTBEAT_LEASE):
            self.now += 1
            self.c._renew_link()
        with self.c.operation:
            self.assertFalse(self.c._admit())
            self.assertTrue(self.c.expire_if_due())
        self.assertEqual(self.c.verification["upstream"]["failedStage"], "exit")
        self.assertEqual(self.c.verification["upstream"]["heartbeatFailure"], "timeout")
        self.assertEqual(self.c.last_lock["heartbeatFailure"], "timeout")
        self.assertFalse(self.c.engine.live)

    def test_heartbeat_thread_locks_with_same_safe_reason_in_status_and_event(self):
        c = self.c
        def reject(token, *, due):
            self.assertEqual(due, self.now)
            c.done.set()  # Exit after the controller handles this one response.
            raise core.HeartbeatError("auth", "secondHop")
        c.engine.heartbeat = Mock(side_effect=reject)
        self.start()
        c.pulse_due = self.now
        with c.operation:
            c._heartbeat()
        self.assertFalse(c.engine.live)
        self.assertFalse(c._admit())
        self.assertNotIn("upstream", c.deadlines)
        for status in (c.last_lock, c.verification["upstream"]):
            self.assertEqual(status["failedStage"], "secondHop")
            self.assertEqual(status["heartbeatFailure"], "auth")
            self.assertEqual(status["message"], core.HeartbeatError.REASONS["auth"])

    def test_late_success_cannot_renew_between_deadline_and_expiry_guard(self):
        c = self.c
        def late(token, *, due):
            self.now = due + link_guard.HEARTBEAT_TIMEOUT
            self.assertLess(self.now, c.pulse_until)
            c.done.set()
        c.engine.heartbeat = Mock(side_effect=late)
        self.start()
        self.now = c.pulse_due
        c._heartbeat()
        self.assertEqual(c.last_lock["heartbeatFailure"], "timeout")
        self.assertFalse(c._admit())
        self.assertFalse(c.engine.live)

    def test_late_success_cannot_extend_replacement_session(self):
        c = self.c
        def replace(token, *, due):
            c.lock_gateway("test")
            self.start()
            self.new_lease = c.pulse_until
            self.now += .25
            c.done.set()
        c.engine.heartbeat = Mock(side_effect=replace)
        self.start()
        self.now = c.pulse_due
        c._heartbeat()
        self.assertEqual(c.pulse_until, self.new_lease)
        self.assertTrue(c._admit())

    def test_stale_sampler_cannot_close_the_replacement_session(self):
        self.start()
        def replace_while_sampling(_):
            self.link.side_effect = None
            self.c.lock_gateway("fixture")
            self.start()
            return ("other", "pid")
        self.link.side_effect = replace_while_sampling
        self.c._renew_link()
        self.assertTrue(self.c.engine.live)
        self.assertTrue(self.c._admit())


class SnapshotTests(unittest.TestCase):
    def test_ipv4_ipv6_prefix_matching(self):
        for network, inside, outside in (("10.0.0.0/9","10.64.0.1","10.140.0.1"),
                                         ("2001:db8:8000::/33","2001:db8:ffff::1","2001:db8:7fff::1")):
            net = ipaddress.ip_network(network)
            self.assertTrue(link_guard._covers(net.network_address.packed, net.prefixlen, ipaddress.ip_address(inside)))
            self.assertFalse(link_guard._covers(net.network_address.packed, net.prefixlen, ipaddress.ip_address(outside)))
            self.assertFalse(link_guard._covers(net.network_address.packed, net.prefixlen, None))

    def test_procfs_excludes_volatile_counters_and_checks_only_matching_ports(self):
        with tempfile.TemporaryDirectory() as folder:
            proc = Path(folder)
            (proc/"fib_trie").write_text("  |-- 192.168.10.1\n     /32 host LOCAL\n", "ascii")
            (proc/"route").write_text("Header\neth0 00000000 0101000A 0003 0 0 10 00000000 0 0 0\n","ascii")
            (proc/"ipv6_route").write_text("0"*32+" 00 "+"0"*32+" 00 "+"0"*32+" 00000040 01 02 03 eth0\n","ascii")
            host = ipaddress.ip_address("127.0.0.1")
            listen = ipaddress.ip_address("192.168.10.1")
            a = link_guard._linux_network(host,listen,proc)
            self.assertEqual(len(a[0]), 2)
            self.assertTrue(a[1][listen])
            (proc/"route").write_text("Header\neth0 00000000 0101000A 0003 42 43 10 00000000 0 0 0\n","ascii")
            self.assertEqual(a, link_guard._linux_network(host,listen,proc))
            (proc/"route").write_text("Header\neth0 00000000 0201000A 0003 0 0 10 00000000 0 0 0\n","ascii")
            self.assertNotEqual(a, link_guard._linux_network(host,listen,proc))
            ip = f"{int.from_bytes(host.packed, sys.byteorder):08X}"
            (proc/"tcp").write_text("Header\n"+f"0: {ip}:30A2 x 0A x x x x x 401\n1: {ip}:30A2 x 01 x x x x x 402\n","ascii")
            self.assertEqual(list(link_guard._linux_listeners(host,12450,proc)), [(host.packed,401)])
            self.assertEqual(list(link_guard._linux_listeners(host,12451,proc)), [])

    def test_first_hop_local_owner_and_dual_stack_are_pinned_without_name_lookups(self):
        listen = ipaddress.ip_address("192.168.1.1")
        cfg = {"listenIp":str(listen),"upstream":{"host":"127.0.0.1","port":12450}}
        with patch.object(link_guard.sys, "platform", "win32"), \
                patch.object(link_guard, "_windows_network", return_value=([("local",)],{listen:1})), \
                patch.object(link_guard, "_windows_listeners") as listeners:
            listeners.side_effect = lambda ip, port: [] if ip.version == 4 else [(bytes(16), 40)]
            first = link_guard.sample(cfg)
            listeners.side_effect = lambda ip, port: [(bytes(4), 41)]
            self.assertNotEqual(first, link_guard.sample(cfg))
            listeners.side_effect = lambda ip, port: []
            with self.assertRaises(link_guard.Unavailable):
                link_guard.sample(cfg)
            listeners.reset_mock()
            cfg["upstream"]["host"] = "remote.example"
            self.assertFalse(link_guard.sample(cfg)[-1])
            listeners.assert_not_called()


class HeartbeatChecks(unittest.IsolatedAsyncioTestCase):
    async def test_late_classic_dns_probe_never_opens_a_fresh_socket(self):
        from time import monotonic
        self.live.config = core.Config.read({**configured(), "blockRegions":False})
        with patch.object(core, "_dns") as dns, self.assertRaises(core.HeartbeatError) as caught:
            await self.engine._heartbeat(self.live.guard_token, monotonic()-link_guard.HEARTBEAT_TIMEOUT-.1)
        dns.assert_not_called()
        self.assertTrue(self.live.closed)
        self.assertEqual((caught.exception.code, caught.exception.failed_stage), ("timeout", "dns"))

    async def test_expired_hop_preempts_new_tunnel_and_revokes_held_stream(self):
        from time import monotonic
        self.live.config = core.Config.read({**configured(), "blockRegions":False})
        old = self.live.keep(Mock())
        self.live.pulse_hops = dict(firstHop=monotonic()-link_guard.HOP_SILENCE-.1)
        with patch.object(core.asyncio, "open_connection") as connect, \
                self.assertRaises(core.HeartbeatError) as caught:
            await self.engine._heartbeat(self.live.guard_token)
        connect.assert_not_called()
        self.assertEqual((caught.exception.code, caught.exception.failed_stage), ("timeout", "firstHop"))
        self.assertTrue(self.live.closed)
        old.transport.abort.assert_called_once()

    async def test_partial_heartbeat_cannot_commit_either_hop(self):
        from time import monotonic
        prior = dict(firstHop=monotonic()-.3, secondHop=monotonic()-.2)
        self.live.pulse_hops = prior.copy()
        async def changed(session):
            async with core._hop_window(session, "firstHop"):
                pass
            async with core._hop_window(session, "secondHop"):
                pass
            self.assertNotEqual(session.pulse_hops, prior)
            session.exit_marker = b"changed"
            return "US"
        with patch.object(core, "_check_chain"), patch.object(core, "_verify_exit", changed), \
                self.assertRaises(core.HeartbeatError) as caught:
            await self.engine._heartbeat(self.live.guard_token)
        self.assertEqual(caught.exception.code, "changed")
        self.assertEqual(self.live.pulse_hops, prior)
        self.assertTrue(self.live.closed)

    async def test_overdue_reply_cannot_win_a_delayed_timer(self):
        s = self.live
        s.pulse_due = 22
        s.pulse_hops = dict(firstHop=20, secondHop=21)
        with patch.object(core, "monotonic_ns", side_effect=[24_000_000_000, 24_500_000_000]), \
                self.assertRaises(TimeoutError):
            async with core._hop_window(s, "firstHop"):
                pass
        self.assertEqual(s.pulse_hops, dict(firstHop=20, secondHop=21))

    async def test_regular_traffic_does_not_touch_hop_deadlines(self):
        self.live.pulse_hops = dict(firstHop=1)
        async with core._hop_window(self.live, "firstHop"):
            pass
        self.assertEqual(self.live.pulse_hops, dict(firstHop=1))

    def proxy(self, scheme, reply):
        config = core.Config.read({**configured(), "secondHop":dict(
            scheme=scheme, host="8.8.8.8", port=1080, username="fixture", password="test-only")})
        live = self.engine._session = core.Session(config)
        live.countries = Mock(lookup=Mock(return_value="US"))
        live.link_failure = self.engine._lost_proxy
        self.notified = threading.Event()
        live.guard_token = Mock(side_effect=lambda *args: self.notified.set())
        previous = live.keep(Mock())
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 200 OK\r\n\r\n" + reply)
        reader.feed_eof()
        self.enterContext(patch.object(core.asyncio, "open_connection",
                                       return_value=(reader, Mock(drain=AsyncMock()))))
        return live, previous

    async def test_proxy_auth_revokes_existing_session_without_waiting_for_heartbeat(self):
        for scheme, reply in [("http", b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"),
                              ("socks5", b"\x05\xff"), ("socks5", b"\x05\x02\x01\x01")]:
            with self.subTest(scheme=scheme, reply=reply):
                live, previous = self.proxy(scheme, reply)
                with self.assertRaises(core.ProxyAuthDenied) as caught:
                    await core._tunnel(live, "1.1.1.1", 443)
                self.assertIn("第二跳代理认证", core._probe_reason(caught.exception))
                self.assertTrue(live.closed)
                self.assertNotIn(previous, live.writers)
                self.assertTrue(self.notified.wait(1))
                live.guard_token.assert_called_once_with("secondHop", "auth")

    async def test_socks_auth_failure_reaches_heartbeat_typed(self):
        live, _ = self.proxy("socks5", b"\x05\x02\x01\x01")
        with self.assertRaises(core.HeartbeatError) as caught:
            await self.engine._heartbeat(live.guard_token)
        self.assertEqual((caught.exception.code, caught.exception.failed_stage), ("auth", "secondHop"))
        self.assertTrue(live.closed)

    async def test_socks_target_failure_does_not_lock_other_connections(self):
        live, previous = self.proxy("socks5", b"\x05\x02\x01\x00\x05\x05\x00\x01")
        with self.assertRaises(core.Denied):
            await core._tunnel(live, "1.1.1.1", 443)
        self.assertFalse(live.closed)
        self.assertIn(previous, live.writers)
        live.guard_token.assert_not_called()
        live.cancel()

    async def asyncSetUp(self):
        self.engine = core.Engine.__new__(core.Engine)
        self.engine._probes = set()
        self.live = self.engine._session = core.Session(core.Config.read(configured()))
        self.live.guard_token = object()
        self.live.exit_marker = b"original"
        self.live.exit_country = "US"

    async def test_same_country_different_exit_revokes_immediately(self):
        async def changed(session):
            session.exit_marker = b"replacement"
            return "US"
        with patch.object(core, "_check_chain"), patch.object(core, "_verify_exit", changed):
            with self.assertRaises(core.ProbeError):
                await self.engine._heartbeat(self.live.guard_token)
        self.assertTrue(self.live.closed)
        self.assertFalse(self.engine._probes)

    async def test_healthy_exit_and_stale_heartbeat_leave_current_session_intact(self):
        async def unchanged(session):
            session.exit_marker = b"original"
            return "US"
        with patch.object(core, "_check_chain"), patch.object(core, "_verify_exit", unchanged):
            await self.engine._heartbeat(self.live.guard_token)
            with self.assertRaises(core.Denied):
                await self.engine._heartbeat(object())
        self.assertFalse(self.live.closed)
        self.assertFalse(self.engine._probes)

    async def test_failure_of_one_target_is_not_a_proxy_failure(self):
        live = core.Session(core.Config.read({**configured(), "blockRegions":False}))
        live.link_failure = Mock()
        writer = Mock()
        with patch.object(core.asyncio, "open_connection", return_value=(Mock(),writer)), \
                patch.object(core, "_connect_request", side_effect=core.Denied("target refused")):
            with self.assertRaises(core.Denied):
                await core._tunnel(live,"8.8.8.8",443)
        live.link_failure.assert_not_called()
        with patch.object(core.asyncio, "open_connection", side_effect=ConnectionRefusedError()):
            with self.assertRaises(ConnectionRefusedError):
                await core._tunnel(live,"8.8.8.8",443)
        live.link_failure.assert_called_once_with(live,"firstHop")
