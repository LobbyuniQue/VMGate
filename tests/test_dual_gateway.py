"""Two authenticated mode handshakes with a simulated Windows guest, all on loopback."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import hashlib
import hmac
from pathlib import Path
import secrets
import socket
import sys
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experimental import g7_control
from experimental.dual_gateway import DualEngine
import test_transparent as lab


POST = (b"POST /_vmgate/v1/mode HTTP/1.1\r\nHost: 127.0.0.1\r\nX-VMGate: %s\r\n"
        b"Content-Length: 0\r\nConnection: close\r\n\r\n")
GET = lab.GET.replace(b"/lab", b"http://assets.example.org/lab")
CONNECT = b"CONNECT assets.example.org:443 HTTP/1.1\r\nHost: assets.example.org:443\r\n\r\n"


class LocalEngine(DualEngine):
    ports = (0, 0, 0)

    async def _bind(self, session):
        if session.config.listen != lab.LOCAL or session.config.upstream != lab.LOCAL:
            raise AssertionError("Only loopback allowed")
        session.dns_idle = {}
        return await super()._bind(session)


class SnapshotTests(unittest.TestCase):
    def test_reader_never_sees_a_running_session_without_the_mode_fields(self):
        # Simulate a second thread reading while a control detail is being computed.
        from types import SimpleNamespace
        engine = DualEngine.__new__(DualEngine)
        engine._view = dict(running=True, active=2, helperActive=True, modeReady=True, trafficPaused=False)
        previous = engine.status()
        observed = []
        def ready():
            observed.append(engine.status())
            return True
        engine._session = SimpleNamespace(
            active=1, observers=0, closed=False, traffic=SimpleNamespace(session="next"),
            config=SimpleNamespace(listen="127.0.0.1", port=18443), exit_country="US",
            server=SimpleNamespace(tcp={}, mode_ready=ready, is_serving=lambda: True, paused=False),
            control=SimpleNamespace(mode="transparent", active=lambda: False))
        engine._snapshot()
        self.assertEqual(observed, [previous])
        current = engine.status()
        self.assertTrue(current["modeReady"])
        self.assertFalse(current["helperActive"])
        self.assertEqual(current["active"], 1)
        self.assertEqual(current["listenPort"], 0)


class DualTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.challenge = b"-"
        self.pool = ThreadPoolExecutor(max_workers=2)
        self.addCleanup(self.pool.shutdown)
        self.lab = lab.TransparentTests()
        self.addCleanup(self.lab.doCleanups)
        with patch.object(lab, "LabEngine", LocalEngine), patch.object(LocalEngine, "switch_key", self.key):
            self.lab.setUp()
        self.engine = self.lab.engine
        self.engine.switch_key = self.key

    def sign(self, message):
        return hmac.new(self.key, message, hashlib.sha256).hexdigest().encode()

    def frame(self, actual):
        nonce = secrets.token_hex(16).encode()
        text = b"|".join((b"G7", b"poll", nonce, self.challenge, actual))
        return text + b"|" + self.sign(text)

    def poll(self, actual, expected):
        packet = self.frame(actual.encode("ascii"))
        with self.lab.client("http") as client:
            client.sendall(POST % packet)
            head = lab.read_head(client)
            self.assertTrue(head.startswith(b"HTTP/1.1 200 OK\r\n"))
            size = int(head.split(b"Content-Length: ")[1].split(b"\r\n")[0])
            response = lab.receive(client, size)
            self.lab.assertClosed(client)
        *parts, signature = response.split(b"|")
        self.assertEqual(signature, self.sign(b"|".join(parts)))
        self.assertEqual(parts[:3], [b"G7", b"mode", packet.split(b"|")[2]])
        self.assertEqual(parts[4], expected.encode())
        self.challenge = parts[3]

    def handshake(self, current="transparent", wanted="transparent"):
        self.poll(current, wanted)
        self.poll(wanted, wanted)
        self.assertTrue(self.engine.status()["helperActive"])

    def begin(self, target):
        future = self.pool.submit(self.engine.switch_mode, target)
        end = time.monotonic()+1
        while time.monotonic() < end:
            if self.engine.status().get("switching"):
                return future
            if future.done():
                future.result()
            time.sleep(.002)
        self.fail("switch did not start")

    def no_dns_or_tls(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(.06)
            udp.sendto(lab.packet(), (lab.LOCAL, self.lab.ports["dns"]))
            with self.assertRaises((TimeoutError, ConnectionRefusedError, ConnectionResetError)):
                udp.recv(256)
        for name in ("dns", "tls"):
            with self.lab.client(name) as stream:
                self.lab.assertClosed(stream)

    def wait_active(self, count):
        until = time.monotonic() + 1
        while self.engine.status()["active"] != count and time.monotonic() < until:
            time.sleep(.002)
        self.assertEqual(self.engine.status()["active"], count)

    def test_full_capacity_reserves_only_two_short_control_slots(self):
        self.lab.query()
        limit = lab.core.MAX_CLIENTS
        # Hold all normal request slots with incomplete HTTP requests.
        streams = [self.lab.client("http") for _ in range(limit)]
        self.wait_active(limit)
        self.handshake()
        self.assertFalse(self.lab.request(lab.GET))
        self.assertFalse(self.lab.request(POST % b"invalid"))
        for port in ("dns", "tls"):
            with self.lab.client(port) as stream:
                self.lab.assertClosed(stream)
        self.wait_active(limit)
        first = self.lab.client("http")
        first.sendall(POST[:10])
        self.poll("transparent", "transparent")
        second = self.lab.client("http")
        self.wait_active(limit + 2)
        with self.lab.client("http") as rejected:
            rejected.settimeout(.3)
            self.lab.assertClosed(rejected)
        for pending in (first, second):
            pending.settimeout(1.2)
            self.lab.assertClosed(pending)
        self.wait_active(limit)
        self.poll("transparent", "transparent")
        self.assertTrue(self.lab.proxy.requests.empty())
        future = self.begin("proxy")
        for stream in streams:
            self.lab.assertClosed(stream)
        self.handshake("transparent", "proxy")
        future.result(timeout=1)
        self.assertEqual(self.lab.request(GET), lab.OK)

    @patch.object(lab.core, "MAX_CLIENTS", 1)
    def test_reserved_proxy_socket_never_becomes_application_traffic(self):
        self.engine.stop()
        self.engine.desired_mode = "proxy"
        self.lab.start()
        self.handshake("transparent", "proxy")
        self.wait_active(0)
        original = self.lab.client("http")
        self.wait_active(1)
        self.poll("proxy", "proxy")
        self.assertFalse(self.lab.request(CONNECT))
        self.wait_active(1)
        late = self.lab.client("http")
        late.sendall(GET[:12])
        self.wait_active(2)
        original.close()
        self.wait_active(1)
        late.sendall(GET[12:])
        self.lab.assertClosed(late)
        self.wait_active(0)
        self.assertTrue(self.lab.proxy.requests.empty())
        self.assertEqual(self.lab.request(GET), lab.OK)

    @patch.object(lab.core, "MAX_CLIENTS", 1)
    def test_old_g7_has_no_reserved_capacity(self):
        self.engine.stop()
        self.engine.switch_key = None
        self.lab.start()
        self.lab.client("http")
        self.wait_active(1)
        with self.lab.client("http") as rejected:
            rejected.settimeout(.3)
            self.lab.assertClosed(rejected)
        self.assertTrue(self.lab.proxy.requests.empty())

    def proxy_stream(self):
        sock = self.lab.client("http")
        sock.sendall(CONNECT)
        self.assertIn(b"200", lab.read_head(sock))
        record = lab.hello(lab.SITE)
        sock.sendall(record)
        self.assertEqual(lab.receive(sock, 3), b"ACK")
        self.lab.proxy.requests.get(timeout=1)
        self.lab.proxy.requests.get(timeout=1)
        self.assertEqual(self.lab.proxy.requests.get(timeout=1), record)
        return sock

    def test_switch_both_ways_one_live_exit(self):
        self.engine.wait_mode()
        self.handshake()
        original = self.engine._session
        old = self.lab.open_stream()
        future = self.begin("proxy")
        self.lab.assertClosed(old)
        self.assertFalse(self.lab.group.leases)
        self.assertFalse(self.engine.status()["modeReady"])
        self.no_dns_or_tls()
        self.assertFalse(self.lab.request(GET))
        slow = self.lab.client("http")
        slow.sendall(GET[:8])
        self.handshake("transparent", "proxy")
        future.result(timeout=1)
        slow.sendall(GET[8:])
        self.lab.assertClosed(slow)
        self.assertEqual(self.engine.status()["ingressMode"], "proxy")
        self.no_dns_or_tls()
        self.assertIn(b"403", self.lab.request(lab.GET))
        self.assertTrue(self.lab.proxy.requests.empty())
        self.assertEqual(self.lab.request(GET), lab.OK)
        for _ in range(3):
            self.lab.proxy.requests.get(timeout=1)
        stream = self.proxy_stream()
        future = self.begin("transparent")
        self.lab.assertClosed(stream)
        self.handshake("proxy", "transparent")
        future.result(timeout=1)
        self.assertIs(self.engine._session, original)
        self.assertIn(b"403", self.lab.request(GET))
        self.assertIn(b"403", self.lab.request(lab.GET))
        self.assertTrue(self.lab.proxy.requests.empty())
        self.assertEqual(self.lab.query(tcp=True)[-4:], socket.inet_aton(lab.LOCAL))
        self.assertEqual(self.lab.request(lab.GET), lab.OK)

    def test_no_control_metadata_relayed(self):
        self.lab.query()
        frame = self.frame(b"transparent")
        for data in (POST % b"corrupt", POST % frame, GET.replace(b"/lab", b"/_vmgate/v1/mode"),
                     (POST % frame).replace(b"127.0.0.1", b"assets.example.org"),
                     (POST % frame).replace(b"close", b"close\r\nX-Duplicate: x"),
                     (POST % frame).replace(b"Length: 0", b"Length: 1"),
                     lab.GET.replace(b"/lab", b"/_vmgate/v1/mode"),
                     lab.GET[:-2]+b"x-vmgate: "+frame+b"\r\n\r\n"):
            head = self.lab.request(data)
            if data == POST % frame:
                self.assertIn(b"200", head)
            else:
                self.assertFalse(head)
        self.assertFalse(self.lab.request(POST % frame))  # replay
        self.assertFalse(self.engine.status()["helperActive"])
        self.assertFalse(self.engine.connections()["rows"])
        self.assertTrue(self.lab.proxy.requests.empty())

    def test_proxy_start_waits_and_rejects_restricted_targets(self):
        self.engine.stop()
        self.engine.desired_mode = "proxy"
        self.lab.start()
        future = self.pool.submit(self.engine.wait_mode)
        self.assertFalse(self.lab.request(GET))
        self.assertFalse(future.done())
        self.handshake("transparent", "proxy")
        future.result(timeout=1)
        for blocked in (b"example.cn", b"example.hk", b"example.mo", b"1.1.1.1"):
            self.assertIn(b"403", self.lab.request(GET.replace(lab.SITE.encode(), blocked)))
        for address in ("1.2.3.4", "1.2.3.5", "1.2.3.6", "1.2.3.7"):
            self.lab.targets = ("8.8.8.8", address)
            self.assertIn(b"403", self.lab.request(GET))
        self.assertTrue(self.lab.proxy.requests.empty())

    def test_control_requires_admission_and_paired_guest(self):
        self.engine.stop()
        self.engine.desired_mode = "proxy"
        self.lab.admit = False
        self.lab.start()
        # The listener is bound before the controller grants admission. Even
        # correctly signed helper traffic must wait for the identity checks.
        with suppress(ConnectionError):
            self.assertFalse(self.lab.request(POST % self.frame(b"proxy")))
        self.assertFalse(self.engine.status()["modeReady"])
        self.lab.admit = True
        self.handshake("transparent", "proxy")
        self.engine.wait_mode()
        self.lab.paired = False
        with suppress(ConnectionError):
            self.assertFalse(self.lab.request(POST % self.frame(b"proxy")))
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "ingress"))
        self.lab.assertLocked()
        self.assertTrue(self.lab.proxy.requests.empty())

    def test_transparent_dns_keeps_original_deadline_on_both_transports(self):
        self.handshake()
        group = self.lab.group

        async def expired():
            return await group.answer(lab.packet(), (lab.LOCAL, 12345),
                                      deadline=asyncio.get_running_loop().time() - 1)

        with patch.object(lab.core, "_resolve") as resolve:
            reply = self.engine._call(expired())
            resolve.assert_not_called()
        self.assertEqual(reply[3] & 15, 2)
        self.assertFalse(group.leases)
        self.assertEqual(group.dns_timeouts, 1)
        for tcp in (False, True):
            with self.subTest(tcp=tcp):
                reply = self.lab.query(tcp=tcp)
                self.assertEqual(reply[3] & 15, 0)
                self.assertEqual(reply[6:8], b"\x00\x01")
        self.assertIn(lab.SITE, group.leases)

    def test_switch_cancels_dns_tasks_and_expires_idle_connections(self):
        self.handshake()
        began, ended = threading.Event(), threading.Event()

        async def blocked(*_):
            began.set()
            try:
                await asyncio.Future()
            finally:
                ended.set()

        async def idle():
            session = self.engine._session
            stream = session.keep(Mock())
            timer = asyncio.get_running_loop().call_later(20, self.fail)
            session.dns_idle[stream] = object(), timer
            return stream, timer

        stream, timer = self.engine._call(idle())
        with patch.object(lab.core, "_query_both", blocked), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(lab.packet(), (lab.LOCAL, self.lab.ports["dns"]))
            self.assertTrue(began.wait(1))
            future = self.begin("proxy")
            self.assertTrue(ended.wait(1))
            self.assertTrue(timer.cancelled())
            stream.transport.abort.assert_called_once()
            self.handshake("transparent", "proxy")
            future.result(timeout=1)
        self.assertFalse(self.engine._session.pending_dns)
        self.assertFalse(self.lab.group.leases)

    def test_missing_ack_and_helper_loss_lock(self):
        self.handshake()
        with patch.object(g7_control, "SWITCH_TIMEOUT", .10):
            future = self.begin("proxy")
            with self.assertRaises(lab.core.Denied):
                future.result(timeout=1)
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "mode"))
        self.lab.assertLocked()
        self.lab.start()
        with patch.object(g7_control, "LEASE", .22):
            self.handshake()
            self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "mode"))
        self.lab.assertLocked()

    def test_stop_during_switch(self):
        self.handshake()
        future = self.begin("proxy")
        self.engine.stop()
        with self.assertRaises(lab.core.Denied):
            future.result(timeout=1)
        self.assertEqual(self.engine.desired_mode, "transparent")
        self.lab.assertLocked()

    def assert_paused(self, mode, helper):
        status = self.engine.status()
        self.assertTrue(status["running"])
        self.assertTrue(status["trafficPaused"])
        self.assertTrue(status["modeReady"])
        self.assertFalse(status["switching"])
        self.assertEqual(status["helperActive"], helper)
        self.assertEqual(status["ingressMode"], mode)
        self.assertEqual(status["active"], 0)
        self.assertFalse(self.lab.group.leases)

    def test_pause_legacy_transparent_keeps_session_but_clears_leases(self):
        self.engine.stop()
        self.engine.switch_key = None
        self.lab.start()
        live = self.engine._session
        old = self.lab.open_stream()
        self.engine.pause_traffic(True)
        self.lab.assertClosed(old)
        self.assert_paused("transparent", False)
        self.no_dns_or_tls()
        with self.lab.client("http") as client:
            self.lab.assertClosed(client)
        self.engine.pause_traffic(False)
        self.assertIs(self.engine._session, live)
        self.assertFalse(self.engine.status()["trafficPaused"])
        self.assertIn(b"403", self.lab.request(lab.GET))
        self.assertTrue(self.lab.proxy.requests.empty())
        reply = self.lab.query()
        self.assertEqual(int.from_bytes(reply[-10:-6], "big"), 1)
        self.assertEqual(self.lab.request(lab.GET), lab.OK)

    def test_pause_proxy_keeps_helper_and_drops_late_requests(self):
        self.engine.stop()
        self.engine.desired_mode = "proxy"
        self.lab.start()
        self.handshake("transparent", "proxy")
        live = self.engine._session
        old = self.proxy_stream()
        earlier = self.lab.client("http")
        earlier.sendall(GET[:10])
        self.wait_active(2)
        deadline = live.control._until
        self.engine.pause_traffic(True)
        self.assertEqual(live.control._until, deadline)
        self.lab.assertClosed(old)
        self.lab.assertClosed(earlier)
        self.no_dns_or_tls()
        self.assertFalse(self.lab.request(GET))
        self.assertFalse(self.lab.request(CONNECT))
        self.assertFalse(self.lab.request(POST % b"invalid"))
        with self.assertRaises(lab.core.Denied):
            self.engine.switch_mode("transparent")
        self.assert_paused("proxy", True)
        late = self.lab.client("http")
        late.sendall(GET[:11])
        self.poll("proxy", "proxy")
        self.assert_paused("proxy", True)
        deadline = live.control._until
        self.engine.pause_traffic(False)
        self.assertEqual(live.control._until, deadline)
        self.assertIs(self.engine._session, live)
        with suppress(ConnectionError):
            late.sendall(GET[11:])
        self.lab.assertClosed(late)
        self.assertTrue(self.lab.proxy.requests.empty())
        self.assertEqual(self.lab.request(GET), lab.OK)

    def test_pause_drains_pending_dns_and_does_not_issue_late_answer(self):
        started, cancelled = threading.Event(), threading.Event()

        async def slow(*_):
            started.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        self.handshake()
        with patch.object(lab.core, "_query_both", slow), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.sendto(lab.packet(), (lab.LOCAL, self.lab.ports["dns"]))
            self.assertTrue(started.wait(1))
            self.engine.pause_traffic(True)
            self.assertTrue(cancelled.is_set())
            self.assertFalse(self.engine._session.pending_dns)
            self.assert_paused("transparent", True)
            self.poll("transparent", "transparent")
            self.engine.pause_traffic(False)
            udp.settimeout(.07)
            with self.assertRaises(TimeoutError):
                udp.recv(128)
        self.assertIn(b"403", self.lab.request(lab.GET))
        self.lab.query()
        self.assertEqual(self.lab.request(lab.GET), lab.OK)

    def test_pause_lost_helper_locks_without_resume(self):
        with patch.object(g7_control, "LEASE", .25):
            self.handshake()
            self.engine.pause_traffic(True)
            self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "mode"))
        self.assertFalse(self.engine.status()["trafficPaused"])
        with self.assertRaises(lab.core.Denied):
            self.engine.pause_traffic(False)
        self.lab.assertLocked()

    def test_pause_expired_admission_locks_without_resume(self):
        self.engine.pause_traffic(True)
        self.lab.admit = False
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "ingress"))
        self.lab.assertLocked()

    def test_pause_resume_requires_live_guest(self):
        self.engine.pause_traffic(True)
        self.lab.paired = False
        with self.assertRaises(lab.core.Denied):
            self.engine.pause_traffic(False)
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "ingress"))
        self.lab.assertLocked()

    def test_pause_stop_preempts_cleanup_and_rejects_stale_resume(self):
        prior = self.engine._session
        started, draining = threading.Event(), threading.Event()

        async def stubborn():
            started.set()
            try:
                await asyncio.Future()
            finally:
                draining.set()
                await asyncio.sleep(2)

        async def stage():
            task = asyncio.create_task(stubborn())
            prior.tasks.add(task)
            task.add_done_callback(prior.tasks.discard)

        self.engine._call(stage())
        self.assertTrue(started.wait(1))
        future = self.pool.submit(self.engine.pause_traffic, True)
        self.assertTrue(draining.wait(1))
        self.engine.stop()
        with self.assertRaises(lab.core.Denied):
            future.result(timeout=.5)
        self.assertFalse(self.engine.status()["running"])
        self.lab.start()
        self.engine.pause_traffic(True)
        with self.assertRaises(lab.core.Denied):
            self.engine._call(self.engine._pause_traffic(prior, False))
        self.assert_paused("transparent", False)
        self.engine.pause_traffic(False)
        self.assertFalse(self.engine.status()["trafficPaused"])

    def test_failed_confirmation_never_commits(self):
        self.handshake()
        stream = self.lab.open_stream()
        future = self.begin("proxy")
        self.lab.assertClosed(stream)
        self.poll("transparent", "proxy")
        with self.lab.client("http") as client:
            client.sendall(POST % self.frame(b"blocked"))
            self.lab.assertClosed(client)
        with self.assertRaises(lab.core.Denied):
            future.result(timeout=1)
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "mode"))
        self.assertEqual(self.engine.desired_mode, "transparent")
        self.lab.assertLocked()

    def test_unexpected_helper_error_aborts_session(self):
        self.handshake()
        with patch.object(self.engine._session.control, "reply", side_effect=RuntimeError):
            with self.lab.client("http") as client:
                client.sendall(POST % self.frame(b"transparent"))
                self.lab.assertClosed(client)
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "mode"))
        self.lab.assertLocked()

    def test_unexpected_guest_proxy_rejects_active_traffic(self):
        self.handshake()
        stream = self.lab.open_stream()
        with self.lab.client("http") as client:
            client.sendall(POST % self.frame(b"proxy"))
            self.lab.assertClosed(client)
        self.lab.assertClosed(stream)
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "mode"))
        self.lab.assertLocked()

    def test_proxy_start_timeout(self):
        self.engine.stop()
        self.engine.desired_mode = "proxy"
        with patch.object(g7_control, "START_TIMEOUT", .09):
            self.lab.start()
            with self.assertRaises(lab.core.Denied):
                self.engine.wait_mode()
        self.assertEqual(self.lab.failure.get(timeout=1), ("firstHop", "mode"))
        self.lab.assertLocked()

    def test_legacy_transparent_does_not_require_helper(self):
        self.engine.stop()
        self.engine.switch_key = None
        self.lab.start()
        self.engine.wait_mode()
        self.assertFalse(self.engine.status()["helperActive"])
        self.lab.open_stream()
        self.engine.stop()
        self.engine.desired_mode = "proxy"
        with self.assertRaises(lab.core.Denied):
            self.lab.start()
        self.lab.assertLocked()
