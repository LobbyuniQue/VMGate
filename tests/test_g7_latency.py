"""Deterministic checks of G7 transport reuse and the heartbeat deadline."""
import asyncio
import json
from pathlib import Path
import sys
import time
import threading
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import strict_upstream
from controller import Controller
from experimental.g7_console import G7Controller
from test_strict_core import strict_session, output_stream


class ReuseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.s = strict_session()
        self.s.dns_idle = {}
        self.addCleanup(self.s.cancel)
        self.writer = self.s.keep(output_stream())
        self.writer.is_closing.return_value = False
        self.reader = asyncio.StreamReader()
        self.tunnel = self.enterContext(patch.object(core, "_tunnel", new=AsyncMock(
            return_value=(self.reader, self.writer))))
        tls = self.enterContext(patch.object(core, "InnerTLS")).return_value
        tls.reader, tls.writer = self.reader, self.writer
        tls.buf = bytearray()
        tls.incoming.pending = 0
        tls.tls.pending.return_value = 0
        tls.request = AsyncMock()
        tls.until = AsyncMock(return_value=b"HTTP/1.1 200 OK\r\n\r\n")
        tls.body = AsyncMock()
        self.tls = tls
        self.answer("8.8.8.8")

    def answer(self, address):
        query = dict(name="example.com", type=1)
        self.tls.body.return_value = json.dumps(dict(Status=0, TC=False, Question=[query],
                                                      Answer=[dict(query, data=address)])).encode()

    async def test_no_cached_decision(self):
        self.assertEqual(await core._dns(self.s, "example.com", "A"), ["8.8.8.8"])
        self.answer("1.2.3.5")
        with self.assertRaises(core.PolicyDenied):
            await core._dns(self.s, "example.com", "A")
        self.assertEqual(self.tls.request.await_count, 2)
        self.tunnel.assert_awaited_once()
        self.assertFalse(self.s.dns_idle)
        self.writer.transport.abort.assert_called_once()

    async def test_lock_drains_pool_and_timer(self):
        await core._dns(self.s, "example.com", "A")
        timer = self.s.dns_idle[self.writer][1]
        self.s.cancel()
        self.assertFalse(self.s.dns_idle)
        self.assertTrue(timer.cancelled())
        self.writer.transport.abort.assert_called_once()

    async def test_peer_close_and_extra_bytes_never_reused(self):
        self.tls.until.return_value = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
        await core._dns(self.s, "example.com", "A")
        self.assertFalse(self.s.dns_idle)
        self.tls.until.return_value = b"HTTP/1.1 200 OK\r\n\r\n"
        self.tls.buf.extend(b"unexpected")
        await core._dns(self.s, "example.com", "A")
        self.assertFalse(self.s.dns_idle)

    async def test_no_plaintext_fallback_on_stream_failure(self):
        await core._dns(self.s, "example.com", "A")
        self.tls.request.side_effect = EOFError
        with self.assertRaises(EOFError):
            await core._dns(self.s, "example.com", "A")
        self.tunnel.assert_awaited_once()
        self.assertFalse(self.s.dns_idle)
        self.writer.transport.abort.assert_called_once()


class ExpiryTests(unittest.TestCase):
    def setUp(self):
        c = self.c = G7Controller.__new__(G7Controller)
        c.mutex, c.epoch, c.online = threading.RLock(), 7, True
        c._fresh = Mock(return_value=False)
        c._revoke = Mock(side_effect=lambda: setattr(c, "online", False))
        c.log, c._stop_engine = Mock(), Mock()
        c.verification, c.deadlines = {}, {}

    def test_expired_receipt_wins_race_with_relay_shutdown(self):
        self.c._link_failed(7, "proxy lost")
        self.assertFalse(self.c.online)
        self.c._stop_engine.assert_called_once()
        self.assertIn("回执", self.c.log.call_args.args[1])
        self.assertNotIn("upstream", self.c.verification)
        self.assertFalse(self.c._expire_guest())

    def test_old_callback_cannot_lock_new_session(self):
        self.c._link_failed(6, "proxy lost")
        self.c._stop_engine.assert_not_called()
        self.assertTrue(self.c.online)
        self.assertTrue(self.c.expire_if_due())
        self.c._stop_engine.assert_called_once()

    def test_real_failure_while_receipt_is_fresh(self):
        self.c._fresh.return_value = True
        self.c._link_failed(7, "proxy lost", "secondHop")
        self.c._stop_engine.assert_called_once()
        self.assertEqual(self.c.verification["upstream"]["failedStage"], "secondHop")
        self.assertEqual(self.c.log.call_args.args[1], "proxy lost")


class ScheduleTests(unittest.IsolatedAsyncioTestCase):
    def test_both_consoles_prepare_only_socks_double_hops(self):
        for cls in (Controller, G7Controller):
            with self.subTest(console=cls.__name__):
                controller = Mock(config={})
                self.assertEqual(cls._heartbeat_lead(controller), 0)
                controller.config["secondHop"] = {"scheme": "https"}
                self.assertEqual(cls._heartbeat_lead(controller), 0)
                controller.config["secondHop"]["scheme"] = "socks5"
                lead = cls._heartbeat_lead(controller)
                self.assertGreater(lead, 0)
                self.assertLess(lead, core.link_guard.HEARTBEAT)
                self.assertEqual(core.link_guard.HEARTBEAT - lead, 0.25)

    async def test_auth_only_before_due(self):
        reader, writer = asyncio.StreamReader(), output_stream()
        reader.feed_data(b"\x05\x02\x01\x00")
        task = asyncio.create_task(strict_upstream.socks5_connect(
            reader, writer, "1.1.1.1", 443, b"dTpw", connect_at=time.monotonic()+10))
        await asyncio.sleep(0)
        self.assertEqual(writer.write.call_count, 2)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(writer.write.call_count, 2)

    async def test_missed_deadline_closes_before_probe(self):
        e = core.Engine.__new__(core.Engine)
        e._probes = set()
        s = e._session = strict_session()
        s.guard_token = object()
        with patch.object(core, "_verify_exit") as probe, self.assertRaises(core.HeartbeatError) as exc:
            await e._heartbeat(s.guard_token, time.monotonic()-core.link_guard.HEARTBEAT_TIMEOUT-.1)
        probe.assert_not_called()
        self.assertEqual(exc.exception.code, "timeout")
        self.assertTrue(s.closed)

    async def test_early_auth_rejection_immediately_closes(self):
        e = core.Engine.__new__(core.Engine)
        e._probes = set()
        s = e._session = strict_session()
        s.guard_token = object()
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 200 OK\r\n\r\n\x05\xff")
        with patch.object(core.asyncio, "open_connection", return_value=(reader, output_stream())), \
                self.assertRaises(core.HeartbeatError) as exc:
            await asyncio.wait_for(e._heartbeat(s.guard_token, time.monotonic()+1.5), 1)
        self.assertEqual(exc.exception.code, "auth")
        self.assertTrue(s.closed)
