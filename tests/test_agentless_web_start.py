"""Verify the boundary between SOCKS authentication and a permitted guest request."""
import asyncio
from dataclasses import replace
import time
import unittest
from unittest.mock import Mock, patch

from test_strict_core import core, output_stream, strict_session
from test_agentless_recovery import question
from experimental.agentless import ingress

OK = bytes.fromhex("05020100")
CONNECTED = bytes.fromhex("05000001000000000000")
HANDSHAKE = b"HTTP/1.1 200 OK\r\n\r\n" + OK


class StartupWeb(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.s = strict_session()
        self.s.guard_token = Mock()
        self.engine = Mock()
        self.engine._session = self.s
        self.engine.admit_gate.return_value = self.engine.peer_gate.return_value = True
        self.group = self.s.server = ingress.PipeIngress(self.engine, self.s)
        self.group.ready = True
        self.group.is_serving = Mock(return_value=True)
        self.group._maintain_dns = Mock()
        self.connections = []
        self.banner = HANDSHAKE
        self.replies = True
        self.open = self.enterContext(patch.object(asyncio, "open_connection", side_effect=self.dial))

    async def asyncTearDown(self):
        tasks = list(self.s.tasks)
        self.s.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.assertFalse(self.s.writers or self.group.web_slots)

    async def dial(self, host, port, **kwargs):
        self.assertEqual((host, port), (self.s.config.upstream, self.s.config.upstream_port))
        reader = asyncio.StreamReader()
        reader.feed_data(self.banner)
        writer = output_stream()
        writer.is_closing.return_value = False

        def write(packet):
            if packet.startswith(b"\x05\x01\x00\x01") and self.replies:
                reader.feed_data(CONNECTED)
        writer.write.side_effect = write
        self.connections.append((reader, writer))
        return reader, writer

    def begin(self):
        self.group._lease_ack(time.monotonic())

    async def prepared(self):
        self.begin()
        await asyncio.gather(*tuple(self.group.web_slots))
        return self.connections[0]

    def targets(self):
        return [c.args[0] for _, w in self.connections for c in w.write.call_args_list
                if c.args[0].startswith(b"\x05\x01\x00\x01")]

    async def live_request(self, resolve, *, transported=True, startup=False):
        # Pass through the production request handler with a validated TLS name.
        engine = ingress.SwitchEngine.__new__(ingress.SwitchEngine)
        engine._session, engine._emit = self.s, Mock()
        engine._http_errors = lambda *_: False
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=transported))
        self.s.pulse_prepare = Mock() if transported else None
        self.group.lease = time.monotonic() + 30
        self.group.web_until = time.monotonic() + (10 if startup else -1)
        client = output_stream()
        client.get_extra_info.return_value = (self.s.config.guest, 51230)

        async def named(*args):
            return "TLS_STREAM", "example.com", 443, b"client hello", 0

        engine._incoming = named
        with patch.object(core, "_resolve", side_effect=resolve), patch.object(core, "_relay"):
            await asyncio.wait_for(engine._client(self.s, asyncio.StreamReader(), client), 1)
        self.assertFalse(self.s.writers or self.group.web_slots)
        return [c.args[0] for c in engine._emit.call_args_list]

    async def method_only(self):
        async with asyncio.timeout(.5):
            while not self.connections or self.connections[0][1].write.call_count < 2:
                await asyncio.sleep(.002)
        await asyncio.sleep(0)
        return [c.args[0] for _, w in self.connections for c in w.write.call_args_list]

    async def test_idle_request_can_negotiate_but_never_authenticate_during_dns(self):
        seen = []

        async def resolve(*args):
            seen.extend(await self.method_only())
            return ["8.8.8.8"]

        result = await self.live_request(resolve)
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[1], b"\x05\x01\x02")
        self.assertIn("allow", result)
        self.assertEqual(len(self.connections), 1)
        frames = [c.args[0] for c in self.connections[0][1].write.call_args_list]
        self.assertTrue(frames[2].startswith(b"\x01"))
        self.assertEqual(self.targets(), [bytes.fromhex("050100010808080801bb")])
        self.assertEqual(frames[-1], b"client hello")

    async def test_idle_blocked_region_discards_method_without_credentials(self):
        async def resolve(*args):
            await self.method_only()
            raise core.BlockedRegion("HK")

        self.assertNotIn("allow", await self.live_request(resolve))
        self.assertEqual(self.open.await_count, 1)
        self.assertEqual(self.connections[0][1].write.call_count, 2)
        self.connections[0][1].transport.abort.assert_called_once()
        self.assertFalse(self.group.negotiating or self.s.tasks)

    async def test_transported_first_connect_does_not_refill_standbys(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        self.s.pulse_prepare = Mock(last_greeting=1.2)
        reader, writer = await self.prepared()
        self.replies = False
        first = asyncio.create_task(self.group.web_tunnel("8.8.8.8", 443))
        try:
            async with asyncio.timeout(.5):
                while not self.targets():
                    await asyncio.sleep(.002)
            await asyncio.sleep(.01)
            self.assertEqual(self.open.await_count, 1)
            self.assertFalse(self.group.web_slots)
        finally:
            reader.feed_data(CONNECTED)
            await first
        self.assertEqual(self.targets(), [bytes.fromhex("050100010808080801bb")])
        self.assertEqual(writer.write.call_count, 4)
        self.assertEqual(self.group.web_started, 1)

    async def test_transported_startup_without_spare_waits_for_dns_before_auth(self):
        async def resolve(*args):
            self.assertEqual(len(await self.method_only()), 2)
            self.group._prepare_web(1)  # Another DNS response arrives.
            await asyncio.sleep(.01)
            self.assertEqual(self.open.await_count, 1)
            return ["8.8.8.8"]

        self.assertIn("allow", await self.live_request(resolve, startup=True))
        self.assertEqual(self.open.await_count, 1)
        self.assertEqual(len(self.targets()), 1)
        self.assertFalse(self.group.negotiating)

    async def test_transported_startup_refusal_does_not_release_credentials(self):
        async def resolve(*args):
            await self.method_only()
            raise core.BlockedRegion("MO")

        self.assertNotIn("allow", await self.live_request(resolve, startup=True))
        self.assertEqual(self.open.await_count, 1)
        self.assertEqual(self.connections[0][1].write.call_count, 2)
        self.assertFalse(self.targets() or self.group.negotiating)

    async def test_expired_lease_before_slow_method_reply_cannot_release_auth(self):
        self.banner = HANDSHAKE[:-4]

        async def resolve(*args):
            await self.method_only()

            def revoke():
                self.group.lease = 0
                self.connections[0][0].feed_data(OK)

            asyncio.get_running_loop().call_soon(revoke)
            return ["8.8.8.8"]

        self.assertNotIn("allow", await self.live_request(resolve))
        self.assertEqual(self.open.await_count, 1)
        self.assertEqual(self.connections[0][1].write.call_count, 2)
        self.assertFalse(self.targets() or self.group.negotiating)

    async def test_cancel_while_waiting_for_dns_releases_method_without_auth(self):
        waiting = asyncio.Event()

        async def resolve(*args):
            await self.method_only()
            waiting.set()
            await asyncio.Event().wait()

        client = asyncio.create_task(self.live_request(resolve))
        try:
            await asyncio.wait_for(waiting.wait(), .8)
        finally:
            client.cancel()
            await asyncio.gather(client, return_exceptions=True)
        self.assertTrue(client.cancelled())
        self.assertEqual(self.connections[0][1].write.call_count, 2)
        self.connections[0][1].transport.abort.assert_called_once()
        self.assertFalse(self.s.writers or self.s.tasks or self.group.negotiating)

    async def test_no_negotiation_without_explicit_entry_transport(self):
        async def resolve(*args):
            await asyncio.sleep(.02)
            self.assertEqual(self.open.await_count, 0)
            return ["8.8.8.8"]

        self.assertIn("allow", await self.live_request(resolve, transported=False))
        self.assertEqual(self.open.await_count, 1)
        self.assertEqual(len(self.targets()), 1)

    async def test_no_second_attempt_when_requested_proxy_rejects_auth(self):
        self.banner = HANDSHAKE[:-1] + b"\x01"

        async def resolve(*args):
            await self.method_only()
            return ["8.8.8.8"]

        self.assertNotIn("allow", await self.live_request(resolve))
        self.assertEqual(self.open.await_count, 1)
        self.assertEqual(self.connections[0][1].write.call_count, 3)
        self.assertFalse(self.targets() or self.s.tasks or self.group.negotiating)

    async def test_only_fixed_hop_handshake_no_dns_no_guest_target(self):
        _, writer = await self.prepared()
        first, greeting, auth = writer.write.call_args_list
        self.assertTrue(first.args[0].startswith(b"CONNECT 8.8.4.4:1080 HTTP/1.1\r\n"))
        self.assertEqual(greeting.args[0], b"\x05\x01\x02")
        self.assertTrue(auth.args[0].startswith(b"\x01"))
        self.assertFalse(self.targets() or self.group.leases or self.s.pending_dns)
        self.assertIsNone(self.s.pulse_hops)
        self.assertIsNone(self.s.exit_marker)
        for _ in range(10):
            self.begin()
        self.assertEqual(self.open.await_count, 1)
        self.assertEqual((await self.group.web_tunnel("8.8.8.8", 443))[1], writer)
        self.assertEqual(self.targets(), [bytes.fromhex("050100010808080801bb")])

    async def test_session_lock_during_authentication(self):
        self.banner = HANDSHAKE[:-2]
        self.begin()
        task, = self.group.web_slots
        await asyncio.sleep(0)
        self.assertFalse(task.done())
        self.s.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertFalse(self.targets() or self.s.writers)
        self.assertTrue(self.connections[0][1].transport.abort.called)

    async def test_regions_rejected_even_with_ready_stream(self):
        await self.prepared()
        with self.assertRaises(core.PolicyDenied):
            await self.group.web_tunnel("1.2.3.4", 443)
        self.assertFalse(self.targets() or self.s.writers)

    async def test_dns_refusal_cannot_direct_the_stream(self):
        await self.prepared()
        peer = self.s.config.guest, 53
        for host in ("example.cn", "example.hk", "example.mo", "baidu.com"):
            reply = await self.group.answer(question(host), peer)
            self.assertEqual(reply[3] & 15, 5)
            self.assertNotIn(host, self.group.leases)
        self.assertFalse(self.targets())

    async def test_two_requests_never_share_a_destination_stream(self):
        self.begin()
        a, b = await asyncio.gather(self.group.web_tunnel("8.8.8.8", 443),
                                    self.group.web_tunnel("8.8.8.8", 80))
        self.assertIsNot(a[1], b[1])
        self.assertEqual(sorted(self.targets()), [bytes.fromhex("05010001080808080050"),
                                                 bytes.fromhex("050100010808080801bb")])
        self.assertLessEqual(len(self.group.web_slots), 2)

    async def test_no_retry_after_authentication_denial(self):
        self.banner = HANDSHAKE[:-1] + b"\x01"
        self.s.link_failure = Mock(side_effect=lambda *_: self.s.cancel())
        self.begin()
        await asyncio.gather(*tuple(self.group.web_slots), return_exceptions=True)
        self.s.link_failure.assert_called_once_with(self.s, "secondHop", "auth")
        self.assertTrue(self.s.closed)
        self.assertEqual(self.open.await_count, 1)
        self.assertFalse(self.targets() or self.s.writers)

    async def test_ttl_and_total_limit(self):
        with patch.object(ingress, "WEB_READY_TTL", .1), patch.object(ingress, "WEB_START_LIMIT", 3):
            await self.prepared()
            await self.group.web_tunnel("8.8.8.8", 443)
            await asyncio.gather(*tuple(self.group.web_slots))
            self.assertEqual(len(self.group.web_slots), 2)
            await asyncio.sleep(.15)
            self.assertFalse(self.group.web_slots)
            self.assertEqual(len(self.s.writers), 1)
            for _ in range(10):
                self.group._prepare_web(2)
            self.assertEqual(self.open.await_count, 3)

    async def test_no_consumption_by_probes_or_dns(self):
        _, writer = await self.prepared()
        _, probe = await core._tunnel(self.s, core.RESOLVER_IP, 443)
        self.assertIsNot(probe, writer)
        self.assertEqual(writer.write.call_count, 3)
        self.assertEqual(len(self.group.web_slots), 1)

    async def test_real_clock_expiry_beats_late_timer(self):
        _, stale = await self.prepared()
        self.group.web_until = 0
        with patch.object(ingress.time, "monotonic", return_value=time.monotonic()+ingress.WEB_READY_TTL+1):
            self.group.lease = time.monotonic()+60
            _, writer = await self.group.web_tunnel("8.8.8.8", 443)
        self.assertIsNot(stale, writer)
        self.assertNotIn(stale, self.s.writers)
        self.assertEqual(stale.write.call_count, 3)

    async def test_revoke_after_dispatch_cannot_forward_application_data(self):
        reader, writer = await self.prepared()
        self.group.web_until = 0
        self.replies = False
        task = asyncio.create_task(self.group.web_tunnel("8.8.8.8", 443))
        await asyncio.sleep(0)
        self.assertEqual(len(self.targets()), 1)
        self.engine.peer_gate.return_value = False
        reader.feed_data(CONNECTED)
        with self.assertRaises(core.Denied):
            await task
        self.assertNotIn(writer, self.s.writers)
        self.assertEqual(writer.write.call_count, 4)

    async def test_skip_other_modes_and_control_sessions(self):
        self.s.guard_token = None
        with self.assertRaises(core.Denied):
            await core._open_chain(self.s, None)
        self.s.guard_token = Mock()
        for scheme in ("http", "https"):
            self.s.config = replace(self.s.config, second=replace(self.s.config.second, scheme=scheme))
            self.group.lease = 0
            self.begin()
            with self.assertRaises(core.Denied):
                await core._open_chain(self.s, None)
        self.s.config = replace(self.s.config, second=None, scheme="https", upstream="8.8.4.4")
        self.group.lease = 0
        self.begin()
        with self.assertRaises(core.Denied):
            await core._open_chain(self.s, None)
        self.assertFalse(self.group.web_slots)
        self.open.assert_not_called()

    async def test_unsolicited_data_before_connect_is_rejected(self):
        reader, writer = await self.prepared()
        reader.feed_data(CONNECTED)
        with self.assertRaises(core.Denied):
            await self.group.web_tunnel("8.8.8.8", 443)
        self.assertNotIn(writer, self.s.writers)
        self.assertFalse(self.targets())
        self.open.assert_awaited_once()

    async def test_stalled_fixed_relay_never_leaves_a_writer(self):
        self.banner = HANDSHAKE[:-2]
        with patch.object(ingress, "WEB_READY_TTL", .06):
            await self.prepared()
        self.assertFalse(self.group.web_slots or self.targets() or self.s.writers)
        self.group._prepare_web(2)
        self.open.assert_awaited_once()

    async def test_permission_lost_before_scheduled_auth(self):
        self.begin()
        self.engine.admit_gate.return_value = False
        await asyncio.gather(*tuple(self.group.web_slots))
        self.open.assert_not_called()
        self.assertFalse(self.group.web_slots or self.s.writers)
