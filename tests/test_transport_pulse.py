"""A prepared control connection may save time, never grant permission."""
import asyncio
from dataclasses import replace
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
from experimental.agentless import ingress, pulse
from test_strict_core import strict_session, output_stream


class PreparedSchedule(unittest.TestCase):
    def test_first_barrier_then_regular_cadence(self):
        self.assertEqual(pulse.prepared_due(10, None), 11)
        self.assertEqual(pulse.prepared_due(11.5, 11), 13.5)

    def test_queued_timer_cannot_drift_on_slow_checks(self):
        # Even one delayed TLS flight should leave a CONNECT reply window.
        self.assertEqual(pulse.prepared_due(13.2, 11), 14)
        self.assertEqual(pulse.prepared_due(13.74, 11), 14)
        self.assertLess(pulse.prepared_due(16, 11), 16)


class PreparedFrames(unittest.IsolatedAsyncioTestCase):
    async def test_delayed_method_emits_only_one_second_hop_credential_frame(self):
        # Use the real HTTP and SOCKS parsers. Only the byte streams are local.
        live = strict_session()
        live.guard_token = Mock()
        slot = live.pulse_prepare = pulse.Prepared(live, live.guard_token)
        first, spare = asyncio.StreamReader(), asyncio.StreamReader()
        local, other = output_stream(), output_stream()
        for reader in (first, spare):
            reader.feed_data(b"HTTP/1.1 200 OK\r\n\r\n")
        spare.feed_data(b"\x05\x02\x01\x00")
        try:
            with patch.object(pulse, "GREETING_WAIT", .02), \
                    patch.object(asyncio, "open_connection", side_effect=[(first, local), (spare, other)]):
                slot.start()
                await asyncio.wait_for(slot.pending, 1)
            for writer in (local, other):
                frames = [call.args[0] for call in writer.write.call_args_list]
                self.assertTrue(frames[0].startswith(b"CONNECT 8.8.4.4:1080 "))
                self.assertEqual(frames[1], b"\x05\x01\x02")
            self.assertEqual(local.write.call_count, 2)
            self.assertEqual(other.write.call_count, 3)
            self.assertTrue(other.write.call_args.args[0].startswith(b"\x01\x0cfixture-user"))
            self.assertFalse(live.pulse_hops)
            local.transport.abort.assert_called_once()
            self.assertEqual(live.writers, {other})
        finally:
            live.cancel()
        other.transport.abort.assert_called_once()


class PreparedPulse(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        live = self.live = strict_session()
        self.kernel = Mock(has_entry_transport=True)
        self.kernel.alive.return_value = self.kernel.owns_port.return_value = True
        live.config = replace(live.config, local_core=self.kernel)
        live.exit_country = "US"
        core._trace_country(b"ip=8.8.8.8\nloc=US\n", live.countries, live)
        self.engine = ingress.SwitchEngine.__new__(ingress.SwitchEngine)
        self.engine._session = live
        self.engine._probes = set()
        self.engine.pulse_stats = dict(started=0, reserved=0, selected=0)
        self.engine._snapshot = Mock()
        live.guard_token = Mock()
        self.writers, self.sent = [], []
        self.blocked = None
        self.reply = b"ip=8.8.8.8\nloc=US\n"
        self.auth = self.enterContext(patch.object(core, "_open_chain", side_effect=self.authenticate))
        self.finish = self.enterContext(patch.object(pulse.strict_upstream, "socks5_finish", side_effect=self.connect))
        self.trace = self.enterContext(patch.object(core, "_exit_response", side_effect=self.exit))
        self.enterContext(patch.object(core, "InnerTLS"))
        self.slot = live.pulse_prepare = pulse.Prepared(live, live.guard_token)

    async def asyncTearDown(self):
        self.live.cancel()
        await asyncio.sleep(0)
        for writer in self.writers:
            writer.transport.abort.assert_called_once()
        self.assertFalse(self.live.writers or self.engine._probes)

    async def authenticate(self, leg, target, *, on_first, on_greeting=None):
        self.assertIsNone(target)
        self.assertIs(leg.guard_token, self.live.guard_token)
        self.assertIs(leg.config, self.live.config)
        writer = leg.keep(output_stream())
        self.writers.append(writer)
        if on_first:
            on_first()
        if self.blocked:
            await self.blocked.wait()
        if on_greeting:
            on_greeting()
        return object(), writer

    async def connect(self, reader, writer, ip, port):
        self.sent.append((writer, ip, port, time.monotonic()))

    async def exit(self, leg, tls):
        return core._trace_country(self.reply, leg.countries, leg)

    async def beat(self, due=None):
        return await self.engine._heartbeat(self.live.guard_token, due or time.monotonic())

    async def preflight(self, request):
        async def tunnel(session, addr, port, *, on_greeting=None):
            if on_greeting is not None:
                on_greeting()
            return object(), session.keep(output_stream())

        async def headers(*args):
            self.assertIsNotNone(self.slot.pending)
            await self.slot.pending
            self.assertFalse(self.sent or self.trace.called)
            return b"HTTP/1.1 200 OK\r\n\r\n"

        with patch.object(core, "_tunnel", tunnel), patch.object(core, "InnerTLS") as tls:
            tls.return_value.request = request
            tls.return_value.until = headers
            return await core._probe_target(self.live, "example.com", "8.8.8.8")

    async def test_target_tls_cannot_consume_the_first_control_stream_clock(self):
        async def delayed_request(data):
            self.assertTrue(data.startswith(b"HEAD "))
            await asyncio.sleep(.09)
            self.assertFalse(self.live.closed)
            self.assertIsNone(self.slot.first)

        with patch.object(pulse.link_guard, "HOP_SILENCE", .05):
            self.assertEqual(await self.preflight(delayed_request), 200)
            self.assertIsNotNone(self.slot.first)
            self.assertEqual(self.auth.await_count, 1)
            self.assertFalse(self.live.pulse_hops or self.sent)

    async def test_failed_preflight_tls_never_begins_pulse_preparation(self):
        async def reject(data):
            raise core.Denied("tls")

        with self.assertRaises(core.Denied):
            await self.preflight(reject)
        self.assertIsNone(self.slot.pending)
        self.assertFalse(self.sent or self.live.writers)

    async def test_one_new_stream_per_check_never_sends_connect_early(self):
        self.slot.start()
        await self.slot.pending
        self.assertFalse(self.sent or self.live.pulse_hops or self.trace.called)
        due = time.monotonic() + .025
        await self.beat(due)
        await self.slot.pending
        self.assertEqual(self.sent[0][:3], (self.writers[0], core.RESOLVER_IP, 443))
        self.assertGreaterEqual(self.sent[0][3], due)
        self.assertEqual(set(self.live.pulse_hops), {"firstHop", "secondHop"})
        await self.beat()
        await self.slot.pending
        self.assertIs(self.sent[1][0], self.writers[1])
        self.assertEqual((len(self.writers), len(self.sent), self.trace.await_count), (3, 2, 2))
        self.assertEqual(self.engine.pulse_stats["reserved"], 0)

    async def test_consistently_slow_primary_avoids_repeated_spares(self):
        async def delayed(leg, target, *, on_first, on_greeting):
            if on_first:
                on_first()
            await asyncio.sleep(.105)
            return await self.authenticate(leg, target, on_first=None, on_greeting=on_greeting)

        self.auth.side_effect = delayed
        with patch.object(pulse, "GREETING_WAIT", .08):
            async with asyncio.timeout(2):
                for _ in range(3):
                    (_, writer), spare = await self.slot._negotiate(self.live)
                    self.live.drop(writer)
        self.assertEqual(self.auth.await_count, 4)
        self.assertEqual(len(self.writers), 3)
        self.assertIsNone(spare)
        self.assertFalse(self.live.pulse_hops or self.sent)

    async def test_only_initial_reserve_uses_the_shorter_cable_barrier(self):
        # Observe scheduling without sleeping for either timeout. Even a
        # fresh primary cannot spend 1.5 s of the 1 s first check interval.
        with patch.object(pulse.asyncio, "wait", wraps=asyncio.wait) as wait:
            for _ in range(2):
                (_, writer), spare = await self.slot._negotiate(self.live)
                self.live.drop(writer)
                self.assertIsNone(spare)
        self.assertEqual([call.kwargs["timeout"] for call in wait.await_args_list],
                         [pulse.prepared_due(0, None), pulse.GREETING_WAIT])
        self.assertEqual(len(self.writers), 2)
        self.assertFalse(self.sent or self.trace.called)

    async def test_worst_sample_does_not_defer_a_stalled_primary_indefinitely(self):
        self.slot.last_greeting = 30
        self.assertLessEqual(self.slot.reserve_after(), pulse.GREETING_WAIT + .30)
        self.assertGreaterEqual(self.slot.reserve_after(), pulse.GREETING_WAIT)
        self.slot.last_greeting = .2
        self.assertEqual(self.slot.reserve_after(), pulse.GREETING_WAIT)

    async def test_slow_greeting_only_one_leg_can_authenticate_or_query(self):
        stalled = asyncio.Event()
        auth_writes = []
        async def ordered(leg, target, *, on_first, on_greeting):
            if on_first:
                on_first()
                await stalled.wait()
            result = await self.authenticate(leg, target, on_first=None, on_greeting=on_greeting)
            auth_writes.append(on_first is None)
            return result
        self.auth.side_effect = ordered
        with patch.object(pulse, "GREETING_WAIT", .02):
            self.slot.start()
            await asyncio.sleep(.01)
            initial_stamp = self.slot.first
            await asyncio.wait_for(asyncio.shield(self.slot.pending), 1)
            self.assertEqual(auth_writes, [True])
            self.assertEqual(self.slot.first, initial_stamp)
            self.assertFalse(self.live.pulse_hops or self.sent)
            self.auth.side_effect = self.authenticate
            await self.beat()
        self.assertEqual((len(self.sent), self.trace.await_count), (1, 1))
        self.assertEqual(self.engine.pulse_stats, dict(started=1, reserved=1, selected=1))
        self.assertEqual(self.live.pulse_hops["firstHop"], initial_stamp)

    async def test_primary_greeting_after_reserve_cancels_spare_before_credentials(self):
        spare = asyncio.Event()
        auth_writes = []
        async def ordered(leg, target, *, on_first, on_greeting):
            if on_first:
                on_first()
                await spare.wait()
            else:
                spare.set()
                await asyncio.Event().wait()
            result = await self.authenticate(leg, target, on_first=None, on_greeting=on_greeting)
            auth_writes.append(on_first is not None)
            return result
        self.auth.side_effect = ordered
        with patch.object(pulse, "GREETING_WAIT", .01):
            self.slot.start()
            await asyncio.wait_for(asyncio.shield(self.slot.pending), 1)
            self.auth.side_effect = self.authenticate
            await self.beat()
        self.assertEqual(auth_writes, [True])
        self.assertEqual(self.engine.pulse_stats, dict(started=1, reserved=1, selected=0))

    async def test_no_reserve_before_first_ack_or_after_greeting(self):
        for before_ack in (True, False):
            async def stall(leg, target, *, on_first, on_greeting):
                if not before_ack:
                    on_first()
                    on_greeting()
                await asyncio.Event().wait()
            self.auth.side_effect = stall
            self.auth.reset_mock()
            with patch.object(pulse, "GREETING_WAIT", .01):
                # Check both stages in separate, single-use preparations.
                slot = pulse.Prepared(self.live, self.live.guard_token)
                with self.assertRaises(TimeoutError):
                    await asyncio.wait_for(slot._authenticate(), .06)
                slot.close()
            self.assertEqual(self.auth.await_count, 1)

    async def test_reserve_rejection_is_terminal_even_if_primary_is_silent(self):
        async def reject(leg, target, *, on_first, on_greeting):
            if on_first:
                on_first()
                await asyncio.Event().wait()
            raise core.ProxyAuthDenied("test")
        self.auth.side_effect = reject
        with patch.object(pulse, "GREETING_WAIT", .01):
            self.slot.start()
            with self.assertRaises(core.ProxyAuthDenied):
                await asyncio.wait_for(asyncio.shield(self.slot.pending), 1)
        self.assertTrue(self.live.closed)
        self.assertFalse(self.sent or self.trace.called)
        self.assertEqual(self.auth.await_count, 2)

    async def test_listener_loss_before_connect_revokes_and_does_not_redial(self):
        self.slot.start()
        await self.slot.pending
        self.kernel.owns_port.return_value = False
        with self.assertRaises(core.HeartbeatError) as caught:
            await self.beat()
        self.assertEqual(caught.exception.code, "kernel")
        self.assertTrue(self.live.closed)
        self.assertFalse(self.sent or self.trace.called)
        self.assertEqual(self.auth.await_count, 1)

    async def test_stale_prepared_stream_cannot_be_consumed(self):
        self.slot.start()
        await self.slot.pending
        with patch.object(pulse.link_guard, "HOP_SILENCE", 0):
            with self.assertRaises(core.HeartbeatError):
                await self.beat()
        self.assertFalse(self.sent)
        self.assertTrue(self.live.closed)

    async def test_previous_second_hop_deadline_still_applies(self):
        self.live.pulse_hops = dict(secondHop=time.monotonic() - core.link_guard.HOP_SILENCE)
        self.slot.start()
        await self.slot.pending
        with self.assertRaises(core.HeartbeatError):
            await self.beat()
        self.assertTrue(self.live.closed)
        self.assertFalse(self.sent)

    async def test_changed_exit_revokes_unconsumed_next_stream(self):
        self.reply = b"ip=8.8.4.4\nloc=US\n"
        self.slot.start()
        with self.assertRaises(core.HeartbeatError) as caught:
            await self.beat()
        self.assertEqual(caught.exception.code, "changed")
        self.assertTrue(self.live.closed)
        self.assertFalse(self.live.pulse_hops)

    async def test_auth_failure_while_idle_is_terminal(self):
        self.auth.side_effect = core.ProxyAuthDenied("test")
        self.slot.start()
        await asyncio.gather(self.slot.pending, return_exceptions=True)
        self.assertTrue(self.live.closed)
        self.assertFalse(self.sent or self.trace.called)

    async def test_cancel_interrupts_in_flight_preparation(self):
        self.blocked = asyncio.Event()
        self.slot.start()
        await asyncio.sleep(0)
        self.live.cancel()
        await asyncio.gather(self.slot.pending, return_exceptions=True)
        self.assertTrue(self.slot.pending.cancelled())
        self.assertFalse(self.sent)

    async def test_idle_first_hop_clock_revokes_even_without_new_probe(self):
        with patch.object(pulse.link_guard, "HOP_SILENCE", .04):
            self.slot.start()
            await self.slot.pending
            await asyncio.sleep(.08)
        self.assertTrue(self.live.closed)
        self.assertFalse(self.sent or self.live.pulse_hops)
