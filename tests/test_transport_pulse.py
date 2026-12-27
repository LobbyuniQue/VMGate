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
        self.assertEqual(pulse.prepared_due(13.2, 11), 14.75)
        self.assertEqual(pulse.prepared_due(13.74, 11), 14.75)
        self.assertLess(pulse.prepared_due(16, 11), 16)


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

    async def authenticate(self, leg, target, *, on_first):
        self.assertIsNone(target)
        self.assertIs(leg.guard_token, self.live.guard_token)
        self.assertIs(leg.config, self.live.config)
        writer = leg.keep(output_stream())
        self.writers.append(writer)
        on_first()
        if self.blocked:
            await self.blocked.wait()
        return object(), writer

    async def connect(self, reader, writer, ip, port):
        self.sent.append((writer, ip, port, time.monotonic()))

    async def exit(self, leg, tls):
        return core._trace_country(self.reply, leg.countries, leg)

    async def beat(self, due=None):
        return await self.engine._heartbeat(self.live.guard_token, due or time.monotonic())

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
