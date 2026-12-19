"""A reserved heartbeat connection never grants a second exit vote or more time."""
import asyncio
import ssl
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
from experimental.agentless import ingress, pulse
from test_strict_core import strict_session, output_stream


class PulseTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.live = strict_session()
        self.live.exit_country = "US"
        core._trace_country(b"ip=8.8.8.8\nloc=US\n", self.live.countries, self.live)
        self.live.guard_token = object()
        self.engine = ingress.SwitchEngine.__new__(ingress.SwitchEngine)
        self.engine._session = self.live
        self.engine._probes = set()
        self.engine.pulse_stats = dict(started=0, reserved=0, selected=0)
        self.engine._snapshot = Mock()
        self.due = time.monotonic() + 1
        self.previous = dict(firstHop=self.due-3.85, secondHop=self.due-1.85)
        self.live.pulse_hops = self.previous.copy()
        self.legs = []
        self.endpoints = []
        self.pair = asyncio.Event()
        self.release = asyncio.Event()
        self.greeting = False
        self.primary_error = None
        self.response = b"ip=8.8.8.8\nloc=US\n"
        self.tunnel = self.enterContext(patch.object(core, "_tunnel", side_effect=self.open))
        self.enterContext(patch.object(core, "InnerTLS", side_effect=self.tls))
        self.addCleanup(self.live.cancel)

    def accelerated(self):
        self.enterContext(patch.object(pulse, "GREETING_WAIT", .01))
        self.enterContext(patch.object(pulse, "MIN_WAIT", .005))

    async def open(self, leg, ip, port, *, on_greeting=None):
        self.assertIs(leg.config, self.live.config)
        self.assertIs(leg.countries, self.live.countries)
        self.assertEqual((ip, port), (core.RESOLVER_IP, 443))
        self.assertEqual(leg.pulse_due, self.due)
        self.assertEqual(leg.pulse_hops, self.previous)
        self.legs.append(leg)
        writer = leg.keep(output_stream())
        index = len(self.legs)
        async with core._hop_window(leg, "firstHop"):
            pass
        async with core._hop_window(leg, "secondHop"):
            if index == 1:
                if self.greeting:
                    on_greeting()
                await self.release.wait()
                if self.primary_error:
                    raise self.primary_error
            else:
                self.pair.set()
        return index, writer

    def tls(self, index, writer, name):
        self.assertEqual(name, core.TRACE_NAME)
        tls = Mock(index=index, writer=writer)
        self.endpoints.append(tls)
        tls.handshake = AsyncMock()
        tls.request = AsyncMock()
        tls.until = AsyncMock(return_value=b"HTTP/1.1 200 OK\r\n\r\n")
        tls.body = AsyncMock(return_value=self.response)
        return tls

    async def beat(self):
        await self.engine._heartbeat(self.live.guard_token, self.due)

    def check_cleanup(self):
        self.assertFalse(self.engine._probes)
        for leg in self.legs:
            self.assertFalse(leg.writers or leg.tasks)
        self.assertFalse([t for t in asyncio.all_tasks() if t is not asyncio.current_task()])

    async def test_reserve_completes_under_the_same_clock_with_one_request(self):
        self.accelerated()
        await asyncio.wait_for(self.beat(), .5)
        self.assertEqual(self.engine.pulse_stats, dict(started=1, reserved=1, selected=1))
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(len(self.endpoints), 1)
        self.assertEqual(self.endpoints[0].index, 2)
        self.endpoints[0].request.assert_awaited_once()
        self.assertEqual(self.live.pulse_hops, self.legs[1].pulse_hops)
        self.assertFalse(self.live.closed)
        self.check_cleanup()

    async def near_deadline(self, *, greeted=False, tls_error=False, timeout=False, silent_reserve=False):
        """One SOCKS CONNECT is timely. Its TLS handshake outlives the silent sibling."""
        self.accelerated()
        self.enterContext(patch.object(pulse, "SECOND_MARGIN", .01))
        self.previous["secondHop"] = time.monotonic() - core.link_guard.HOP_SILENCE + .18
        self.live.pulse_hops = self.previous.copy()
        timed_out = asyncio.Event()
        if timeout:
            self.due = time.monotonic() + .10
            self.enterContext(patch.object(core.link_guard, "HEARTBEAT_TIMEOUT", .26))
        original = self.open

        async def open_leg(leg, *args, on_greeting=None):
            try:
                if not self.legs:
                    self.method_reply = on_greeting
                elif silent_reserve:
                    self.legs.append(leg)
                    async with core._hop_window(leg, "firstHop"):
                        pass
                    async with core._hop_window(leg, "secondHop"):
                        self.method_reply()
                        self.release.set()
                        await asyncio.Event().wait()
                elif greeted:
                    self.method_reply()
                return await original(leg, *args, on_greeting=on_greeting)
            except TimeoutError as exc:
                exc.gateway_stage = "secondHop"  # Same classification as core._tunnel.
                timed_out.set()
                raise
        self.tunnel.side_effect = open_leg

        async def handshake():
            await timed_out.wait()
            await asyncio.sleep(.025)
            if tls_error:
                raise ssl.SSLCertVerificationError()
            if timeout:
                await asyncio.Event().wait()

        def endpoint(*args):
            tls = self.tls(*args)
            tls.handshake.side_effect = handshake
            return tls

        with patch.object(core, "InnerTLS", side_effect=endpoint):
            await asyncio.wait_for(self.beat(), .9)

    async def test_authenticated_reserve_survives_silent_sibling_deadline(self):
        await self.near_deadline()
        self.assertEqual(len(self.legs), 2)
        self.assertEqual(len(self.endpoints), 1)
        self.endpoints[0].request.assert_awaited_once()
        self.assertEqual(self.live.pulse_hops, self.legs[1].pulse_hops)
        self.assertLess(self.live.pulse_hops["secondHop"], self.previous["secondHop"]+core.link_guard.HOP_SILENCE)
        self.assertFalse(self.live.closed)
        self.check_cleanup()

    async def test_authenticated_primary_survives_silent_reserve_deadline(self):
        await self.near_deadline(silent_reserve=True)
        self.assertEqual(len(self.legs), 2)
        self.assertEqual(len(self.endpoints), 1)
        self.endpoints[0].request.assert_awaited_once()
        self.assertEqual(self.live.pulse_hops, self.legs[0].pulse_hops)
        self.assertFalse(self.live.closed)
        self.check_cleanup()

    async def test_reserve_must_still_finish_tls_before_the_original_exit_deadline(self):
        with self.assertRaises(core.HeartbeatError) as err:
            await self.near_deadline(timeout=True)
        self.assertEqual(err.exception.code, "timeout")
        self.assertEqual(err.exception.failed_stage, "exit")
        self.assertEqual(self.live.pulse_hops, self.previous)
        self.assertFalse(any(t.request.called for t in self.endpoints))
        self.assertTrue(self.live.closed)
        self.check_cleanup()

    async def test_silent_sibling_does_not_hide_certificate_error(self):
        with self.assertRaises(core.HeartbeatError) as err:
            await self.near_deadline(tls_error=True)
        self.assertEqual(err.exception.code, "tls")
        self.assertTrue(self.live.closed)
        self.assertFalse(any(t.request.called for t in self.endpoints))
        self.check_cleanup()

    async def test_greeted_but_unconfirmed_proxy_is_not_silence(self):
        with self.assertRaises(core.HeartbeatError) as err:
            await self.near_deadline(greeted=True)
        self.assertEqual(err.exception.code, "timeout")
        self.assertEqual(err.exception.failed_stage, "secondHop")
        self.assertEqual(self.live.pulse_hops, self.previous)
        self.assertTrue(self.live.closed)
        self.assertFalse(any(t.request.called for t in self.endpoints))
        self.check_cleanup()

    async def check_early_rejection(self, error, kind):
        self.accelerated()
        original = self.tls

        def wait_for_peer(*args):
            tls = original(*args)
            self.release.set()
            tls.handshake.side_effect = asyncio.Event().wait
            return tls

        error.gateway_stage = "secondHop"
        self.primary_error = error
        with patch.object(core, "InnerTLS", side_effect=wait_for_peer):
            with self.assertRaises(core.HeartbeatError) as err:
                await asyncio.wait_for(self.beat(), .75)
        self.assertEqual(err.exception.code, kind)
        self.assertEqual(self.live.pulse_hops, self.previous)
        self.assertTrue(self.live.closed)
        self.assertEqual(len(self.endpoints), 1)
        self.assertFalse(self.endpoints[0].request.called)
        self.check_cleanup()

    async def test_confirmed_peer_cannot_hide_early_network_timeout(self):
        await self.check_early_rejection(TimeoutError(), "timeout")

    async def test_confirmed_peer_cannot_hide_auth_error(self):
        await self.check_early_rejection(core.ProxyAuthDenied("denied"), "auth")

    async def test_method_reply_prevents_extra_connection_even_when_auth_waits(self):
        self.accelerated()
        self.greeting = True
        t = asyncio.create_task(self.beat())
        await asyncio.sleep(.06)
        self.release.set()
        await t
        self.assertEqual(self.engine.pulse_stats, dict(started=1, reserved=0, selected=0))
        self.assertEqual(len(self.legs), 1)
        self.endpoints[0].request.assert_awaited_once()
        self.check_cleanup()

    async def test_does_not_repeat_method_or_auth_refusal(self):
        self.accelerated()
        self.primary_error = core.ProxyAuthDenied("denied")
        self.release.set()
        with self.assertRaises(core.HeartbeatError) as err:
            await self.beat()
        self.assertEqual(err.exception.code, "auth")
        self.assertTrue(self.live.closed)
        self.assertEqual(len(self.legs), 1)
        self.assertFalse(self.endpoints)
        self.check_cleanup()

    async def test_changed_exit_from_the_reserve_revokes_both_transports(self):
        self.accelerated()
        self.response = b"ip=8.8.4.4\nloc=SG\n"
        with self.assertRaises(core.HeartbeatError) as err:
            await self.beat()
        self.assertEqual(err.exception.code, "changed")
        self.assertEqual(self.live.pulse_hops, self.previous)
        self.assertTrue(self.live.closed)
        self.check_cleanup()

    async def test_concurrent_certificate_failure_cannot_be_outvoted(self):
        self.accelerated()
        old = self.tls
        async def handshake(idx):
            if idx == 2:
                self.release.set()
                await asyncio.Event().wait()
            raise ssl.SSLCertVerificationError()
        def wrap(idx, writer, host):
            o = old(idx, writer, host)
            async def waiting():
                await handshake(idx)
            o.handshake.side_effect = waiting
            return o
        with patch.object(core, "InnerTLS", side_effect=wrap):
            with self.assertRaises(core.HeartbeatError) as err:
                await asyncio.wait_for(self.beat(), .75)
        self.assertEqual(err.exception.code, "tls")
        self.assertTrue(self.live.closed)
        self.assertEqual(len(self.legs), 2)
        self.assertFalse(any(t.request.called for t in self.endpoints))
        self.check_cleanup()

    async def test_cancellation_of_both_pending_handshakes(self):
        self.accelerated()
        original = self.open
        async def hold(*a, **k):
            await original(*a, **k)
            await asyncio.Event().wait()
        self.tunnel.side_effect = hold
        t = asyncio.create_task(self.beat())
        await asyncio.wait_for(self.pair.wait(), .75)
        t.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await t
        self.assertEqual(len(self.legs), 2)
        self.assertEqual(self.live.pulse_hops, self.previous)
        self.check_cleanup()

    async def test_silence_cannot_extend_the_previous_confirmation(self):
        self.accelerated()
        self.enterContext(patch.object(pulse, "SECOND_MARGIN", .01))
        self.previous["secondHop"] = time.monotonic() - core.link_guard.HOP_SILENCE + .12
        self.live.pulse_hops = self.previous.copy()
        async def no_response(leg, ip, port, **kwargs):
            self.legs.append(leg)
            async with core._hop_window(leg, "firstHop"):
                pass
            async with core._hop_window(leg, "secondHop"):
                await asyncio.Event().wait()
        self.tunnel.side_effect = no_response
        with self.assertRaises(core.HeartbeatError) as err:
            await asyncio.wait_for(self.beat(), .65)
        self.assertEqual(err.exception.code, "timeout")
        self.assertEqual(len(self.legs), 2)
        self.assertEqual(self.live.pulse_hops, self.previous)
        self.assertTrue(self.live.closed)
        self.check_cleanup()

    async def test_first_pulse_or_late_start_uses_original_path(self):
        self.live.pulse_hops.clear()
        with patch.object(core, "_verify_exit", side_effect=core.Denied("denied")) as standard:
            with self.assertRaises(core.HeartbeatError):
                await self.beat()
            standard.assert_awaited_once()
        self.tunnel.assert_not_called()
        self.assertTrue(self.live.closed)

    async def test_fast_first_hop_does_not_force_an_extra_greeting(self):
        # One fast CONNECT. A normal greeting arrives after the conservative
        # wake-up, but comfortably inside the original first-hop window.
        stamp = time.monotonic()
        self.previous.update(firstHop=stamp - core.link_guard.HOP_SILENCE + 1.36,
                             secondHop=stamp - 1.02)
        self.live.pulse_hops = self.previous.copy()
        self.due = stamp + 1.75
        loop = asyncio.get_running_loop()
        original = self.tunnel.side_effect

        async def prepare(leg, *args, on_greeting=None):
            if on_greeting is not None:
                loop.call_later(1.24, on_greeting)
                loop.call_later(1.33, self.release.set)
            return await original(leg, *args, on_greeting=on_greeting)

        self.tunnel.side_effect = prepare
        await self.beat()
        self.assertEqual(self.tunnel.await_count, 1)
        self.assertEqual(len(self.endpoints), 1)
        self.endpoints[0].request.assert_awaited_once()
        self.check_cleanup()

    def test_extra_wait_cannot_spend_the_second_hop_or_greeting_budget(self):
        now = 100.
        old = dict(firstHop=now-3.14, secondHop=now-1.02)
        self.assertAlmostEqual(pulse._wait_limit(old, now, .04), 1.32)
        old["secondHop"] = now-1.40
        self.assertAlmostEqual(pulse._wait_limit(old, now, .04), 1.10)
        old.update(firstHop=now-2, secondHop=now-.15)
        self.assertEqual(pulse._wait_limit(old, now, .04), pulse.GREETING_WAIT)
        self.assertEqual(pulse._wait_limit(old, now, .4), pulse.GREETING_WAIT)

    def test_reserve_never_borrows_a_new_hop_deadline(self):
        self.live.pulse_due = self.due
        now = self.due - 1
        self.assertGreaterEqual(pulse._delay(self.live, now), pulse.MIN_WAIT)
        for hop in ("firstHop", "secondHop"):
            self.live.pulse_hops = dict(self.previous, **{hop: now-core.link_guard.HOP_SILENCE+.1})
            self.assertLess(pulse._delay(self.live, now), pulse.MIN_WAIT)


if __name__ == "__main__":
    unittest.main()
