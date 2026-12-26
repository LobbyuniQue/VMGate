"""RC4 diagnostics and lock boundaries. Synthetic peers only, no machine proxy changes."""
import asyncio
from dataclasses import replace
import io
import json
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from test_strict_core import core, output_stream, strict_session
import mihomo
from controller import _probe_details
from experimental.agentless import __main__ as agentless
from experimental.agentless import gateway
from test_core import fixture


CONNECTED = b"HTTP/1.1 200 OK\r\n\r\n"
USING = b'level=info msg="[TCP] 127.0.0.1:40112 --> sensitive match AND(...) using VMGATE"\n'


def managed():
    session = strict_session()
    kernel = mihomo.FirstHop()
    kernel.transport = "tcp"
    kernel.alive = kernel.owns_port = lambda: True
    session.config = replace(session.config, local_core=kernel)
    session.speed_test = True
    return session, kernel


class Labels(unittest.TestCase):
    def test_explicit_x509_reasons_only_cancel_once_and_never_publish_the_raw_error(self):
        for message, expected in (
                (b"x509: certificate signed by unknown authority (sensitive)", "authority"),
                (b"x509: certificate has expired or is not yet valid: current time sensitive", "validity"),
                (b"x509: certificate is not yet valid: sensitive", "validity"),
                (b"x509: certificate is valid for sensitive.example, not alternate.example", "name"),
                (b"x509: certificate is not valid for any names, but wanted to match sensitive.example", "name"),
                (b"x509: cannot validate certificate for sensitive because it doesn't contain any IP SANs", "name"),
                (b"x509: certificate is valid for sensitive.example", None),
                (b"x509: certificate has expired x509: certificate signed by unknown authority", None),
                (b"x509: untrusted sensitive", None),
                (b"certificate signed by unknown authority sensitive", None)):
            with self.subTest(expected=expected):
                stop = Mock()
                kernel = mihomo.FirstHop(on_certificate_error=stop)
                session = SimpleNamespace(config=SimpleNamespace(local_core=kernel))
                raw = b"dial VMGATE sensitive error: tls: failed to verify certificate: " + message + b"\n"
                kernel._drain_warnings(io.BytesIO(raw * 2))
                stop.assert_called_once_with()
                report = core.probe_diagnostics(session)
                public = dict(failedStage="firstHop", failureCode="certificate")
                if expected:
                    public["certificateIssue"] = expected
                self.assertEqual(report, public)
                self.assertNotIn("sensitive", repr(vars(kernel)) + repr(report))
                kernel.certificate_issue = "sensitive"
                self.assertNotIn("certificateIssue", core.probe_diagnostics(session))

    def test_transport_is_a_hint_and_only_known_reasons_leave_the_process(self):
        for node, transport in (({"type": "ss"}, "tcp"), ({"type": "http", "tls": True}, "tcpTls"),
                                ({"type": "trojan"}, "tcpTls"), ({"type": "tuic"}, "quic"),
                                ({"type": "hysteria2"}, "quic")):
            self.assertEqual(mihomo._transport(node), transport)
        for kind, detail in (("quic", b"quic: handshake error"), ("tcp", b"dial tcp sensitive"),
                             ("tls", b"tls: bad handshake"), ("certificate", b"x509: unknown")):
            warning = b"dial VMGATE sensitive error: " + detail + b" sensitive"
            self.assertEqual(mihomo._dial_issue(warning), mihomo.DIAL_REASONS[kind])
        self.assertEqual(core.probe_diagnostics(SimpleNamespace()), {})
        error = core.ProbeError("sensitive", "secondHop",
                                dict(relayAuth=2, sensitive=1, firstTcp=3, relayGreeting=-1,
                                     firstReady=True, exit=1.0, total=8), failure_code="sensitive")
        expected = dict(failedStage="secondHop", timingsMs=dict(relayAuth=2, total=8))
        self.assertEqual(core.probe_diagnostics(None, error), expected)
        self.assertEqual(_probe_details(error), expected)
        session, kernel = managed()
        kernel.transport = "sensitive"
        kernel._issue = "sensitive"
        error.failure_code = "relayGreeting"
        self.assertNotIn("sensitive", repr(core.probe_diagnostics(session, error)))
        kernel._issue = mihomo.DIAL_REASONS["refused"]
        self.assertEqual(core.probe_diagnostics(session, error)["failedStage"], "secondHop")
        error.timings_ms = dict(firstHop=2, relayGreeting=4, total=6)
        report = core.probe_diagnostics(session, error)
        self.assertEqual((report["failedStage"], report["failureCode"]), ("firstHop", "refused"))
        error.failure_code = "auth"
        self.assertEqual(core.probe_diagnostics(session, error)["failedStage"], "secondHop")

    def test_no_cross_port_or_late_split_and_no_raw_warning_retention(self):
        _, kernel = managed()
        kernel._reader = True
        writer = output_stream()
        writer.get_extra_info.return_value = ("127.0.0.1", 40112)
        kernel.observe_first(writer)
        kernel._drain_warnings(io.BytesIO(USING.replace(b"40112", b"40113")))
        self.assertEqual(kernel.first_timings(), {})
        kernel.relay_greeted()
        kernel.observe_first(writer)
        kernel._drain_warnings(io.BytesIO(USING))
        self.assertEqual(kernel.first_timings(), {})
        self.assertNotIn("sensitive", repr(vars(kernel)))

    def test_agentless_does_not_confuse_auth_or_tls_with_generic_loss(self):
        for stage, word in (("firstHop", "第一跳"), ("secondHop", "第二跳")):
            for detail, expected in (("auth", "认证"), ("tls", "TLS")):
                message = agentless.explain(stage + "." + detail)
                self.assertIn(expected, message)
                self.assertIn(word, message)
        self.assertIn("Mihomo", agentless.explain("firstHop.kernel"))
        self.assertNotIn("sensitive", agentless.explain("secondHop.sensitive"))

    def test_agentless_stop_during_status_never_reports_live_connections(self):
        target = SimpleNamespace(device="vmnet19", number=19, guest="192.168.30.20", service="192.168.30.1")
        config = dict(fixture(), secondHop=dict(scheme="socks5", host="8.8.4.4", port=1080))
        with patch.object(gateway, "SwitchEngine") as engine:
            gate = gateway.Gateway(target, config, None, "")
            self.addCleanup(gate.close)
            engine.return_value.status.return_value = dict(running=True, active=2, dhcp=True, exitCountry="US")
            engine.return_value.dns_health.return_value = {"answers": 5}
            def race():
                gate.stop("secondHop", "auth")
                return True
            with patch.object(gate, "peer_allowed", race):
                view = gate.status()
        self.assertTrue(view["locked"])
        self.assertEqual(view["cause"], "secondHop.auth")
        self.assertFalse(view["open"] or view["waiting"] or view["country"] or view["active"] or view["dnsHealth"])


class Timing(unittest.IsolatedAsyncioTestCase):
    async def test_measure_actual_method_auth_and_connect_once_on_the_same_stream(self):
        session, kernel = managed()
        self.addCleanup(session.cancel)
        kernel._reader = True
        clock = [0]
        def tick():
            return clock[0] * 1_000_000
        async def headers(*_):
            clock[0] += 2
            return CONNECTED
        frames = iter(((17, b"\x05\x02"), (9, b"\x01\x00"), (8, b"\x05\x00\x00\x01"), (3, bytes(6))))
        async def read(count):
            ms, frame = next(frames)
            self.assertEqual(count, len(frame))
            if ms == 17:
                clock[0] += 5
                kernel._drain_warnings(io.BytesIO(USING))
                ms -= 5
            clock[0] += ms
            return frame
        reader = SimpleNamespace(readuntil=headers, readexactly=read)
        writer = output_stream()
        writer.get_extra_info.return_value = ("127.0.0.1", 40112)
        with (patch.object(core, "monotonic_ns", tick), patch.object(mihomo.time, "monotonic_ns", tick),
              patch.object(asyncio, "open_connection", return_value=(reader, writer)) as opened):
            timer = session.probe_timings = core._ProbeTimings()
            await core._tunnel(session, "8.8.8.8", 443)
            report = core.probe_diagnostics(session, dict(timingsMs=timer.report()))
        self.assertEqual(opened.await_count, 1)
        self.assertEqual(writer.write.call_count, 4)
        self.assertEqual(report, dict(transport="tcp", timingsMs=dict(
            firstHop=2, secondHop=37, firstReady=7, relayReply=12,
            relayGreeting=17, relayAuth=9, relayConnect=11, total=39)))

    async def test_first_tunnel_budget_is_only_for_cold_speed_tests(self):
        for speed in (True, False):
            session, _ = managed()
            self.addCleanup(session.cancel)
            session.speed_test = speed
            reader = asyncio.StreamReader()
            reader.feed_data(CONNECTED)
            writer = output_stream()
            with (patch.object(asyncio, "open_connection", return_value=(reader, writer)) as opened,
                  patch.object(core, "SPEED_FIRST_TUNNEL_TIMEOUT", .04),
                  patch.object(core, "_resolve") as dns):
                if speed:
                    with self.assertRaises(core.ProbeError) as caught:
                        await core._probe(session)
                    error = caught.exception
                    self.assertEqual((error.failed_stage, error.failure_code), ("secondHop", "timeout"))
                    self.assertIn("relayGreeting", error.timings_ms)
                    self.assertNotIn("relayAuth", error.timings_ms)
                else:
                    task = asyncio.create_task(core._probe(session))
                    await asyncio.sleep(.085)
                    self.assertFalse(task.done())
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                    self.assertIn("relayGreeting", core.probe_diagnostics(session)["timingsMs"])
                dns.assert_not_awaited()
                self.assertEqual(opened.await_count, 1)
                self.assertFalse(session.writers)
                writer.transport.abort.assert_called_once()

    async def test_no_result_if_entry_dies_after_target_response(self):
        session, kernel = managed()
        self.addCleanup(session.cancel)
        async def exit_check(s, ready):
            ready.set()
            return "US"
        async def finish(*args):
            kernel.alive = lambda: False
            return 200
        with (patch.object(core, "_verify_exit", exit_check), patch.object(core, "_probe_target", finish),
              patch.object(core, "_resolve", return_value=["8.8.8.8"]),
              self.assertRaises(core.ProbeError) as raised):
            await core._probe(session)
        self.assertEqual((raised.exception.failed_stage, raised.exception.failure_code), ("firstHop", "kernel"))


class Runtime(unittest.IsolatedAsyncioTestCase):
    async def test_dead_kernel_cannot_renew_a_heartbeat_with_an_already_buffered_exit(self):
        live, kernel = managed()
        self.addCleanup(live.cancel)
        engine = core.Engine.__new__(core.Engine)
        engine._probes, engine._session = set(), live
        live.guard_token, live.exit_country, live.exit_marker = object(), "US", b"approved"
        live.pulse_hops = dict(firstHop=1, secondHop=2)
        async def reply(s):
            s.exit_marker = live.exit_marker
            s.pulse_hops.update(firstHop=3, secondHop=4)
            kernel.alive = lambda: False
            return live.exit_country
        with patch.object(core, "_verify_exit", reply), self.assertRaises(core.HeartbeatError) as caught:
            await engine._heartbeat(live.guard_token)
        self.assertEqual(caught.exception.code, "kernel")
        self.assertEqual(live.pulse_hops, dict(firstHop=1, secondHop=2))
        self.assertTrue(live.closed)

    async def test_kernel_loss_revokes_the_held_stream_before_dial_or_heartbeat(self):
        for heartbeat in (False, True):
            session, kernel = managed()
            self.addCleanup(session.cancel)
            kernel.alive = lambda: False
            engine = core.Engine.__new__(core.Engine)
            engine._probes, engine._session = set(), session
            event = threading.Event()
            session.link_failure = engine._lost_proxy
            session.guard_token = Mock(side_effect=lambda *args: event.set())
            held = session.keep(output_stream())
            with patch.object(asyncio, "open_connection") as opened:
                if heartbeat:
                    with self.assertRaises(core.HeartbeatError) as raised:
                        await engine._heartbeat(session.guard_token)
                    self.assertEqual((raised.exception.failed_stage, raised.exception.code), ("firstHop", "kernel"))
                else:
                    with self.assertRaises(core.KernelLost):
                        await core._tunnel(session, "8.8.8.8", 443)
                    self.assertTrue(await asyncio.to_thread(event.wait, 1))
                    session.guard_token.assert_called_once_with("firstHop", "kernel")
                opened.assert_not_called()
            self.assertTrue(session.closed)
            self.assertFalse(engine.status()["running"])
            self.assertFalse(engine._probes)
            held.transport.abort.assert_called_once()

    async def test_fixed_tls_interruption_revokes_but_cancel_and_target_refusal_do_not(self):
        for cause in (ConnectionResetError("sensitive"), asyncio.CancelledError(), None):
            session = strict_session()
            self.addCleanup(session.cancel)
            session.config = replace(session.config, second=replace(session.config.second, scheme="https"))
            session.link_failure = Mock()
            reader = asyncio.StreamReader()
            reader.feed_data(CONNECTED + b"HTTP/1.1 502 Target refused\r\n\r\n")
            writer = output_stream()
            with (patch.object(asyncio, "open_connection", return_value=(reader, writer)),
                  patch.object(core, "_upgrade_tls", side_effect=cause),
                  self.assertRaises(type(cause) if cause else core.Denied)):
                await core._tunnel(session, "8.8.8.8", 443)
            if isinstance(cause, ConnectionResetError):
                session.link_failure.assert_called_once_with(session, "secondHop", "tls")
            else:
                session.link_failure.assert_not_called()
            self.assertEqual(writer.write.call_count, 1 if cause else 2)
            self.assertFalse(session.writers)


class DNS(unittest.IsolatedAsyncioTestCase):
    async def query(self, country, *, duplicate=False):
        session = strict_session()
        self.addCleanup(session.cancel)
        normal = session.countries.lookup
        session.countries.lookup = lambda ip: country if str(ip) == "2606:4700::1" else normal(ip)
        observed = []
        def make_tls(*_):
            tls = AsyncMock()
            async def request(body):
                family = 1 if b"type=A " in body else 28
                observed.append(family)
                question = dict(name="example.org", type=family)
                values = ["8.8.8.8", "8.8.4.4"] if family == 1 else ["2606:4700::1"]
                records = [dict(question, data=ip) for ip in values]
                reply = json.dumps(dict(Status=0, TC=False, Question=[question], Answer=records)).encode()
                if duplicate and family == 28:
                    reply = reply.replace(b'"data":', b'"data":"2606:4700::2","data":')
                tls.body.return_value = reply
            tls.request.side_effect = request
            tls.until.return_value = CONNECTED
            return tls
        with (patch.object(core, "_tunnel", side_effect=lambda *_: (object(), output_stream())),
              patch.object(core, "InnerTLS", side_effect=make_tls)):
            try:
                return await core._resolve(session, "example.org")
            finally:
                self.assertEqual(sorted(observed), [1, 28])
                self.assertFalse(session.writers or session.pending_dns)

    async def test_cross_family_denial_is_atomic_and_duplicates_cannot_hide_it(self):
        self.assertEqual(await self.query("US"), ["8.8.8.8", "8.8.4.4", "2606:4700::1"])
        for code in ("CN", "HK", "MO", "ZZ", None, "XX", "QQ"):
            with self.subTest(code=code), self.assertRaises(core.PolicyDenied):
                await self.query(code)
        with self.assertRaisesRegex(core.Denied, "重复"):
            await self.query("US", duplicate=True)
        with self.assertRaises(core.PolicyDenied):
            core._public_ip("2606:4700::1%eth0", None)
