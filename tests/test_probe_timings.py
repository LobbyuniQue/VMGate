"""Run the actual probe flow against synthetic streams, TLS and a monotonic clock."""
import asyncio
import dataclasses
import json
import ssl
import unittest
from contextlib import ExitStack
from unittest import mock

from test_strict_core import core, output_stream, strict_session
from controller import _probe_details


class ProbeAuthTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_http_and_socks_denials_report_only_the_relevant_hop(self):
        for stage, response in (
            ("firstHop", b"HTTP/1.1 407 Proxy Authentication Required\r\nX-Private: sensitive\r\n\r\n"),
            ("secondHop", b"HTTP/1.1 200 Connection established\r\n\r\n\x05\xff"),
        ):
            with self.subTest(stage=stage):
                session = strict_session()
                self.addCleanup(session.cancel)
                reader = asyncio.StreamReader()
                reader.feed_data(response)
                reader.feed_eof()
                with mock.patch.object(asyncio, "open_connection", return_value=(reader, output_stream())):
                    with self.assertRaises(core.ProbeError) as raised:
                        await core._probe(session)
                details = _probe_details(raised.exception)
                self.assertEqual(details["failedStage"], stage)
                self.assertEqual(details["failureCode"], "auth")
                self.assertEqual(set(details), {"failedStage", "timingsMs", "failureCode"})
                self.assertNotIn("sensitive", repr(details) + str(raised.exception))
                self.assertFalse(session.writers)

    def test_non_auth_failures_never_forward_free_form_codes(self):
        for stage, code in (("firstHop", "sensitive"), ("dns", "auth"), ("exit", "auth")):
            exc = core.ProbeError("invalid", stage, {}, failure_code=code)
            self.assertNotIn("failureCode", _probe_details(exc))


class ProbeTimingsTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.session = strict_session()
        self.addCleanup(self.session.cancel)
        self.ms = 0
        self.requests = []
        self.fail_stage = None
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.dial = stack.enter_context(mock.patch.object(asyncio, "open_connection", side_effect=self.connect))
        self.first = stack.enter_context(mock.patch.object(core, "_connect_request", side_effect=self.first_hop))
        self.second = stack.enter_context(mock.patch.object(core.strict_upstream, "socks5_connect",
                                                           side_effect=self.second_hop))
        stack.enter_context(mock.patch.object(core, "InnerTLS", side_effect=self.inner_tls))
        stack.enter_context(mock.patch.object(core, "monotonic_ns", side_effect=lambda: self.ms * 1_000_000))

    async def connect(self, *args, **kwargs):
        self.ms += 2
        return mock.Mock(), output_stream()

    async def first_hop(self, *args):
        self.ms += 1
        if self.fail_stage == "firstHop":
            raise ConnectionError("https://demo:secret@invalid.invalid/path?token=private")

    async def second_hop(self, *args):
        self.ms += 4
        if self.fail_stage == "secondHop":
            raise core.strict_upstream.FixedRelayError("SOCKS5 认证拒绝 https://secret.invalid/?token=private")

    def inner_tls(self, reader, writer, host):
        stage = {core.TRACE_NAME: "exit", core.RESOLVER_NAME: "dns", "example.com": "targetTls"}[host]
        async def request(data):
            self.ms += 5
            self.requests.append(data)
            if self.fail_stage == stage:
                if stage == "targetTls":
                    raise ssl.SSLError("https://secret.invalid/?token=private")
                raise core.Denied("https://secret.invalid/?token=private")
            if stage == "dns":
                typ = 1 if b"type=A " in data else 28
                answers = [{"name": "example.com", "type": 1, "data": "8.8.8.8"}] if typ == 1 else []
                tls.body.return_value = json.dumps(dict(Status=0, TC=False, Answer=answers,
                    Question=[dict(name="example.com", type=typ)])).encode()
        tls = mock.Mock()
        tls.request = mock.AsyncMock(side_effect=request)
        tls.until = mock.AsyncMock(return_value=b"HTTP/1.1 200 OK\r\n\r\n")
        tls.body = mock.AsyncMock(return_value=b"loc=SG\nip=8.8.4.4\n")
        return tls

    def assert_redacted(self, value):
        for forbidden in ("https://", "secret", "token", "fixture-user", "fixture-password",
                          self.session.config.auth.decode(), "demo", "/dns-query", "private"):
            self.assertNotIn(forbidden, value)

    async def test_success_times_existing_requests_only(self):
        result = await core._probe(self.session)
        self.assertEqual(result, dict(ok=True, address="8.8.8.8", target="example.com", status=200, exitCountry="SG",
            timingsMs=dict(exit=12, dns=24, targetTls=12, firstHop=12, secondHop=16, total=48)))
        self.assertEqual((self.dial.await_count, self.first.await_count, self.second.await_count), (4, 4, 4))
        self.assertEqual(len(self.requests), 4)
        self.assertEqual(sum(b"/dns-query" in request for request in self.requests), 2)
        self.assertFalse(self.session.writers)
        self.assert_redacted(json.dumps(result))

    async def test_single_hop_omits_skipped_stages(self):
        self.session.config = dataclasses.replace(self.session.config, regional=False, second=None)
        result = await core._probe(self.session)
        self.assertNotIn("exitCountry", result)
        self.assertEqual(result["timingsMs"], dict(dns=16, targetTls=8, firstHop=9, total=24))
        self.assertEqual(len(self.requests), 3)
        self.second.assert_not_awaited()

    async def test_failure_stage_partial_times_and_safe_reason(self):
        for stage in ("firstHop", "secondHop", "exit", "dns", "targetTls"):
            self.fail_stage = stage
            self.ms = 0
            with self.subTest(stage=stage), self.assertRaises(core.ProbeError) as raised:
                await core._probe(self.session)
            error = raised.exception
            self.assertIsInstance(error, core.Denied)
            self.assertEqual(error.failed_stage, stage)
            self.assertGreater(error.timings_ms[stage], 0)
            self.assertEqual(error.timings_ms["total"], self.ms)
            if stage != "targetTls":
                self.assertNotIn("targetTls", error.timings_ms)
            self.assertTrue(str(error))
            self.assert_redacted(str(error) + repr(vars(error)))
            self.assertFalse(self.session.writers)

    async def test_dns_branch_cancellation_does_not_hide_its_siblings_failure(self):
        async def dns(s, host, typ):
            if typ == "AAAA":
                raise ValueError("https://secret.invalid/?token=private")
            await core._tunnel(s, "1.1.1.1", 443)
        async def second(*args):
            if self.requests:
                await asyncio.Future()
        self.second.side_effect = second
        with mock.patch.object(core, "_dns", side_effect=dns), self.assertRaises(core.ProbeError) as raised:
            await core._probe(self.session)
        self.assertEqual(raised.exception.failed_stage, "dns")
        self.assert_redacted(str(raised.exception))
        self.assertFalse(self.session.writers)

    async def test_simultaneous_dns_failures_keep_stage_and_reason_together(self):
        # A returns a disallowed address first. AAAA fails its second hop
        # before gather has propagated the A error to the DNS stage.
        lookup = self.session.countries.lookup
        self.session.countries.lookup = lambda ip: "CN" if str(ip) == "8.8.8.8" else lookup(ip)
        self.second.side_effect = [None, None, core.strict_upstream.FixedRelayError("SOCKS5")]
        with self.assertRaises(core.ProbeError) as raised:
            await core._probe(self.session)
        self.assertEqual(self.second.await_count, 3)
        self.assertIn("地区", str(raised.exception))
        self.assertEqual(raised.exception.failed_stage, "dns")
        self.assertFalse(self.session.writers)
        self.assertFalse(self.session.pending_dns)

    async def test_overlapping_dns_hops_count_each_interval_only_once(self):
        ready = asyncio.Event()
        async def first(*args):
            if self.first.await_count == 2:
                await ready.wait()
            if self.first.await_count == 3:
                ready.set()
            self.ms += 1
        self.first.side_effect = first
        result = await core._probe(self.session)
        # Both DNS hops start before the first response. One finishes after
        # the other has already processed its second hop and TLS request.
        self.assertEqual(result["timingsMs"]["firstHop"], 3 + (3 + 9 + 3) + 3)
        self.assertEqual(result["timingsMs"]["total"], 48)

    async def test_timeout_during_second_hop_of_dns_and_caller_cancellation(self):
        blocked = asyncio.Event()
        async def second(*args):
            if self.requests:
                blocked.set()
                await asyncio.Future()
        self.second.side_effect = second
        with mock.patch.object(core, "SETUP_TIMEOUT", 0.1), self.assertRaises(core.ProbeError) as raised:
            await core._probe(self.session)
        self.assertTrue(blocked.is_set())
        self.assertEqual(raised.exception.failed_stage, "secondHop")
        self.assertIn("超时", str(raised.exception))
        self.assertIn("dns", raised.exception.timings_ms)
        self.assertFalse(self.session.writers)
        blocked.clear()
        probe = asyncio.create_task(core._probe(self.session))
        await asyncio.wait_for(blocked.wait(), 1)
        probe.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await probe
        self.assertFalse(self.session.writers)
