"""In-memory checks for session-local lookups and per-connection enforcement."""
import asyncio
import dataclasses
import gc
import unittest
from unittest import mock

from test_core import hello
from test_strict_core import core, output_stream, strict_session, with_ech


class SharedDnsTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.session = strict_session()
        self.addCleanup(self.session.cancel)

    async def test_last_waiter_observes_failure_already_completed_at_cancellation(self):
        # The parallel exit probe may cancel its DNS waiter on the same loop
        # turn that the shared query reports an upstream connection reset.
        loop = asyncio.get_running_loop()
        reports = []
        self.addCleanup(loop.set_exception_handler, loop.get_exception_handler())
        loop.set_exception_handler(lambda _, ctx: reports.append(ctx.get("message")))
        async def fail(session, name):
            waiter.cancel()
            raise ConnectionResetError("test reset")
        with mock.patch.object(core, "_query_both", new=fail):
            waiter = asyncio.create_task(core._resolve(self.session, "example.com"))
            with self.assertRaises(asyncio.CancelledError):
                await waiter
        await asyncio.sleep(0)
        gc.collect()
        self.assertFalse(self.session.pending_dns)
        self.assertEqual(reports, [])

    async def test_ten_waiters_recheck_all_addresses_without_caching(self):
        seen = []
        self.session.countries.lookup = lambda ip: seen.append(str(ip)) or "US"
        answers = ["8.8.8.8", "8.8.4.4", "2606:4700::1"]
        dns = mock.AsyncMock(side_effect=lambda s, host, typ: answers[:2] if typ == "A" else answers[2:])
        with mock.patch.object(core, "_dns", dns):
            results = await asyncio.gather(*(core._resolve(self.session, host)
                for host in ["example.com", "EXAMPLE.COM."] * 5))
            self.assertEqual(results, [answers] * 10)
            self.assertEqual(seen, answers * 10)
            self.assertEqual(len({id(result) for result in results}), 10)
            self.assertCountEqual(dns.await_args_list,
                [mock.call(self.session, "example.com", typ) for typ in ("A", "AAAA")])
            await core._resolve(self.session, "example.com")
            self.assertEqual(dns.await_count, 4)
            self.assertEqual(await core._resolve(self.session, "8.8.8.8"), ["8.8.8.8"])
            self.assertEqual(dns.await_count, 4)

    async def test_hosts_and_sessions_never_share_results(self):
        other = strict_session()
        self.addCleanup(other.cancel)
        other.config = dataclasses.replace(other.config, upstream_port=5000)
        async def answer(s, host, typ):
            if typ == "AAAA":
                return []
            if s is other:
                return ["8.8.4.4"]
            return ["8.8.8.8" if host == "example.com" else "1.1.1.1"]
        dns = mock.AsyncMock(side_effect=answer)
        with mock.patch.object(core, "_dns", dns):
            results = await asyncio.gather(core._resolve(self.session, "example.com"),
                                           core._resolve(self.session, "example.org"),
                                           core._resolve(other, "example.com"))
        self.assertEqual(results, [["8.8.8.8"], ["1.1.1.1"], ["8.8.4.4"]])
        self.assertEqual(dns.await_count, 6)

    async def test_one_cancel_does_not_interrupt_other_waiter(self):
        started, finish = asyncio.Event(), asyncio.Event()
        async def answer(s, host, typ):
            started.set()
            await finish.wait()
            return ["8.8.8.8"] if typ == "A" else []
        dns = mock.AsyncMock(side_effect=answer)
        with mock.patch.object(core, "_dns", dns):
            first, second = [asyncio.create_task(core._resolve(self.session, "example.com")) for _ in range(2)]
            await asyncio.wait_for(started.wait(), 1)
            first.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(first, 1)
            finish.set()
            self.assertEqual(await asyncio.wait_for(second, 1), ["8.8.8.8"])
            self.assertEqual(dns.await_count, 2)

    async def test_last_waiter_and_session_close_cancel_both_families(self):
        for close in (False, True):
            started, cancelled = set(), set()
            ready = asyncio.Event()
            async def pending(s, host, typ):
                started.add(typ)
                if len(started) == 2:
                    ready.set()
                try:
                    await asyncio.Future()
                finally:
                    cancelled.add(typ)
            with self.subTest(close=close), mock.patch.object(core, "_dns", pending):
                waiter = asyncio.create_task(core._resolve(self.session, "example.com"))
                await asyncio.wait_for(ready.wait(), 1)
                if close:
                    self.session.cancel()
                else:
                    waiter.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(waiter, 1)
                self.assertEqual(cancelled, {"A", "AAAA"})
        with mock.patch.object(core, "_dns") as dns, self.assertRaises(core.Denied):
            await core._resolve(self.session, "example.com")
        dns.assert_not_awaited()

    async def test_failure_aborts_sibling_and_allows_fresh_retry(self):
        cancelled = asyncio.Event()
        async def failed(s, host, typ):
            if typ == "AAAA":
                raise core.Denied("fixture")
            try:
                await asyncio.Future()
            finally:
                cancelled.set()
        dns = mock.AsyncMock(side_effect=failed)
        with mock.patch.object(core, "_dns", dns):
            errors = await asyncio.gather(*(core._resolve(self.session, "example.com") for _ in range(3)),
                                          return_exceptions=True)
            self.assertTrue(all(isinstance(error, core.Denied) for error in errors))
            self.assertTrue(cancelled.is_set())
            self.assertEqual(dns.await_count, 2)
            dns.side_effect = lambda s, h, typ: ["8.8.8.8"] if typ == "A" else []
            self.assertEqual(await core._resolve(self.session, "example.com"), ["8.8.8.8"])
            self.assertEqual(dns.await_count, 4)

    async def test_unapproved_secondary_ip_denies_each_waiter(self):
        lookup = mock.Mock(wraps=self.session.countries.lookup)
        self.session.countries.lookup = lookup
        dns = mock.AsyncMock(side_effect=lambda s, h, typ: ["8.8.8.8", "1.2.3.4"] if typ == "A" else [])
        with mock.patch.object(core, "_dns", dns):
            errors = await asyncio.gather(*(core._resolve(self.session, "example.com") for _ in range(3)),
                                          return_exceptions=True)
        self.assertTrue(all(isinstance(error, core.Denied) and "CN" in str(error) for error in errors))
        self.assertEqual(dns.await_count, 2)
        self.assertEqual(lookup.call_count, 6)

    async def test_shared_answers_do_not_share_ech_authorization(self):
        self.session.config = dataclasses.replace(self.session.config, allowed_rule_ids=frozenset({"claude.ai"}))
        self.session.countries.lookup = lambda ip: "US"
        payload = bytes.fromhex("00 0001 0001 ab 0020") + bytes(32) + bytes.fromhex("0010") + bytes(16)
        engine = core.Engine.__new__(core.Engine)
        engine._emit = mock.Mock()
        async def attempt(packet):
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n" + packet)
            reader.feed_eof()
            await engine._client(self.session, reader, output_stream())
        dns = mock.AsyncMock(side_effect=lambda s, h, typ: ["160.79.105.27"] if typ == "A" else ["2606:4700::1"])
        with mock.patch.object(core, "_dns", dns), mock.patch.object(core, "_relay"), \
             mock.patch.object(core, "_tunnel", return_value=(mock.Mock(), output_stream())) as tunnel:
            await asyncio.gather(attempt(hello("claude.ai")), attempt(with_ech("claude.ai", payload)))
        self.assertEqual(dns.await_count, 2)
        tunnel.assert_awaited_once_with(self.session, "160.79.105.27", 443)
        self.assertCountEqual([call.args[0] for call in engine._emit.call_args_list], ["allow", "deny"])
        self.assertIn("Anthropic", str(engine._emit.call_args_list))
