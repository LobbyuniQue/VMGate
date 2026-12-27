"""RC6. Drive the real A/AAAA, pooling, lease and shutdown paths without a live proxy."""
import asyncio
from dataclasses import replace
import json
from pathlib import Path
import ssl
import sys
import threading
import time
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
from experimental.agentless import gateway, ingress, pulse
from experimental.agentless import __main__ as ui
from test_strict_core import strict_session, output_stream
from test_core import fixture


def question(host="example.com", qtype=1):
    return (ingress.web.HEADER.pack(1234, 256, 1, 0, 0, 0)
            + b"".join(bytes([len(part)]) + part.encode("ascii") for part in host.split("."))
            + bytes((0, 0, qtype, 0, 1)))


class Resolver(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.s = strict_session()
        self.answer = None
        self.s.dns_idle = {}
        self.gate = Mock()
        self.gate._session = self.s
        self.gate.admit_gate.return_value = self.gate.peer_gate.return_value = True
        self.peer = (self.s.config.guest, 50011)
        self.group = self.s.server = ingress.PipeIngress(self.gate, self.s)
        self.group.ready = True
        self.group.lease = time.monotonic() + 60
        self.enterContext(patch.object(self.group, "is_serving", return_value=True))
        self.tunnel = self.enterContext(patch.object(core, "_tunnel", side_effect=self.open))
        self.enterContext(patch.object(core, "InnerTLS", side_effect=self.tls))
        self.addCleanup(self.s.cancel)
        self.used = []
        self.failure = None
        self.result = "8.8.8.8"

    async def open(self, session, addr, port):
        self.assertIs(session, self.s)
        self.assertEqual((addr, port), (core.RESOLVER_IP, 443))
        writer = self.s.keep(output_stream())
        writer.is_closing.return_value = False
        return asyncio.StreamReader(), writer

    def tls(self, reader, writer, name):
        self.assertEqual(name, core.RESOLVER_NAME)
        tls = Mock(reader=reader, writer=writer, buf=bytearray())
        tls.incoming.pending = 0
        tls.tls.pending.return_value = 0

        async def send(payload):
            await asyncio.sleep(0)  # Hold each stream until both families have started.
            path = payload.split(b" ")[1].decode().split("?", 1)[1]
            args = dict(pair.split("=") for pair in path.split("&"))
            item = {"type": 1 if args["type"] == "A" else 28, "name": args["name"]}
            self.used.append((writer, item))
            if self.failure:
                self.failure(tls)
            value = [dict(item, data=self.result)] if item["type"] == 1 else []
            if self.answer is not None:
                value = self.answer
            tls.body = AsyncMock(return_value=json.dumps(dict(
                Status=0, TC=False, Question=[item], Answer=value)).encode())
        tls.request = send
        tls.until = AsyncMock(return_value=b"HTTP/1.1 200 OK\r\n\r\n")
        return tls

    async def test_address_must_belong_to_queried_name_or_terminal_alias(self):
        host = "example.com"
        first = dict(name=host, type=5, data="edge.example.org")
        other = dict(name="other.example.com", type=1, data="8.8.8.8")
        target = dict(other, name=first["data"])
        for records in ([other], [first, other], [first, dict(other, name=host)],
                        [first, dict(first, data=other["name"]), target],
                        [first, dict(first, name=first["data"], data=host)],
                        [first, target, dict(first, name=other["name"])],
                        [dict(first, data="127.0.0.1")]):
            with self.subTest(records=records):
                self.answer = records
                with self.assertRaises(core.Denied):
                    await core._dns(self.s, host, "A")
                self.assertFalse(self.s.dns_idle)
                self.assertFalse(self.s.writers)

    async def test_out_of_order_cname_chain_and_empty_aaaa(self):
        first = dict(name="EXAMPLE.com.", type=5, data="edge.example.org.")
        second = dict(name="EDGE.example.org", type=5, data="cdn.example.org")
        final = dict(name="CDN.example.org.", type=1, data="8.8.8.8")
        self.answer = [final, second, first, dict(final, data="8.8.4.4"), first]
        self.assertEqual(await core._dns(self.s, "example.com", "A"), ["8.8.8.8", "8.8.4.4"])
        self.answer = [second, first]
        self.assertEqual(await core._dns(self.s, "example.com", "AAAA"), [])
        self.answer = [dict(first, data="edge.example.hk")]
        with self.assertRaises(core.PolicyDenied):
            await core._dns(self.s, "example.com", "AAAA")
        for ip in ("9.9.9.9", "1.2.3.4", "1.2.3.5", "1.2.3.6"):
            self.answer = [first, second, final, dict(final, data=ip)]
            with self.subTest(ip=ip), self.assertRaises(core.PolicyDenied):
                await core._dns(self.s, "example.com", "A")
        self.assertFalse(self.s.dns_idle)

    async def occupy_pair(self):
        await core._resolve(self.s, "warm.example.com")
        self.assertEqual(len(self.s.dns_idle), 2)
        release, occupied = asyncio.Event(), asyncio.Event()
        arrived = []
        for tls, _ in self.s.dns_idle.values():
            async def hold(data, send=tls.request):
                if b"name=busy.example.com&" in data:
                    arrived.append(1)
                    if len(arrived) == 2:
                        occupied.set()
                    await release.wait()
                await send(data)
            tls.request = hold
        busy = asyncio.create_task(core._resolve(self.s, "busy.example.com"))
        await asyncio.wait_for(occupied.wait(), 1)
        self.addCleanup(release.set)
        return busy, release

    async def test_short_burst_uses_returned_connections_not_previous_answers(self):
        busy, release = await self.occupy_pair()
        guest = asyncio.create_task(self.group.answer(question("example.org"), self.peer))
        await asyncio.sleep(.035)
        release.set()
        self.assertEqual(await busy, ["8.8.8.8"])
        self.assertEqual((await guest)[7], 1)
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertCountEqual([q["type"] for _, q in self.used if q["name"] == "example.org"], [1, 28])
        self.assertEqual(self.s.dns_reused, 4)
        self.assertFalse(self.s.pending_dns)

    async def test_transported_pair_avoids_a_cold_dial_on_a_longer_round_trip(self):
        # On the transported route both borrowed DoH streams returned in
        # ~400 ms. Starting over at 350 ms added a full relay handshake.
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        busy, release = await self.occupy_pair()
        handle = asyncio.get_running_loop().call_later(.43, release.set)
        self.addCleanup(handle.cancel)
        result = await self.group.answer(question("example.org"), self.peer)
        self.assertEqual(await busy, ["8.8.8.8"])
        self.assertEqual(result[7], 1)
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertCountEqual([q["type"] for _, q in self.used if q["name"] == "example.org"], [1, 28])

    async def test_transported_burst_reuses_both_streams_for_each_distinct_question(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        busy, release = await self.occupy_pair()
        hosts = ["one.example.com", "two.example.com", "three.example.com", "four.example.com"]
        guests = [asyncio.create_task(self.group.answer(question(host), self.peer)) for host in hosts]
        await asyncio.sleep(.025)
        release.set()
        await busy
        answers = await asyncio.gather(*guests)
        self.assertEqual([r[7] for r in answers], [1] * len(hosts))
        self.assertEqual(self.tunnel.await_count, 2)
        for host in hosts:
            self.assertCountEqual([q["type"] for _, q in self.used if q["name"] == host], [1, 28])
        self.assertEqual(len(self.s.dns_idle), 2)
        self.assertFalse(self.s.pending_dns)

    async def first_lease(self, delay=1.66, transported=True):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=transported))
        self.s.pulse_prepare = Mock(last_greeting=delay)
        self.s.guard_token = Mock()
        await core._resolve(self.s, "already.example.org")
        self.group.lease = 0
        self.group._prepare_web = Mock()
        self.group._lease_ack(time.monotonic())
        await asyncio.gather(*list(self.s.tasks))

    async def test_slow_transport_warms_only_the_first_lease_and_only_control_dns(self):
        await self.first_lease()
        self.assertEqual(len(self.s.dns_idle), 4)
        for _ in range(15):
            self.group._lease_ack(time.monotonic())
        await asyncio.sleep(0)
        self.assertEqual(self.tunnel.await_count, 4)
        self.assertCountEqual([(x["name"], x["type"]) for _, x in self.used[2:]],
                              [(core.RESOLVER_NAME, 1), (core.RESOLVER_NAME, 28)])
        self.assertFalse(self.group.leases)
        self.result = "1.2.3.5"
        denied = await self.group.answer(question(), self.peer)
        self.assertEqual((denied[3] & 15, denied[7]), (5, 0))
        self.assertFalse(self.group.leases)

    async def test_fast_path_does_not_prepare_extra_dns(self):
        await self.first_lease(.10)
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_external_route_does_not_prepare_extra_dns(self):
        await self.first_lease(transported=False)
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_first_lease_during_refresh_never_opens_another_pair(self):
        # One preflight connection expired. The watchdog starts replacing
        # it before DHCP confirms the address. Hold that one dial open.
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        self.s.pulse_prepare = Mock(last_greeting=2.3)
        self.s.guard_token = Mock()
        await core._dns(self.s, "already.example.org", "A")
        self.group.lease = 0
        self.group.counter = 1
        self.group._prepare_web = Mock()
        started, release = asyncio.Event(), asyncio.Event()

        async def delayed(*args):
            started.set()
            await release.wait()
            return await self.open(*args)

        self.tunnel.side_effect = delayed
        self.group._maintain_dns(time.monotonic())
        try:
            await asyncio.wait_for(started.wait(), 1)
            self.group._lease_ack(time.monotonic())
            await asyncio.sleep(0)
        finally:
            release.set()
            await asyncio.gather(*list(self.s.tasks))
        self.group._prepare_web.assert_called_once_with(1)
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(len(self.s.dns_idle), 2)
        self.assertEqual(self.group.dns_metrics["warmups"], 1)
        self.assertEqual((await self.group.answer(question(), self.peer))[7], 1)
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_first_lease_without_a_ready_pair_uses_only_regular_warmup(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        self.s.pulse_prepare = Mock(last_greeting=2.3)
        self.s.guard_token = Mock()
        self.group._prepare_web = Mock()
        self.group.lease = 0
        self.group._lease_ack(time.monotonic())
        await asyncio.gather(*list(self.s.tasks))
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(len(self.s.dns_idle), 2)
        self.assertEqual(self.group.dns_metrics["warmups"], 1)

    async def test_queued_lookup_takes_priority_over_optional_lease_warmup(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        self.s.pulse_prepare = Mock(last_greeting=2.3)
        self.s.guard_token = Mock()
        self.group._prepare_web = Mock()
        await core._resolve(self.s, "first.example.org")
        self.group.lease = 0
        pending = asyncio.create_task(core._resolve(self.s, "next.example.org"))
        await asyncio.sleep(0)
        self.assertTrue(self.s.pending_dns)
        self.assertEqual(len(self.s.dns_idle), 2)
        self.group._lease_ack(time.monotonic())
        self.assertEqual(await pending, [self.result])
        self.group._lease_ack(time.monotonic())
        await asyncio.gather(*list(self.s.tasks))
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(self.group.dns_metrics["warmups"], 0)

    async def test_extra_stream_can_never_dial_or_release_a_stale_answer(self):
        await self.first_lease()
        # Confine a failing borrower to idle-only service, as in an overflow slot.
        writer = next(reversed(self.s.dns_idle))
        tls, _ = self.s.dns_idle[writer]
        tls.until.side_effect = ConnectionResetError
        self.assertIsNone(await core._dns(self.s, "other.example.org", "A", idle_only=True))
        self.assertEqual(self.tunnel.await_count, 4)
        self.assertNotIn(writer, self.s.writers)
        self.assertFalse(self.group.leases)

    async def test_expired_burst_falls_back_to_normal_capacity_without_making_new_dials(self):
        await self.first_lease()
        self.group.web_until = time.monotonic() - 1
        async with self.group.dns_slots, self.group.dns_slots:
            pending = asyncio.create_task(core._resolve(self.s, "next.example.org"))
            await asyncio.sleep(.02)
            self.assertFalse(pending.done())
            self.assertEqual(len(self.s.dns_idle), 4)
        self.assertEqual(await pending, [self.result])
        self.assertEqual(self.tunnel.await_count, 4)

    async def test_borrowed_eof_after_lock_never_joins_a_new_dial(self):
        await self.first_lease()
        async def expire(*args):
            self.group.lease = time.monotonic() - .01
            raise ConnectionResetError
        for tls, _ in self.s.dns_idle.values():
            tls.until.side_effect = expire
        with self.assertRaises(ConnectionResetError):
            await core._dns(self.s, "other.example.org", "A", idle_only=True)
        self.assertEqual(self.tunnel.await_count, 4)
        self.assertFalse(self.group.leases)

    async def test_cancellation_while_warming_discards_both_streams(self):
        await core._resolve(self.s, "warm.example.org")
        blocked = asyncio.Event()
        async def wait(session, address, port):
            blocked.set()
            await asyncio.Event().wait()
        self.tunnel.side_effect = wait
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        self.s.pulse_prepare = Mock(last_greeting=1.7)
        self.s.guard_token = Mock()
        self.group.lease = 0
        self.group._prepare_web = Mock()
        self.group._lease_ack(time.monotonic())
        await asyncio.wait_for(blocked.wait(), 1)
        tasks = list(self.s.tasks)
        self.s.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.assertFalse(self.s.dns_idle or self.s.writers or self.s.tasks or self.group.leases)

    async def test_transported_dns_burst_can_use_four_already_clean_streams(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        self.group.web_until = time.monotonic() + 10
        self.s.pulse_prepare = Mock(last_greeting=1.65)
        await asyncio.gather(*(core._dns(self.s, "control.example.com", "A") for _ in range(4)))
        self.assertEqual(len(self.s.dns_idle), 4)
        release, full = asyncio.Event(), asyncio.Event()
        self.addCleanup(release.set)
        arrivals = []
        for tls, _ in self.s.dns_idle.values():
            async def hold(data, send=tls.request):
                arrivals.append(1)
                if len(arrivals) == 4:
                    full.set()
                await release.wait()
                await send(data)
            tls.request = hold
        pending = [asyncio.create_task(core._resolve(self.s, f"query{i}.example.org")) for i in range(5)]
        try:
            await asyncio.wait_for(full.wait(), .5)
            self.assertEqual(len(arrivals), 4)
            self.assertEqual(self.tunnel.await_count, 4)
        finally:
            release.set()
            await asyncio.gather(*pending)
        self.assertEqual(self.tunnel.await_count, 4)
        self.assertEqual(len(self.s.dns_idle), 4)
        self.assertEqual(len(arrivals), 10)

    async def test_transported_queue_rechecks_the_lease_before_starting_a_question(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        busy, release = await self.occupy_pair()
        guest = asyncio.create_task(self.group.answer(question("waiting.example.com"), self.peer))
        await asyncio.sleep(.025)
        self.group.lease = time.monotonic() - 1
        release.set()
        await busy
        self.assertIsNone(await guest)
        self.assertFalse(any(item["name"] == "waiting.example.com" for _, item in self.used))
        self.assertNotIn("waiting.example.com", self.group.leases)

    async def test_valid_region_denials_do_not_exhaust_transported_resolver_streams(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        await core._resolve(self.s, "warm.example.com")
        for blocked in ("1.2.3.4", "1.2.3.5", "1.2.3.6"):
            self.result = blocked
            response = await self.group.answer(question(), self.peer)
            self.assertEqual((response[3] & 15, response[7]), (5, 0))
            self.assertFalse(self.group.leases)
        self.result = "8.8.8.8"
        response = await self.group.answer(question(), self.peer)
        self.assertEqual(response[7], 1)
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(sum(item["name"] == "example.com" and item["type"] == 1
                             for _, item in self.used), 4)

    async def test_region_denial_preserves_the_other_inflight_transport_only_when_clean(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        await core._resolve(self.s, "warm.example.com")
        for tls, _ in self.s.dns_idle.values():
            async def send(data, request=tls.request):
                if b"type=AAAA " in data:
                    await asyncio.sleep(.04)
                await request(data)
            tls.request = send
        self.result = "1.2.3.4"
        # The sibling is already reading, not trying to borrow somebody else's
        # socket. A slower reply must not be cut off by the pool contention timer.
        with patch.object(core, "DNS_PAIR_WAIT", .005):
            response = await self.group.answer(question(), self.peer)
        self.assertEqual((response[3] & 15, response[7]), (5, 0))
        self.assertFalse(self.group.leases)
        self.assertEqual(len(self.s.dns_idle), 2)
        self.result = "8.8.8.8"
        self.assertEqual(await core._resolve(self.s, "another.example.com"), [self.result])
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_refused_pair_does_not_start_a_sibling_still_waiting_for_a_slot(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        self.result = "1.2.3.4"
        async with self.group.dns_slots:
            response = await self.group.answer(question(), self.peer)
        self.assertEqual((response[3] & 15, response[7]), (5, 0))
        self.assertFalse(self.group.leases)
        self.assertEqual(self.tunnel.await_count, 1)
        self.assertEqual([item["type"] for _, item in self.used], [1])

    async def test_stuck_body_after_refusal_is_cancelled_and_never_pooled(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        await core._resolve(self.s, "warm.example.com")
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def stuck_body(*args):
            started.set()
            try:
                await asyncio.Event().wait()
            finally:
                cancelled.set()

        for tls, _ in self.s.dns_idle.values():
            async def send(data, request=tls.request, conn=tls):
                await request(data)
                if b"type=AAAA " in data:
                    conn.body = stuck_body
                else:
                    await started.wait()
            tls.request = send
        self.result = "1.2.3.4"
        with patch.object(core, "DNS_REUSE_TIMEOUT", .1):
            response = await asyncio.wait_for(self.group.answer(question(), self.peer), .8)
        self.assertEqual((response[3] & 15, response[7]), (5, 0))
        self.assertTrue(cancelled.is_set())
        self.assertFalse(self.s.dns_borrowers or self.group.leases)
        self.assertEqual(len(self.s.dns_idle), 1)
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_late_dns_reset_after_refusal_never_opens_a_replacement(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        await core._resolve(self.s, "warm.example.com")
        for tls, _ in self.s.dns_idle.values():
            async def reset(data, request=tls.request):
                if b"type=AAAA " in data:
                    await asyncio.sleep(.04)
                    raise ConnectionResetError
                await request(data)
            tls.request = reset
        self.result = "1.2.3.4"
        response = await self.group.answer(question(), self.peer)
        self.assertEqual((response[3] & 15, response[7]), (5, 0))
        self.assertFalse(self.group.dns_metrics["reopens"] or self.group.leases)
        self.assertEqual(len(self.s.dns_idle), 1)
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_blocked_answer_cannot_mask_a_malformed_record_or_contaminated_stream(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        row = dict(name="example.com", type=1, data="1.2.3.4")
        for bad in (dict(row, name="other.example.com"), dict(row, type=28),
                    dict(row, data="127.0.0.1"), None):
            with self.subTest(record=bad):
                self.answer = [row, bad]
                with self.assertRaises(core.Denied):
                    await core._dns(self.s, "example.com", "A")
                self.assertFalse(self.s.dns_idle or self.s.writers)
        self.answer = [row]
        self.failure = lambda tls: tls.buf.extend(b"unexpected")
        with self.assertRaises(core.BlockedRegion):
            await core._dns(self.s, "example.com", "A")
        self.assertFalse(self.s.dns_idle or self.s.writers)

    async def test_cancelled_waiter_does_not_send_or_block_later_families(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        busy, release = await self.occupy_pair()
        gone = asyncio.create_task(self.group.answer(question("gone.example.com"), self.peer))
        kept = asyncio.create_task(self.group.answer(question("kept.example.com"), self.peer))
        await asyncio.sleep(.025)
        self.assertIn("gone.example.com", self.s.pending_dns)
        gone.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await gone
        self.result = "1.2.3.4"
        release.set()
        with self.assertRaises(core.PolicyDenied):
            await busy
        self.assertEqual((await asyncio.wait_for(kept, 1))[3] & 15, 5)
        self.assertFalse(any(item["name"] == "gone.example.com" for _, item in self.used))
        self.assertFalse(self.group.leases or self.s.pending_dns)

    async def test_transported_stop_clears_queued_queries_without_dialling(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        busy, _ = await self.occupy_pair()
        batch = [asyncio.create_task(self.group.answer(question(f"queued{i}.example.com"), self.peer))
                 for i in range(3)]
        await asyncio.sleep(.025)
        self.assertEqual(len(self.s.pending_dns), 4)
        self.s.cancel()
        results = await asyncio.gather(busy, *batch, return_exceptions=True)
        self.assertTrue(all(isinstance(r, asyncio.CancelledError) for r in results))
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertFalse(self.s.writers or self.s.pending_dns or self.group.leases)

    async def test_extra_wait_never_extends_the_dns_deadline(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        busy, release = await self.occupy_pair()
        deadline = asyncio.get_running_loop().time() + .045
        result = await self.group.answer(question("example.org"), self.peer, deadline=deadline)
        self.assertEqual(result[3] & 15, 2)
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertFalse(busy.done())
        self.assertNotIn("example.org", self.group.leases)
        release.set()
        await busy

    async def test_burst_wait_is_bounded_and_does_not_cancel_current_users(self):
        busy, release = await self.occupy_pair()
        with patch.object(core, "DNS_PAIR_WAIT", .025):
            result = await asyncio.wait_for(self.group.answer(question("example.org"), self.peer), .6)
        self.assertEqual(result[7], 1)
        self.assertFalse(busy.done())
        release.set()
        self.assertEqual(await busy, ["8.8.8.8"])
        self.assertEqual(self.tunnel.await_count, 4)
        self.assertFalse(self.s.pending_dns)

    async def test_stop_while_a_guest_waits_for_busy_pair_never_redials(self):
        busy, _ = await self.occupy_pair()
        guest = asyncio.create_task(self.group.answer(question("example.org"), self.peer))
        await asyncio.sleep(.025)
        self.s.cancel()
        results = await asyncio.gather(busy, guest, return_exceptions=True)
        self.assertTrue(all(isinstance(r, asyncio.CancelledError) for r in results))
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertFalse(self.s.pending_dns or self.s.writers or self.group.leases)

    async def test_returned_pair_checks_region_again_for_the_next_guest(self):
        busy, release = await self.occupy_pair()
        def refuse_second(tls):
            self.result = "1.2.3.4" if self.used[-1][1]["name"] == "example.org" else "8.8.8.8"
        self.failure = refuse_second
        guest = asyncio.create_task(self.group.answer(question("example.org"), self.peer))
        await asyncio.sleep(.025)
        release.set()
        await busy
        self.assertEqual((await guest)[3] & 15, 5)
        self.assertNotIn("example.org", self.group.leases)
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_half_closed_idle_stream_reconnects_once_via_same_tunnel(self):
        await core._dns(self.s, "example.com", "A")
        old, = self.s.dns_idle

        def reset(tls):
            if tls.writer is old:
                raise ConnectionResetError
        self.failure = reset
        self.result = "8.8.4.4"
        self.assertEqual(await core._dns(self.s, "example.org", "A"), [self.result])
        self.assertEqual(self.tunnel.await_count, 2)
        old.transport.abort.assert_called_once()
        self.assertNotIn(old, self.s.writers)
        self.assertEqual(len(self.s.dns_idle), 1)
        self.assertEqual(self.group.dns_metrics["reopens"], 1)

    async def test_failed_fresh_dial_is_not_replayed(self):
        await core._dns(self.s, "example.com", "A")

        def reset(tls):
            raise BrokenPipeError
        self.failure = reset
        with self.assertRaises(BrokenPipeError):
            await core._dns(self.s, "example.org", "A")
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertFalse(self.s.dns_idle)
        self.assertFalse(self.s.writers)

    async def test_transported_stale_query_borrows_a_returning_stream_once(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        await core._resolve(self.s, "warm.example.com")
        good, stale = self.s.dns_idle
        self.s.dns_idle[stale][0].until.side_effect = ConnectionResetError
        # The other family is still reading when the first stream breaks.
        async def late_head(*args):
            await asyncio.sleep(.015)
            return b"HTTP/1.1 200 OK\r\n\r\n"
        self.s.dns_idle[good][0].until.side_effect = late_head
        self.result = "8.8.4.4"
        self.assertEqual(await core._resolve(self.s, "next.example.org"), [self.result])
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual({item["type"] for w, item in self.used
                          if w is good and item["name"] == "next.example.org"}, {1, 28})
        self.assertEqual(self.group.dns_metrics["reopens"], 1)
        self.assertNotIn(stale, self.s.writers)
        self.assertFalse(self.s.dns_borrowers)

    async def test_transported_stale_query_cannot_retry_two_broken_streams(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        await core._resolve(self.s, "warm.example.com")
        for tls, _ in self.s.dns_idle.values():
            tls.until.side_effect = ConnectionResetError
        with self.assertRaises(ConnectionResetError):
            await core._dns(self.s, "example.org", "A")
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(self.group.dns_metrics["reopens"], 1)
        self.assertFalse(self.s.writers or self.s.dns_borrowers)

    async def test_transported_replacement_respects_revocation_while_waiting(self):
        self.s.config = replace(self.s.config, local_core=Mock(has_entry_transport=True))
        await core._resolve(self.s, "warm.example.com")
        good, stale = self.s.dns_idle
        self.s.dns_idle[stale][0].until.side_effect = ConnectionResetError
        async def revoke(*args):
            await asyncio.sleep(.015)
            self.gate.peer_gate.return_value = False
            return b"HTTP/1.1 200 OK\r\n\r\n"
        self.s.dns_idle[good][0].until.side_effect = revoke
        with self.assertRaises((ConnectionResetError, core.Denied)):
            await core._resolve(self.s, "example.org")
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(len(self.used), 4)
        self.assertFalse(self.s.dns_borrowers or self.s.pending_dns or self.group.leases)

    async def test_reuse_never_retries_denial_partial_response_tls_or_revocation(self):
        for case in ("policy", "cert", "partial", "locked", "expired"):
            with self.subTest(case=case):
                self.gate.peer_gate.return_value = True
                self.group.lease = time.monotonic() + 60
                self.failure = None
                await core._dns(self.s, "example.com", "A")
                count = self.tunnel.await_count

                def fail(tls):
                    if case == "policy":
                        raise core.PolicyDenied()
                    if case == "cert":
                        raise ssl.SSLCertVerificationError()
                    if case == "partial":
                        tls.buf.extend(b"HTTP/")
                    if case == "locked":
                        self.gate.peer_gate.return_value = False
                    if case == "expired":
                        self.group.lease = time.monotonic() - 1
                    raise ConnectionResetError

                self.failure = fail
                with self.assertRaises((core.Denied, OSError)):
                    await core._dns(self.s, "example.org", "A")
                self.assertEqual(count, self.tunnel.await_count)
                self.assertFalse(self.s.writers)
                self.assertFalse(self.s.dns_idle)

    async def test_recovered_transport_rechecks_region_and_never_grants_bad_ip(self):
        await core._resolve(self.s, "example.com")
        old = set(self.s.writers)
        self.result = "1.2.3.4"

        def fail(tls):
            if tls.writer in old:
                raise ConnectionResetError
        self.failure = fail
        response = await self.group.answer(question("example.org"), self.peer)
        self.assertEqual(response[3] & 15, 5)
        self.assertFalse(self.group.leases)

    async def test_idle_maintenance_runs_only_when_needed_and_has_no_guest_rights(self):
        group = self.group
        await core._resolve(self.s, "example.com")
        self.assertEqual(len(self.s.dns_idle), 2)
        now = asyncio.get_running_loop().time()
        group._maintain_dns(now)
        self.assertIsNone(group.priming)
        with patch.object(ingress, "REFRESH_MARGIN", 11.0):
            group._maintain_dns(now + 7)
            task = group.priming
            self.assertIsNotNone(task)
            group._maintain_dns(now + 7.1)
            self.assertIs(task, group.priming)
            await task
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(len(self.used), 4)
        self.assertEqual({r["name"] for _, r in self.used[-2:]}, {core.RESOLVER_NAME})
        self.assertFalse(group.leases)
        self.assertFalse(self.s.pending_dns)

    async def test_no_idle_work_or_revival_after_close(self):
        group = self.group
        group._maintain_dns(asyncio.get_running_loop().time())
        self.assertIsNotNone(group.priming)
        self.s.cancel()
        await asyncio.gather(group.priming, return_exceptions=True)
        group._maintain_dns(asyncio.get_running_loop().time() + 35)
        self.assertFalse(self.s.writers)
        self.assertFalse(self.s.pending_dns)
        self.assertFalse(self.s.tasks)
        self.assertFalse(group.leases)
        self.assertFalse(self.s.dns_idle)
        self.tunnel.assert_not_awaited()

    async def test_stalled_reuse_obeys_total_timeout_and_drops_writer(self):
        await core._dns(self.s, "example.com", "A")
        writer, = self.s.dns_idle
        stalled = asyncio.Event()
        async def silence(*args):
            stalled.set()
            await asyncio.Event().wait()
        idle, _ = self.s.dns_idle[writer]
        idle.until.side_effect = silence
        with patch.object(core, "DNS_REUSE_TIMEOUT", .01):
            self.assertEqual(await asyncio.wait_for(core._dns(self.s, "example.org", "A"), 1), ["8.8.8.8"])
        self.assertTrue(stalled.is_set())
        self.assertNotIn(writer, self.s.writers)
        self.assertEqual(self.tunnel.await_count, 2)
        idle, _ = next(iter(self.s.dns_idle.values()))
        idle.until.side_effect = silence
        with self.assertRaises(TimeoutError):
            await asyncio.wait_for(core._dns(self.s, "example.com", "A"), .025)
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertFalse(self.s.writers)

    async def test_expired_permission_while_opening_never_grants_a_name(self):
        await core._resolve(self.s, "example.com")
        old = set(self.s.writers)

        def stale(tls):
            if tls.writer in old:
                raise BrokenPipeError()
            self.group.lease = time.monotonic() - 1
        self.failure = stale
        self.assertIsNone(await self.group.answer(question("example.org"), self.peer))
        self.assertFalse(self.group.leases)

    async def test_refused_or_malformed_reply_is_not_a_transport_failure(self):
        for case in ("shape", "record", "refused", "body-reset", "truncated"):
            with self.subTest(case=case):
                self.failure = None
                await core._dns(self.s, "example.com", "A")
                count = self.tunnel.await_count
                tls, _ = next(iter(self.s.dns_idle.values()))
                tls.request = AsyncMock()
                if case == "refused":
                    tls.until.return_value = b"HTTP/1.1 403 Forbidden\r\n\r\n"
                elif case == "body-reset":
                    tls.body.side_effect = ConnectionResetError
                else:
                    value = dict(Status=0, TC=False, Question=[dict(name="example.com", type=1)])
                    if case == "shape":
                        value["Question"] = [None]
                    elif case == "record":
                        value["Answer"] = [{}]
                    elif case == "truncated":
                        value["TC"] = True
                    tls.body.return_value = json.dumps(value).encode("ascii")
                with self.assertRaises((core.Denied, ConnectionResetError)):
                    await core._dns(self.s, "example.com", "A")
                self.assertEqual(self.tunnel.await_count, count)
                self.assertFalse(self.s.writers)
        self.assertEqual(self.group.dns_metrics["reopens"], 0)

    async def test_no_refresh_when_processing_lookups_and_no_unbounded_retry(self):
        now = time.monotonic()
        self.s.pending_dns["other"] = None
        self.group._maintain_dns(now)
        self.s.pending_dns.clear()
        self.assertIsNone(self.group.priming)
        self.tunnel.side_effect = OSError("down")
        self.group._maintain_dns(now)
        await self.group.priming
        count = self.tunnel.await_count
        for offset in range(500):
            self.group._maintain_dns(now + .01 * offset)
        self.assertEqual(self.tunnel.await_count, count)
        self.assertEqual(self.group.dns_metrics["warmFailures"], 1)
        self.assertFalse(self.group.leases)
        self.assertFalse(self.s.writers)

    async def test_operational_diagnostics_separate_blocked_from_failed(self):
        denied = await self.group.answer(question("example.cn"), self.peer)
        self.assertEqual(denied[3] & 15, 5)
        self.tunnel.assert_not_awaited()
        self.assertIsNone(self.group.dns_metrics["lastMs"])
        self.assertEqual(self.group.dns_metrics["servfail"], 0)
        self.tunnel.side_effect = OSError("test")
        failed = await self.group.answer(question(), self.peer)
        self.assertEqual(failed[3] & 15, 2)
        self.assertFalse(self.group.leases)
        self.assertEqual(self.group.dns_metrics["servfail"], 1)
        self.tunnel.side_effect = self.open
        good = await self.group.answer(question(), self.peer)
        self.assertEqual(good[3] & 15, 0)
        self.assertGreaterEqual(self.group.dns_metrics["lastMs"], 0)
        self.assertEqual(self.group.dns_metrics["servfail"], 1)
        self.assertEqual(self.group.dns_metrics["answers"], 1)
        self.assertEqual(list(self.group.leases), ["example.com"])

    async def test_held_prime_never_delays_local_policy_or_malformed_questions(self):
        wait = asyncio.get_running_loop().create_future()
        self.group.priming = wait
        requests = [question("example." + suffix) for suffix in ("cn", "hk", "mo")]
        requests += [question("example.org", n) for n in (28, 64, 65, 16)]
        replies = await asyncio.wait_for(asyncio.gather(
            *(self.group.answer(req, self.peer) for req in requests + [b"bad"])), .4)
        self.assertEqual([x[3] & 15 for x in replies[:-1]], [5, 5, 5, 0, 0, 0, 5])
        self.assertIsNone(replies[-1])
        self.assertFalse(wait.done() or self.group.leases or self.group.dns_timeouts)
        self.tunnel.assert_not_awaited()

    def tcp_dns(self):
        stream = asyncio.StreamReader()
        req = question()
        stream.feed_data(len(req).to_bytes(2, "big") + req)
        stream.feed_eof()
        writer = Mock()
        writer.get_extra_info.side_effect = {"sockname": ("", 53), "peername": self.peer}.get
        writer.drain = AsyncMock()
        return stream, writer

    async def test_dns_tcp_deadline_preserves_room_for_servfail_and_drops_late_lease(self):
        stream, writer = self.tcp_dns()
        self.group.priming = asyncio.get_running_loop().create_future()
        async def hold(*args):
            await asyncio.Event().wait()
        self.tunnel.side_effect = hold
        with (patch.object(ingress.web, "TCP_BUDGET", .35),
              patch.object(ingress.web, "DNS_WRITE_MARGIN", .25)):
            await ingress.web.WebEngine._incoming(self.gate, self.s, stream, writer)
        writer.write.assert_called_once()
        self.assertEqual(writer.write.call_args.args[0][5] & 15, 2)
        self.assertEqual(self.group.dns_timeouts, 1)
        self.assertEqual(self.group.dns_metrics["servfail"], 1)
        self.assertFalse(self.group.leases or self.s.pending_dns or self.group.priming.done())
        self.assertEqual(self.tunnel.await_count, 2)

    async def test_expired_dns_does_not_dial_or_grant_even_if_resolver_ignores_timeout(self):
        now = asyncio.get_running_loop().time()
        response = await self.group.answer(question(), self.peer, deadline=now)
        self.assertEqual(response[3] & 15, 2)
        self.tunnel.assert_not_awaited()
        async def ignores_cancel(*args):
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                return ["8.8.8.8"]
        with patch.object(core, "_resolve", side_effect=ignores_cancel):
            response = await self.group.answer(question(), self.peer, deadline=now + .1)
        self.assertEqual(response[3] & 15, 2)
        self.assertEqual(self.group.dns_timeouts, 2)
        self.assertFalse(self.group.leases)

    async def test_tcp_framing_timeout_is_separate_from_dns_servfail(self):
        _, writer = self.tcp_dns()
        with patch.object(ingress.web, "TCP_BUDGET", .04), self.assertRaises(TimeoutError):
            await ingress.web.WebEngine._incoming(self.gate, self.s, asyncio.StreamReader(), writer)
        self.assertEqual(self.group.dns_timeouts, 1)
        self.assertEqual(self.group.dns_metrics["servfail"], 0)
        writer.write.assert_not_called()
        self.tunnel.assert_not_awaited()
        self.assertFalse(self.group.leases)

    async def test_timer_is_not_a_second_lease_or_reconnect(self):
        self.group.lease = 0
        self.group.counter = 1
        self.group._maintain_dns(time.monotonic())
        await self.group.priming
        self.assertFalse(self.group.lease)
        self.assertFalse(self.group.leases)
        self.assertIsNone(await self.group.answer(question(), self.peer))
        self.assertFalse(self.group.leases)
        self.group.lease = time.monotonic() - .02
        self.group.watchdog()
        self.gate._lost_proxy.assert_called_once_with(self.s, "switch", "lease")
        self.assertIn("续租", ui.explain("switch.lease"))
        self.assertIn("网卡组件", ui.explain("switch.adapter"))
        self.assertIn("90 秒", ui.explain("switch.address"))

    async def test_renewal_preserves_healthy_pair_without_more_control_queries(self):
        self.group.lease = 0
        self.group._lease_ack(time.monotonic())
        await self.group.priming
        for n in range(500):
            self.group._lease_ack(time.monotonic())
        await asyncio.sleep(0)
        self.assertFalse(self.s.tasks)
        self.assertEqual(self.tunnel.await_count, 2)
        self.assertEqual(len(self.used), 2)
        self.assertFalse(self.group.leases)

    async def test_cancel_during_inflight_preparation_cannot_populate_a_new_session(self):
        started = asyncio.Event()
        async def hold(*_):
            started.set()
            await asyncio.Event().wait()
        self.tunnel.side_effect = hold
        self.group._maintain_dns(time.monotonic())
        await asyncio.wait_for(started.wait(), 1)
        self.s.cancel()
        self.gate._session = strict_session()
        await asyncio.gather(self.group.priming, return_exceptions=True)
        await asyncio.sleep(0)
        self.assertFalse(self.s.pending_dns or self.s.tasks or self.s.writers or self.s.dns_idle)
        self.assertFalse(self.group.leases)
        self.assertFalse(self.gate._session.pending_dns or self.gate._session.writers)
        self.assertFalse(self.s.dns_reopen)
        self.assertIsNone(await self.group.answer(question(), self.peer))

    async def test_reconnect_is_opt_in_for_a_live_switch_only(self):
        await core._dns(self.s, "example.com", "A")
        self.s.dns_reopen = None
        def close(_):
            raise ConnectionResetError
        self.failure = close
        with self.assertRaises(ConnectionResetError):
            await core._dns(self.s, "example.org", "A")
        self.assertEqual(self.tunnel.await_count, 1)
        self.assertFalse(self.s.writers or self.s.dns_idle)

    async def test_eof_without_first_header_bytes_recovers_only_once(self):
        for error in (core._ResponseEnded("closed"), ssl.SSLEOFError()):
            with self.subTest(error=type(error).__name__):
                await core._dns(self.s, "example.com", "A")
                tls, _ = next(iter(self.s.dns_idle.values()))
                tls.until.side_effect = error
                count = self.tunnel.await_count
                self.assertEqual(await core._dns(self.s, "example.org", "A"), [self.result])
                self.assertEqual(self.tunnel.await_count, count + 1)
                self.assertNotIn(tls.writer, self.s.writers)


class RecoveryStatus(unittest.TestCase):
    def make_gate(self):
        from types import SimpleNamespace
        target = SimpleNamespace(device="vmnet19", number=19, guest="192.168.30.20", service="192.168.30.1")
        config = dict(fixture(), secondHop=dict(scheme="socks5", host="8.8.4.4", port=1080))
        self.engine = self.enterContext(patch.object(gateway, "SwitchEngine")).return_value
        self.engine.cable_pending = True
        gate = gateway.Gateway(target, config, None, "")
        gate.active = True
        gate.host_until = gate.vm_until = gate.pulse_until = time.monotonic() + 5
        self.addCleanup(gate.close)
        return gate

    def exercise_pacing(self, scheme, duration):
        gate = self.make_gate()
        gate.config = {"secondHop": {"scheme": scheme}}
        self.engine.cable_pending = False
        start = time.monotonic()
        now = start
        calls = []

        def sleep(seconds):
            nonlocal now
            self.assertGreaterEqual(seconds, 0)
            now += seconds
            return gate.stopped.is_set()

        def beat(_token, due):
            nonlocal now
            calls.append((now - start, due - start))
            if len(calls) == 1:
                now += duration
            else:
                gate.stop()
            return now

        self.engine.heartbeat.side_effect = beat
        with (patch.object(gateway, "time") as clock, patch.object(gate.stopped, "wait", sleep)):
            clock.monotonic.side_effect = lambda: now
            gate._pulses(start)
        return calls, gate

    def test_delivery_delay_must_not_extend_exit_permission(self):
        gate = self.make_gate()
        gate.config = {"secondHop": {"scheme": "socks5"}}
        gate.engine.cable_pending = True
        gate.pulse_until = 105
        samples = iter([100, 100, 101.70, 101.70])
        self.engine.heartbeat.return_value = 101.25
        with (patch.object(gateway, "time") as clock,
              patch.object(gate.stopped, "wait", side_effect=[False, True])):
            clock.monotonic.side_effect = lambda: next(samples)
            gate._pulses(100)
        self.assertEqual(gate.probes, 1)
        self.assertEqual(gate.pulse_until, 101.25 + gateway.link_guard.HEARTBEAT_LEASE)

    def test_slow_check_prepares_next_socks_stream_before_first_hop_expires(self):
        # The actual slow check took 4.466 s. Only 34 ms remained to start
        # the next first-hop CONNECT before hitting the original 4.5 s limit.
        for duration in (4.466, 4.12, 2.95, 2.9, 2.72, 1.1):
            with self.subTest(duration=duration):
                calls, gate = self.exercise_pacing("socks5", duration)
                self.assertEqual(len(calls), 2)
                elapsed = calls[1][0] - calls[0][0]
                self.assertLess(elapsed, gateway.link_guard.HOP_SILENCE)
                self.assertGreaterEqual(elapsed + 1e-6, duration)
                self.assertLessEqual(elapsed, duration + .250001)
                if duration <= 2.9:
                    self.assertLess(elapsed + pulse.GREETING_WAIT + pulse.MIN_FIRST_MARGIN,
                                    gateway.link_guard.HOP_SILENCE)
                else:
                    self.assertAlmostEqual(elapsed, duration)
                self.assertAlmostEqual(calls[1][1] - calls[1][0], 1.75)
                self.assertLessEqual(calls[1][1] - calls[0][0], duration + 2.000001)
                self.assertEqual(gate.probes, 1)

    def test_pacing_preserves_non_socks_due_and_refuses_late_success(self):
        calls, _ = self.exercise_pacing("http", 1.9)
        self.assertAlmostEqual(calls[1][0], calls[1][1])
        calls, gate = self.exercise_pacing("socks5", 4.51)
        self.assertEqual(len(calls), 1)
        self.assertEqual(gate.reason, "exit.expired")
        self.assertEqual(gate.probes, 0)

    def test_kernel_exit_racing_an_interrupted_heartbeat_is_identified(self):
        for alive, code, expected in (
            (False, "network", "kernel"), (True, "network", "exit.heartbeat.network"),
            (False, "auth", "exit.heartbeat.auth"), (False, "tls", "exit.heartbeat.tls"),
            (False, "timeout", "exit.heartbeat.timeout"),
        ):
            with self.subTest(code=code, alive=alive):
                gate = self.make_gate()
                gate.kernel = Mock()
                gate.kernel.alive.return_value = alive
                self.engine.heartbeat.side_effect = core.HeartbeatError(code, "exit")
                gate._pulses(time.monotonic())
                self.assertEqual(gate.reason, expected)
                self.assertTrue(gate.stopped.is_set())
                self.assertFalse(gate.allowed())
                gate.stop("manual")
                self.assertEqual(gate.reason, expected)
                gate.kernel.close.assert_called_once_with()

    def test_prepared_connection_loss_uses_the_same_exit_evidence(self):
        gate = self.make_gate()
        gate.kernel = Mock()
        gate.kernel.alive.return_value = False
        self.engine.link_failure("secondHop", "network")
        self.assertEqual(gate.reason, "kernel")
        self.assertFalse(gate.allowed())

    def test_bare_hop_loss_retains_specific_reason_or_recognizes_dead_kernel(self):
        for stage in ("firstHop", "secondHop"):
            for alive in (True, False):
                with self.subTest(stage=stage, alive=alive):
                    gate = self.make_gate()
                    gate.kernel = Mock()
                    gate.kernel.alive.return_value = alive
                    self.engine.link_failure(stage)
                    self.assertTrue(gate.stopped.is_set())
                    self.assertFalse(gate.allowed())
                    self.assertEqual(gate.reason, stage if alive else "kernel")
                    gate.kernel.close.assert_called_once_with()

    def test_explicit_auth_and_tls_failures_take_precedence_over_dead_kernel(self):
        for detail in ("auth", "tls", "timeout", "changed"):
            with self.subTest(detail=detail):
                gate = self.make_gate()
                gate.kernel = Mock()
                gate.kernel.alive.return_value = False
                self.engine.link_failure("secondHop", detail)
                self.assertEqual(gate.reason, "secondHop." + detail)
                self.assertTrue(gate.stopped.is_set())
                self.assertFalse(gate.allowed())

    def test_exit_diagnosis_only_after_cutoff_and_before_own_close(self):
        gate = self.make_gate()
        gate.kernel = Mock()

        def probe(*, exit_wait):
            self.assertTrue(gate.stopped.is_set())
            self.assertFalse(gate.allowed())
            self.engine.stop.assert_called_once_with()
            gate.kernel.close.assert_not_called()
            self.assertGreater(exit_wait, 0)
            self.assertLessEqual(exit_wait, .05)
            return False

        gate.kernel.alive.side_effect = probe
        gate.stop("secondHop")
        self.assertEqual(gate.reason, "kernel")
        gate.kernel.close.assert_called_once_with()

    def test_concurrent_locked_notification_sees_confirmed_reason(self):
        gate = self.make_gate()
        gate.kernel = Mock()
        reader_arrived = threading.Event()
        original_wait = gate._reason_ready.wait

        def read_when_ready(timeout):
            reader_arrived.set()
            return original_wait(timeout)

        gate.kernel.alive.side_effect = lambda **kwargs: not reader_arrived.wait(1)
        with patch.object(gate._reason_ready, "wait", read_when_ready):
            worker = threading.Thread(target=gate.stop, args=("firstHop", "network"))
            worker.start()
            try:
                self.assertTrue(gate.stopped.wait(1))
                self.assertFalse(gate.allowed())
                self.assertEqual(gate.reason, "kernel")
            finally:
                worker.join(2)
        self.assertFalse(worker.is_alive())

    def test_process_query_error_does_not_delay_revocation(self):
        gate = self.make_gate()
        gate.kernel = Mock()
        gate.kernel.alive.side_effect = OSError("query failed")
        gate.stop("firstHop", "network")
        self.assertTrue(gate.stopped.is_set())
        self.assertEqual(gate.reason, "firstHop.network")
        self.assertFalse(gate.allowed())
        self.engine.stop.assert_called_once_with()
        gate.kernel.close.assert_called_once_with()

    def test_terminal_heartbeat_reports_public_reason_without_reopening(self):
        for stage, code, wording in (("secondHop", "timeout", "超时"), ("exit", "changed", "IP"),
                                    ("firstHop", "auth", "认证"), ("exit", "tls", "TLS")):
            with self.subTest(stage=stage, code=code):
                gate = self.make_gate()
                self.engine.heartbeat.side_effect = core.HeartbeatError(code, stage)
                gate._pulses(time.monotonic())
                self.assertTrue(gate.stopped.is_set())
                self.assertFalse(gate.allowed())
                self.assertEqual(gate.probes, 0)
                self.engine.heartbeat.assert_called_once()
                self.assertIn(wording, ui.explain(gate.reason))
                self.assertNotIn("sensitive", ui.explain(stage + ".heartbeat.sensitive"))
                self.assertNotIn("sensitive", ui.explain("sensitive.heartbeat.timeout"))

    def test_lost_health_snapshot_never_claims_an_online_gateway(self):
        gate = self.make_gate()
        self.engine.cable_pending = False
        self.engine.status.return_value = dict(running=True, active=0, dhcp=True, exitCountry="US")
        self.engine.dns_health.return_value = {}
        self.assertFalse(gate.status()["open"])
        self.engine.dns_health.return_value = dict(warmups=2, warmFailures=0, reopens=0, servfail=0, lastMs=311)
        state = gate.status()
        self.assertTrue(state["open"])
        self.assertEqual(state["dnsHealth"]["lastMs"], 311)
        gate.stop()
        self.assertFalse(gate.status()["open"])


if __name__ == "__main__":
    unittest.main()
