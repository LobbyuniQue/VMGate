"""Entry evidence is bounded, private and never grants admission."""
import asyncio
import io
import ipaddress
import socket
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from test_rc4_chain import managed
from test_strict_core import output_stream
import core
import link_guard
import mihomo
import node_service


class EntryEvidence(unittest.TestCase):
    def test_windows_state_matches_only_the_exact_worker_peer(self):
        addr = ipaddress.ip_address("192.0.2.10")
        def row(state=5, ip=addr, port=8443, pid=812):
            return struct.pack("<I4sI4sII", state, b"\0"*4, 0, ip.packed, socket.htons(port), pid)
        def signal(*rows):
            table = struct.pack("<I", len(rows)) + b"".join(rows)
            with patch.object(link_guard, "_iphlp"), patch.object(link_guard, "_buffer", return_value=table):
                return link_guard.entry_tcp_state(812, addr, 8443)
        self.assertIsNone(signal(row(pid=813), row(ip=ipaddress.ip_address("192.0.2.11")),
                                 row(port=8444), row(2), row(8)))
        self.assertEqual(signal(row(3)), "tcpPending")
        self.assertEqual(signal(row(3), row()), "tcpConnected")
        self.assertIsNone(signal(b"short"))

    def test_warning_scope_and_established_beats_assumed_dial_timeout(self):
        session, kernel = managed()
        kernel._first_start = 100_000_000
        kernel._entry_tcp_at = 125_000_000
        kernel._drain_warnings(io.BytesIO(b"dial VMGATE hidden error: dial tcp private: i/o timeout\n"))
        exc = core.ProbeError("hidden", "secondHop", {"relayGreeting": 80}, failure_code="timeout")
        result = core.probe_diagnostics(session, exc)
        self.assertEqual(result["entrySignal"], "tcpConnected")
        self.assertEqual(result["timingsMs"]["entryTcp"], 25)
        self.assertNotIn("private", repr(result))
        self.assertNotIn("hidden", repr(vars(kernel)))
        kernel._entry_tcp_at = None
        self.assertEqual(core.probe_diagnostics(session, exc)["entrySignal"], "dialTimeout")
        kernel.transport = "quic"
        self.assertEqual(core.probe_diagnostics(session, exc)["entrySignal"], "quicTimeout")
        self.assertNotIn("entryTcp", core.probe_diagnostics(session, exc)["timingsMs"])

    def test_earlier_dial_warning_must_not_blame_an_already_reached_entry(self):
        session, kernel = managed()
        kernel._issue = "入口节点超时"
        kernel._first_start, kernel._ready_at = 1_000, 1_500
        exc = core.ProbeError("redacted", "secondHop", {"relayGreeting": 150}, failure_code="timeout")
        result = core.probe_diagnostics(session, exc)
        self.assertEqual(result["failedStage"], "secondHop")
        self.assertEqual(result["entrySignal"], "adapterReady")
        self.assertNotIn("第一跳", node_service.probe_reason(exc, result))
        kernel._issue = mihomo.CERTIFICATE_REJECTED
        self.assertEqual(core.probe_diagnostics(session, exc)["failureCode"], "certificate")

    def test_unknown_symbols_never_leave_diagnostics(self):
        kernel = SimpleNamespace(entry_signal=lambda: "private", first_timings=lambda: {"entryTcp": -7})
        diag = core.probe_diagnostics(SimpleNamespace(config=SimpleNamespace(local_core=kernel)),
                                      core.ProbeError("hidden", "firstHop", {}, failure_code="kernel"))
        self.assertNotIn("entrySignal", diag)
        self.assertNotIn("entryTcp", diag["timingsMs"])


class BoundedObservation(unittest.IsolatedAsyncioTestCase):
    async def test_cancellation_during_observer_shutdown_releases_the_completed_tunnel(self):
        session, kernel = managed()
        observed, cleaning = asyncio.Event(), asyncio.Event()
        writer = output_stream()

        async def watch():
            try:
                observed.set()
                await asyncio.Event().wait()
            finally:
                cleaning.set()
                await asyncio.Event().wait()

        async def connected(*_):
            await observed.wait()
            return object(), session.keep(writer)

        kernel.observe_transport = watch
        with patch.object(core, "_tunnel", side_effect=connected):
            verify = asyncio.create_task(core._verify_exit(session, asyncio.Event()))
            await asyncio.wait_for(cleaning.wait(), 1)
            verify.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(verify, 1)
            self.assertNotIn(writer, session.writers)

    async def test_only_first_tcp_tunnel_and_no_extra_dial(self):
        session, kernel = managed()
        kernel._first_start = 1
        kernel.proc = SimpleNamespace(pid=812)
        kernel._entry_peer = (ipaddress.ip_address("192.0.2.5"), 8080)
        with (patch.object(asyncio, "open_connection", new_callable=AsyncMock) as dial,
              patch.object(link_guard, "entry_tcp_state", side_effect=["tcpPending", "tcpConnected"]) as check,
              patch.object(asyncio, "sleep", new_callable=AsyncMock)):
            await kernel.observe_transport()
            self.assertEqual(kernel.entry_signal(), "tcpConnected")
            self.assertEqual(check.call_count, 2)
            kernel.transport = "quic"
            await kernel.observe_transport()
            self.assertEqual(check.call_count, 2)
            dial.assert_not_called()

    async def test_observer_cannot_extend_timeout_or_change_an_admission_decision(self):
        session, kernel = managed()
        observed = asyncio.Event()
        done = asyncio.Event()
        async def watch():
            try:
                observed.set()
                await asyncio.Event().wait()
            finally:
                done.set()
        kernel.observe_transport = watch
        async def die(*_):
            await asyncio.wait_for(observed.wait(), .25)
            raise core.PolicyDenied("blocked")
        with patch.object(core, "_tunnel", side_effect=die):
            with self.assertRaises(core.PolicyDenied):
                await core._verify_exit(session, asyncio.Event())
        self.assertTrue(done.is_set())


if __name__ == "__main__":
    unittest.main()
