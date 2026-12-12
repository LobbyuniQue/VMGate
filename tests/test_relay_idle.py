"""Offline tunnel tests. Both TCP peers are on loopback."""
import asyncio
import contextlib
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
from test_core import hello
from test_strict_core import output_stream, strict_session


class RelayTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        timeout = mock.patch.object(core, "IDLE_TIMEOUT", 0.3)
        timeout.start()
        self.addCleanup(timeout.stop)

    async def pair(self):
        accepted = asyncio.get_running_loop().create_future()
        server = await asyncio.start_server(
            lambda r, w: accepted.set_result((r, w)), "127.0.0.1", 0)
        self.addAsyncCleanup(server.wait_closed)
        try:
            edge = await asyncio.open_connection("127.0.0.1", server.sockets[0].getsockname()[1])
            self.addAsyncCleanup(self.close_writer, edge[1])
            gateway = await asyncio.wait_for(accepted, 2)
            self.addAsyncCleanup(self.close_writer, gateway[1])
            return edge, gateway
        finally:
            server.close()

    async def close_writer(self, writer):
        writer.close()
        with contextlib.suppress(ConnectionError):
            await writer.wait_closed()

    async def tunnel(self):
        client, local = await self.pair()
        remote, upstream = await self.pair()
        session = core.Session(None)
        session.keep(local[1])
        session.keep(upstream[1])
        task = asyncio.create_task(core._relay(*local, *upstream))
        session.tasks.add(task)

        async def cleanup():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

        self.addAsyncCleanup(cleanup)
        return client, remote, task, session

    async def test_one_way_traffic_keeps_both_directions_open(self):
        client, remote, task, _ = await self.tunnel()
        for source, target in ((remote, client), (client, remote)):
            for n in range(9):
                await asyncio.sleep(core.IDLE_TIMEOUT / 6)
                self.assertFalse(task.done())
                payload = bytes([n]) * 1024
                source[1].write(payload)
                await source[1].drain()
                self.assertEqual(await asyncio.wait_for(target[0].readexactly(len(payload)), 2), payload)
        # Time since the last transfer counts, even on a long-lived tunnel.
        with self.assertRaises(core._TunnelIdle):
            await asyncio.wait_for(task, 2)

    async def test_client_half_close_still_allows_response(self):
        client, remote, task, _ = await self.tunnel()
        client[1].write_eof()
        self.assertEqual(await asyncio.wait_for(remote[0].read(), 2), b"")
        remote[1].write(b"late response")
        remote[1].write_eof()
        self.assertEqual(await asyncio.wait_for(client[0].readexactly(13), 2), b"late response")
        await asyncio.wait_for(task, 2)

    async def test_manual_lock_cancels_readers_without_waiting_for_idle(self):
        with mock.patch.object(core, "IDLE_TIMEOUT", 120):
            client, remote, task, session = await self.tunnel()
            client[1].write(b"x")
            self.assertEqual(await asyncio.wait_for(remote[0].readexactly(1), 2), b"x")
            session.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(task, 1)
            self.assertFalse(session.writers)
            for reader, _ in (client, remote):
                with contextlib.suppress(ConnectionError):
                    self.assertEqual(await asyncio.wait_for(reader.read(1), 1), b"")

    async def test_busy_download_cannot_extend_stalled_upload_write(self):
        client, remote = asyncio.StreamReader(), asyncio.StreamReader()
        outgoing, incoming = output_stream(), output_stream()
        outgoing.drain.side_effect = asyncio.Event().wait
        client.feed_data(b"stalled")
        task = asyncio.create_task(core._relay(client, incoming, remote, outgoing))
        try:
            for _ in range(20):
                remote.feed_data(b"active")
                done, _ = await asyncio.wait([task], timeout=core.IDLE_TIMEOUT / 6)
                if done:
                    break
            self.assertTrue(task.done())
            self.assertGreater(incoming.write.call_count, 1)
            with self.assertRaises(asyncio.TimeoutError):
                task.result()
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def test_idle_after_connect_is_informational(self):
        engine = core.Engine.__new__(core.Engine)
        engine._emit = mock.Mock()
        client = asyncio.StreamReader()
        client.feed_data(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n" + hello("example.com"))
        with mock.patch.object(core, "_resolve", return_value=["8.8.8.8"]), \
             mock.patch.object(core, "_tunnel", return_value=(asyncio.StreamReader(), output_stream())):
            await asyncio.wait_for(engine._client(strict_session(), client, output_stream()), 2)
        events = engine._emit.call_args_list
        self.assertEqual([call.args[0] for call in events], ["allow", "idle"])
        self.assertIn("空闲", events[-1].args[1])
        self.assertEqual(events[-1].kwargs["host"], "example.com")

    async def test_plain_http_keeps_read_timeout_and_length_checks(self):
        reader, writer = asyncio.StreamReader(), output_stream()
        with self.assertRaises(asyncio.TimeoutError):
            await core._copy(reader, writer)
        reader.feed_data(b"abc")
        reader.feed_eof()
        await core._copy(reader, writer, 2)
        writer.write.assert_called_once_with(b"ab")
        with self.assertRaisesRegex(core.Denied, "请求正文不完整"):
            await core._copy(reader, writer, 2)


if __name__ == "__main__":
    unittest.main()
