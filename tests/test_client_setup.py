"""Exercise stalled initial writes using only in-memory peers."""
import asyncio
import dataclasses
import unittest
from unittest import mock

from test_core import hello
from test_strict_core import core, output_stream, strict_session


class ClientSetupTests(unittest.IsolatedAsyncioTestCase):
    async def stalled_setup(self, *, ack=False, regional=True, http=False, lock=False):
        session = strict_session()
        session.config = dataclasses.replace(session.config, regional=regional)
        engine = core.Engine.__new__(core.Engine)
        engine._emit = mock.Mock()
        reader = asyncio.StreamReader()
        reader.feed_data(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n" if http
                         else b"CONNECT example.com:443 HTTP/1.1\r\n\r\n" + hello("example.com"))
        client, upstream = output_stream(), output_stream()
        blocked = asyncio.Event()

        async def stall():
            blocked.set()
            await asyncio.Future()

        async def connect(s, addr, port):
            return asyncio.StreamReader(), s.keep(upstream)

        (client if ack else upstream).drain.side_effect = stall
        with mock.patch.object(core, "_resolve", return_value=["8.8.8.8"]), \
             mock.patch.object(core, "_tunnel", side_effect=connect) as tunnel, \
             mock.patch.object(core, "SETUP_TIMEOUT", 18 if lock else 0.1):
            task = asyncio.create_task(engine._client(session, reader, client))
            session.tasks.add(task)
            try:
                await asyncio.wait_for(blocked.wait(), 1)
                if lock:
                    session.cancel()
                done, _ = await asyncio.wait([task], timeout=0.6)
                self.assertIn(task, done, "Initial write outlived setup deadline or manual lock")
                if lock:
                    self.assertTrue(task.cancelled())
                    engine._emit.assert_not_called()
                else:
                    task.result()
                    engine._emit.assert_called_once()
                    self.assertEqual(engine._emit.call_args.args[0], "error")
                    self.assertEqual(engine._emit.call_args.kwargs["stage"], "request" if ack else "transfer")
                    self.assertIn("超时", engine._emit.call_args.args[1])
                if ack and regional:
                    tunnel.assert_not_awaited()
                else:
                    upstream.transport.abort.assert_called()
                self.assertFalse(session.writers)
                # Never append a 403 after a 200 has already been queued.
                client.write.assert_called_once()
                self.assertTrue(client.write.call_args.args[0].startswith(
                    b"HTTP/1.1 403" if http else b"HTTP/1.1 200"))
            finally:
                session.cancel()
                await asyncio.gather(task, return_exceptions=True)

    async def test_connect_ack_deadline_before_and_after_opening_upstream(self):
        for regional in (True, False):
            with self.subTest(regional=regional):
                await self.stalled_setup(ack=True, regional=regional)

    async def test_first_tls_and_http_writes_are_bounded(self):
        for http in (True, False):
            with self.subTest(http=http):
                await self.stalled_setup(http=http)

    async def test_manual_lock_interrupts_first_write(self):
        await self.stalled_setup(lock=True)
