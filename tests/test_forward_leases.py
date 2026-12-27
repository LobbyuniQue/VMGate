"""Data must stop at lease expiry, even when the watchdog has not run yet."""
import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from test_strict_core import core, output_stream, strict_session
from experimental.agentless.ingress import SwitchEngine


class ForwardLeaseTests(unittest.IsolatedAsyncioTestCase):
    async def exchange(self, *, stage, kind="POST", agentless=False):
        session = strict_session()
        engine_type = SwitchEngine if agentless else core.Engine
        engine = engine_type.__new__(engine_type)
        engine._emit = Mock()
        engine._session = session
        live = True
        engine.admit_gate = lambda: True if agentless else live
        peer = (session.config.guest, 51200)
        session.server = SimpleNamespace(valid=lambda src: src == peer and live,
                                         port=lambda name: 80)
        client, upstream = output_stream(), output_stream()
        client.get_extra_info.return_value = peer
        engine._http_errors = lambda *_: False
        remote, reader = asyncio.StreamReader(), asyncio.StreamReader()
        reader.feed_data(b"private upload")
        reader.feed_eof()
        remote.feed_data(b"private download")
        remote.feed_eof()
        engine._incoming = AsyncMock(return_value=(kind, "example.com", 443, b"initial", 14))

        def revoke(at):
            nonlocal live
            if stage == at:
                live = False

        async def resolve(*_):
            revoke("dns")
            return ["8.8.8.8"]

        async def tunnel(*_):
            revoke("connect")
            return remote, session.keep(upstream)

        async def drain():
            revoke("write")

        upstream.drain.side_effect = drain
        engine._web_tunnel = AsyncMock(side_effect=tunnel)
        with patch.object(core, "_resolve", side_effect=resolve):
            await asyncio.wait_for(engine._client(session, reader, client), 1)
        if stage == "dns":
            engine._web_tunnel.assert_not_awaited()
        if stage in ("connect", "dns"):
            upstream.write.assert_not_called()
        elif stage == "write":
            upstream.write.assert_called_once_with(b"initial")
        else:
            self.assertEqual(upstream.write.call_args_list[-1].args, (b"private upload",))
            client.write.assert_called_once_with(b"private download")
        if stage:
            client.write.assert_not_called()
            self.assertFalse(any(x.args[0] == "allow" for x in engine._emit.call_args_list))
        self.assertFalse(session.writers)

    async def test_expiry_between_setup_steps(self):
        for stage in ("dns", "connect", "write", None):
            with self.subTest(stage=stage):
                await self.exchange(stage=stage)

    async def test_agentless_expired_dhcp_invalidates_queued_stream_even_with_live_heartbeat(self):
        for stage in ("connect", "write"):
            with self.subTest(stage=stage):
                await self.exchange(stage=stage, kind="TLS_STREAM", agentless=True)

    async def test_stop_while_reader_wakes_must_drop_the_queued_chunk(self):
        for direction in ("uploaded", "downloaded"):
            with self.subTest(direction=direction):
                active = True
                async def read(_):
                    nonlocal active
                    active = False
                    return b"late"
                writer = output_stream()
                with self.assertRaises(core.Denied):
                    await core._copy(SimpleNamespace(read=read), writer, 4, direction=direction, permitted=lambda: active)
                writer.write.assert_not_called()

    async def test_live_relay_cannot_forward_buffered_chunks_after_revocation(self):
        for upload in (True, False):
            incoming, outgoing = asyncio.StreamReader(), asyncio.StreamReader()
            client, upstream = output_stream(), output_stream()
            active = True
            task = asyncio.create_task(core._relay(incoming, client, outgoing, upstream, permitted=lambda: active))
            src, dst = (incoming, upstream) if upload else (outgoing, client)
            src.feed_data(b"before")
            async with asyncio.timeout(1):
                while not dst.write.called:
                    await asyncio.sleep(0)
            active = False
            src.feed_data(b"after")
            with self.assertRaises(core.Denied):
                await asyncio.wait_for(task, 1)
            dst.write.assert_called_once_with(b"before")


if __name__ == "__main__":
    unittest.main()
