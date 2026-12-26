"""In-memory guest for smoke_subscription_chain.py --guest. Never opens a VMnet."""
import asyncio
import ipaddress
from pathlib import Path
import ssl
import struct
import time
from unittest.mock import patch

import core
from experimental.agentless import binding, gateway, ingress
from experimental.agentless._adapter_build import DIGEST


class Adapter:
    """Act as the child side of the real pipe protocol on the engine loop."""
    returncode = None
    pid = 0

    def __init__(self):
        self.stdin = self.transport = self
        self.stdout = asyncio.StreamReader()
        self.replies = asyncio.Queue()
        self.tls = asyncio.StreamReader()

    def send(self, op, number, body=b""):
        if self.returncode is not None:
            raise ConnectionAbortedError
        self.stdout.feed_data(ingress.HEADER.pack(op, number, len(body)) + body)

    def write(self, frame):
        op, number, size = ingress.HEADER.unpack_from(frame)
        data = frame[ingress.HEADER.size:]
        assert len(data) == size
        if op == b"H":
            self.send(b"K", number, bytes(16))
            if number == 1:
                self.send(b"L", 0)
        elif op == b"Q":
            self.replies.put_nowait(data)
        elif op == b"D":
            self.tls.feed_data(data)
        elif op == b"X":
            self.tls.feed_eof()
        else:
            raise AssertionError(op)

    def get_write_buffer_size(self):
        return 0

    async def drain(self):
        await asyncio.sleep(0)

    def close(self):
        if self.returncode is None:
            self.returncode = 0
            self.stdout.feed_eof()
            self.tls.feed_eof()

    kill = close

    async def wait(self):
        return self.returncode

    async def dns(self, name):
        labels = b"".join(bytes([len(s)]) + s.encode("ascii") for s in name.split("."))
        msg = struct.pack("!6H", 401, 256, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"
        self.send(b"Q", 52000, msg)
        answer = await asyncio.wait_for(self.replies.get(), 6)
        assert answer[:2] == msg[:2] and answer[12:len(msg)] == msg[12:]
        return answer[3] & 15, answer[7], answer[-4:]


class TLSClient:
    def __init__(self, adapter):
        self.adapter = adapter
        adapter.send(b"O", 1, struct.pack("!HH", 53000, 443))

    def write(self, data):
        self.adapter.send(b"D", 1, data)

    async def drain(self):
        await asyncio.sleep(0)


class VirtualSwitch(ingress.PipeIngress):
    async def bind(self, ports):
        self.process = Adapter()
        return self


class Fixture(binding.Binding):
    def check_file(self):
        assert self.path.read_bytes() == b"loopback only"

    def confirm(self, first=False):
        self.check_file()


def make_gate(tmp, cfg):
    path = tmp / "loopback.vmx"
    path.write_bytes(b"loopback only")
    target = Fixture(path, 19, "offline", "000c29010203")
    binary = Path(ingress.__file__).with_name("vmgate-vmnet.exe")
    gate = gateway.Gateway(target, cfg, binary, DIGEST)
    gate.engine.ingress_type = VirtualSwitch
    return gate


async def reject(tmp, cfg):
    gate = make_gate(tmp, cfg)
    requested = []
    try:
        with patch.object(gateway.link_guard, "sample_private_switch", return_value=("fixture",)):
            try:
                await asyncio.to_thread(gate.start, connect=lambda *_: requested.append(True))
            except core.ProbeError as exc:
                assert exc.failed_stage == "exit"
            else:
                raise AssertionError("Restricted exit passed preflight")
            assert gate.status()["locked"] and not gate.allowed() and not requested
            print("Restricted mock exit refused before cable request")
    finally:
        await asyncio.to_thread(gate.close)


async def run(tmp, cfg, name, received, release):
    gate = make_gate(tmp, cfg)
    loop = asyncio.get_running_loop()

    def attach(item, allowed):
        assert item is gate.target and allowed() and gate.probes >= 1
        assert gate.engine.cable_pending and not gate.peer_allowed()

    async def client():
        session = gate.engine._session
        peer = session.server.process
        for label in ("cn", "hk", "mo"):
            assert (await peer.dns("test." + label))[:2] == (5, 0)
        assert await peer.dns(name) == (0, 1, ipaddress.ip_address(gate.target.service).packed)
        tls = core.InnerTLS(peer.tls, TLSClient(peer), name)
        await tls.request(f"GET / HTTP/1.1\r\nHost: {name}\r\n\r\n".encode("ascii"))
        assert await tls.until(b"\r\n\r\n", 1024) == b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n"
        assert await tls.exact(2) == b"OK" and not tls.buf
        loop.call_soon_threadsafe(received.set)
        # Raw records can contain TLS 1.3 session tickets, even while the
        # application has not sent a response. Check only decrypted data.
        try:
            assert not await tls._do(lambda: tls.tls.read(1))
        except ssl.SSLEOFError:
            pass  # A killed core cannot send a TLS close_notify.
        # A transport can signal EOF just before the child watcher fires.
        while not session.closed or peer.returncode is None:
            await asyncio.sleep(.005)
        assert not session.server or not session.server.valid((gate.target.guest, 52000))

    pending = None
    with patch.object(gateway.link_guard, "sample_private_switch", return_value=("fixture",)):
        try:
            await asyncio.to_thread(gate.start, connect=attach)
            async with asyncio.timeout(8):
                while not gate.status()["open"]:
                    assert gate.allowed(), gate.reason
                    await asyncio.sleep(.02)
                pending = asyncio.wrap_future(asyncio.run_coroutine_threadsafe(client(), gate.engine._loop))
                signal = asyncio.create_task(received.wait())
                try:
                    done, _ = await asyncio.wait((signal, pending), return_when=asyncio.FIRST_COMPLETED)
                    if pending in done:
                        await pending
                        raise AssertionError("Guest closed before the fault")
                finally:
                    signal.cancel()
                state = gate.status()
                assert state["open"] and state["active"] and state["dnsHealth"]["timeouts"] == 0
                assert gate.kernel.owns_port()
                start = time.perf_counter()
                gate.kernel.proc.kill()  # Only this fixture's disposable child.
                await pending
                assert await asyncio.to_thread(gate.stopped.wait, 2)
                locked = gate.status()
                assert locked["locked"] and not locked["open"] and locked["active"] == 0, locked
                assert not locked["dnsHealth"] and not gate.allowed()
                print("Simulated guest: CN/HK/MO denied, DNS + HTTPS reached fixture,"
                      " lost core revoked live stream and admission, ms", round((time.perf_counter()-start)*1000))
        finally:
            release.set()
            if pending and not pending.done():
                pending.cancel()
            await asyncio.to_thread(gate.close)
