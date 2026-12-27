"""Fault scenarios for smoke_subscription_chain.py --guards.

The data path and the packaged kernel are real. A synthetic adapter speaks the
pipe protocol, and all network peers are loopback fixtures. No VMnet is opened.
"""
import asyncio
import ipaddress
import json
import struct
import time
from unittest.mock import patch

import core
from experimental.agentless import binding, gateway

BLOCKED = {"cn.example.org": "1.0.1.0", "hk.example.org": "1.32.192.0",
           "mo.example.org": "17.91.136.0", "zz.example.org": "93.184.216.34"}
VMX = b'''displayName = "Loopback test"
uuid.bios = "56 4d 00 04 00 00 00 00-00 00 00 00 00 00 00 02"
ethernet0.present = "TRUE"
ethernet0.connectionType = "custom"
ethernet0.vnet = "VMnet19"
ethernet0.addressType = "generated"
ethernet0.generatedAddress = "00:50:56:11:22:33"
'''


class Fixture:
    def __init__(self):
        self.silent = False
        self.suppressed = asyncio.Event()
        self.checked = set()
        self.streams = 0

    async def stream(self, writer):
        self.streams += 1
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        for _ in range(1000):
            writer.write(b"x")
            await writer.drain()
            await asyncio.sleep(.025)


async def no_relay(pipe, tmp, cfg):
    try:
        gate = pipe.make_gate(tmp, dict(cfg, secondHop=None))
    except (ValueError, binding.IsolationError):
        print("Missing second hop rejected before adapter and kernel startup")
        return
    await asyncio.to_thread(gate.close)
    raise AssertionError("An independent kernel accepted a missing fixed hop")


async def no_certificate(pipe, tmp, cfg):
    gate = pipe.make_gate(tmp, cfg)
    attempted = []
    try:
        with patch.object(gateway.link_guard, "sample_private_switch", return_value=("fixture",)):
            try:
                await asyncio.to_thread(gate.start, connect=lambda *_: attempted.append(True))
            except core.ProbeError as exc:
                assert exc.failed_stage == "exit" and exc.failure_code == "tls", vars(exc)
            else:
                raise AssertionError("An untrusted TLS certificate passed")
            assert not attempted and not gate.allowed() and gate.status()["locked"]
            print("Untrusted exit certificate rejected before cable request")
    finally:
        await asyncio.to_thread(gate.close)


async def _restricted(pipe, session, peer, control):
    # Keep three actual country lookups and deterministically simulate an
    # unknown location for one otherwise global address. No packets go there.
    countries = session.countries
    class Classified:
        country_codes = countries.country_codes

        def lookup(self, addr):
            return "ZZ" if str(addr) == BLOCKED["zz.example.org"] else countries.lookup(addr)

    session.countries = Classified()
    try:
        for number, (host, addr) in enumerate(BLOCKED.items(), 2):
            cc = host[:2].upper()
            assert session.countries.lookup(ipaddress.ip_address(addr)) == cc
            assert (await peer.dns(host))[:2] == (5, 0)
            assert (host, 1) in control.checked and host not in session.server.leases
            # A literal HTTP Host is refused on the transparent pipe itself.
            peer.send(b"O", number, struct.pack("!HH", 50000 + number, 80))
            peer.send(b"D", number, f"GET / HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode("ascii"))
            response = await asyncio.wait_for(peer.http.get(), 2)
            assert response[0] == number and response[1].startswith(b"HTTP/1.1 403 "), response
            assert not control.streams
            print("Controlled denial:", cc, "DNS RCODE 5, HTTP literal 403")
    finally:
        session.countries = countries


async def _one(pipe, tmp, cfg, name, control, fault):
    class Adapter(pipe.Adapter):
        def __init__(self):
            super().__init__()
            self.http = asyncio.Queue()
            self.last_frame = self.ended = None

        def write(self, frame):
            op, number, _ = pipe.ingress.HEADER.unpack_from(frame)
            if op == b"D" and number != 1:
                self.http.put_nowait((number, frame[pipe.ingress.HEADER.size:]))
                return
            if op == b"D":
                self.last_frame = time.monotonic()
            if op == b"X" and number != 1:
                return
            super().write(frame)

        def close(self):
            if self.returncode is None:
                self.ended = time.monotonic()
            super().close()

        kill = close

    path = tmp / "matrix.vmx"
    path.write_bytes(VMX)
    target = binding.Binding.inspect(path, 19)
    binary = pipe.Path(pipe.ingress.__file__).with_name("vmgate-vmnet.exe")
    gate = gateway.Gateway(target, cfg, binary, pipe.DIGEST)
    gate.engine.ingress_type = pipe.VirtualSwitch
    control.silent = False
    first_data, trace = asyncio.Event(), []
    loop = asyncio.get_running_loop()
    pending = None

    def attach(item, allowed):
        assert item is target and allowed() and gate.probes > 0
        assert not gate.peer_allowed() and gate.engine.cable_pending

    async def client(session, peer):
        if fault == "manual":
            await _restricted(pipe, session, peer, control)
        assert await peer.dns(name) == (0, 1, ipaddress.ip_address(target.service).packed)
        tls = core.InnerTLS(peer.tls, pipe.TLSClient(peer), name)
        await tls.request(f"GET / HTTP/1.1\r\nHost: {name}\r\n\r\n".encode("ascii"))
        assert (await tls.until(b"\r\n\r\n", 1024)).startswith(b"HTTP/1.1 200 ")
        try:
            while await tls._do(lambda: tls.tls.read(1)):
                trace.append(time.monotonic())
                if len(trace) == 3:
                    loop.call_soon_threadsafe(first_data.set)
        except (pipe.ssl.SSLEOFError, ConnectionAbortedError):
            pass

    async def reject_new(peer):
        try:
            peer.send(b"O", 20, struct.pack("!HH", 53330, 443))
        except ConnectionAbortedError:
            return
        raise AssertionError("Retired adapter accepted another flow")

    with (patch.object(pipe, "Adapter", Adapter),
          patch.object(gateway.link_guard, "sample_private_switch", return_value=("fixture",)),
          patch.object(binding.Binding, "confirm", lambda self, **kw: self.check_file())):
        try:
            await asyncio.to_thread(gate.start, connect=attach)
            async with asyncio.timeout(12):
                while not gate.status()["open"]:
                    assert gate.allowed(), gate.reason
                    await asyncio.sleep(.01)
                session = gate.engine._session
                peer = session.server.process
                submit = lambda job: asyncio.wrap_future(asyncio.run_coroutine_threadsafe(job, gate.engine._loop))
                pending = submit(client(session, peer))
                signal = asyncio.create_task(first_data.wait())
                try:
                    await asyncio.wait((signal, pending), return_when=asyncio.FIRST_COMPLETED)
                    if pending.done():
                        await pending
                        raise AssertionError("No data before fault")
                finally:
                    signal.cancel()
                assert session.server.dns_timeouts == 0 and gate.allowed() and gate.kernel.owns_port()
                started = time.monotonic()
                deadline = started + 1.5
                if fault == "manual":
                    deadline = started + 1
                    await asyncio.to_thread(gate.stop)
                elif fault == "core":
                    gate.kernel.proc.kill()
                elif fault == "control":
                    gate.engine._loop.call_soon_threadsafe(peer.close)
                elif fault == "extra-adapter":
                    path.write_bytes(VMX + b'ethernet1.present = "TRUE"\nethernet1.startConnected = "FALSE"\n')
                else:
                    assert fault == "silent"
                    control.silent = True
                    deadline = gate.pulse_until
                    await asyncio.wait_for(control.suppressed.wait(), 3)
                await pending
                assert await asyncio.to_thread(gate.stopped.wait, 1.5)
                while peer.ended is None:
                    await asyncio.sleep(.002)
                assert peer.last_frame <= deadline, (fault, peer.last_frame - deadline)
                if fault == "silent":
                    assert len(trace) > 10 and trace[-1] > started + 1
                    assert gate.pulse_until == deadline
                else:
                    assert peer.ended <= deadline
                if fault == "extra-adapter":
                    assert gate.reason == "vm.extra_adapter", gate.reason
                await submit(reject_new(peer))
                assert gate.status()["locked"] and not gate.peer_allowed() and session.closed
                assert not gate.status()["open"] and not gate.status()["active"]
                print(json.dumps(dict(mode="simulated-pipe", fault=fault, cause=gate.reason,
                    faultTime=round(started, 6), deadline=round(deadline, 6), lastFrame=round(peer.last_frame, 6),
                    adapterClosed=round(peer.ended, 6), frames=len(trace), newFlow=False,
                    closedMs=round(1000 * (peer.ended-started), 2))))
        finally:
            if pending and not pending.done():
                pending.cancel()
            await asyncio.to_thread(gate.close)


async def run(pipe, tmp, cfg, name, control):
    for fault in ("manual", "core", "control", "extra-adapter", "silent"):
        await _one(pipe, tmp, cfg, name, control, fault)
        await asyncio.sleep(.06)
    assert control.streams == 5
