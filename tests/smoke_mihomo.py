"""Opt-in Windows x64 smoke test. Only a loopback SOCKS emulator receives traffic."""
import asyncio
import base64
from dataclasses import replace
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

root = Path(os.environ.get("VMGATE_TEST_APP", Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(root))
import core
import geodb
import mihomo
import settings

HOST = "127.0.0.1"
RELAY = ("8.8.8.8", 8443)
DEST = ("9.9.9.9", 443)
UP = {"type": "socks5", "server": "1.1.1.1", "port": 1234, "username": "primary", "password": "node-only"}
FIXED = dict(scheme="socks5", host=RELAY[0], port=RELAY[1], username="relay", password="double-only")


class LocalEngine(core.Engine):
    """Feed guest HTTP over loopback. No interface or service deployment."""
    async def _verify(self, session):
        # A public HTTPS exit check is deliberately outside this offline test.
        session.countries = self.index
        core._check_chain(session)
        return dict(ok=True)

    async def _bind(self, session):
        assert session.config.upstream == HOST and session.config.local_core.owns_port()
        session.config = replace(session.config, listen=HOST, guest=HOST, port=0)
        server = await super()._bind(session)
        self.port = server.sockets[0].getsockname()[1]
        return server


async def guest_request(engine, host):
    reader, writer = await asyncio.open_connection(HOST, engine.port)
    try:
        writer.write((f"GET http://{host}/proof HTTP/1.1\r\nHost: {host}\r\n"
                      "Proxy-Authorization: Basic guest-only\r\n\r\n").encode())
        await writer.drain()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3)
        if head.startswith(b"HTTP/1.1 200"):
            assert await asyncio.wait_for(reader.readexactly(5), 2) == b"proof"
        return head
    finally:
        writer.close()


async def accept_socks(reader, writer, user, secret):
    read = reader.readexactly
    version, count = await read(2)
    assert version == 5 and 2 in await read(count)
    writer.write(b"\5\2")
    await writer.drain()
    assert await read(1) == b"\1"
    assert await read((await read(1))[0]) == user
    assert await read((await read(1))[0]) == secret
    writer.write(b"\1\0")
    await writer.drain()
    assert await read(3) == b"\5\1\0"
    family = (await read(1))[0]
    assert family in (1, 4)
    target = (str(ipaddress.ip_address(await read(4 if family == 1 else 16))), int.from_bytes(await read(2), "big"))
    writer.write(b"\5\0\0\1\0\0\0\0\0\0")
    await writer.drain()
    return target


async def attempt(up, target, authenticate):
    reader, writer = await asyncio.open_connection(HOST, up["port"])
    try:
        auth = ""
        if authenticate:
            raw = base64.b64encode((up["username"] + ":" + up["password"]).encode()).decode()
            auth = f"Proxy-Authorization: Basic {raw}\r\n"
        writer.write(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n".encode())
        await writer.drain()
        reply = await reader.readuntil(b"\r\n\r\n")
        if not authenticate:
            assert b" 407 " in reply
        elif b" 200 " in reply:
            # A CONNECT 200 may precede outbound selection. It is not proof of forwarding.
            writer.write(b"\5\1\2")
            await writer.drain()
            assert not await reader.read(1)
    except (ConnectionError, asyncio.IncompleteReadError):
        if not authenticate:
            raise
    finally:
        writer.close()


async def exercise():
    if "VMGATE_TEST_CORE" in os.environ:
        mihomo.EXE = Path(os.environ["VMGATE_TEST_CORE"]).resolve(strict=True)
    cfg = settings.validate(dict(settings.DEFAULT, upstream=dict(scheme="mihomo", node=UP), secondHop=FIXED))
    countries = core.Countries(geodb.path_for(root))
    blocked = ("1.0.1.0", "1.32.192.0", "17.91.136.0")
    assert {countries.lookup(ipaddress.ip_address(ip)) for ip in blocked} == {"CN", "HK", "MO"}
    for address in blocked:
        for reject in (dict(cfg, upstream={"scheme":"mihomo", "node":dict(UP, server=address)}),
                       dict(cfg, secondHop=dict(FIXED, host=address))):
            try:
                mihomo.check_route(reject, countries)
            except core.PolicyDenied:
                pass
            else:
                raise AssertionError("route country check missing")
    print("Country database rejected CN, HK and MO on both hops")
    received, errors, sessions = [], [], []
    async def emulator(reader, writer):
        sessions.append(writer)
        try:
            async with asyncio.timeout(8):
                received.append(await accept_socks(reader, writer, b"primary", b"node-only"))
                if received[-1][0].count(":"):
                    # Test a fixed HTTP relay inside the same SOCKS transport.
                    head = await reader.readuntil(b"\r\n\r\n")
                    assert head.startswith(b"CONNECT 9.9.9.9:443 HTTP/1.1\r\n")
                    assert b"Proxy-Authorization: Basic " + base64.b64encode(b"relay:double-only") + b"\r\n" in head
                    received.append(DEST)
                    writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    await writer.drain()
                else:
                    received.append(await accept_socks(reader, writer, b"relay", b"double-only"))
                if received[-1][1] == 80:
                    request = await reader.readuntil(b"\r\n\r\n")
                    assert request.startswith(b"GET /proof HTTP/1.1")
                    assert b"Host: example.org" in request and b"guest-only" not in request
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproof")
                    await writer.drain()
                    return
                while data := await reader.read(2048):
                    writer.write(data)
                    await writer.drain()
        except ConnectionResetError:
            pass
        except Exception as exc:
            errors.append(type(exc).__name__)
        finally:
            writer.close()

    async with await asyncio.start_server(emulator, HOST, 0) as server:
        port = server.sockets[0].getsockname()[1]
        generate = mihomo._payload
        def local_node(node, *args, entry_transport=None):
            assert node == UP and entry_transport is None
            return generate(dict(node, server=HOST, port=port), *args)
        hop, lost = mihomo.FirstHop(), threading.Event()
        session = None
        try:
            before = time.monotonic()
            with patch.object(mihomo, "_payload", local_node):
                runtime = hop.start(cfg, countries, lost.set)
            folder = Path(hop._temp.name)
            up = runtime["upstream"]
            assert hop.owns_port() and up["host"] == HOST
            assert not list(mihomo.link_guard._windows_listeners(ipaddress.ip_address("::1"), hop.port))
            assert not list(folder.iterdir())
            print("Core ready, owner verified, no config file, ms", round((time.monotonic() - before) * 1000))
            for target, auth in [("8.8.8.8:8443", False), ("8.8.8.8:443", True), ("9.9.9.9:8443", True)]:
                await asyncio.wait_for(attempt(up, target, auth), 3)
            assert not sessions and not errors
            print("Missing authentication, other IP, other port all refused")
            session = core.Session(core.Config.read(runtime))
            session.countries = countries
            for address in blocked:
                with patch.object(core, "_query_both", return_value=(DEST[0], address)):
                    try:
                        await core._resolve(session, "example.org")
                    except core.PolicyDenied:
                        pass
                    else:
                        raise AssertionError("mixed allowed and blocked DNS result accepted")
            assert not sessions
            print("Mixed DNS responses containing CN, HK or MO blocked before dial")
            engine = LocalEngine()
            engine.index = countries
            try:
                await asyncio.to_thread(engine.start, runtime)
                with patch.object(core, "_query_both", return_value=(DEST[0],)) as dns:
                    assert (await guest_request(engine, "www.baidu.com")).startswith(b"HTTP/1.1 403")
                    dns.assert_not_called()
                    assert not sessions
                    assert (await guest_request(engine, "example.org")).startswith(b"HTTP/1.1 200")
                assert received == [RELAY, (DEST[0], 80)] and not errors, (received, errors)
                print("Guest HTTP entry: blocked domain 403 without DNS, allowed 200, guest credentials stripped")
            finally:
                await asyncio.to_thread(engine.close)
            reader, writer = await asyncio.wait_for(core._open_chain(session, DEST), 4)
            for data in (b"first-packet", bytes(range(256)) * 80):
                writer.write(data)
                await writer.drain()
                assert await asyncio.wait_for(reader.readexactly(len(data)), 2) == data
            assert received[-2:] == [RELAY, DEST] and len(sessions) == 2 and not errors, (received, errors)
            print("Two authenticated SOCKS5 negotiations, pinned targets and echo verified")
            start = time.monotonic()
            hop.proc.kill()
            assert await asyncio.to_thread(lost.wait, 2)
            try:
                assert not await asyncio.wait_for(reader.read(1), 2)
            except ConnectionError:
                pass
            print("Unexpected exit detected and live stream ended, ms", round((time.monotonic() - start) * 1000))
            try:
                await core._open_chain(session, DEST)
            except core.Denied:
                pass
            else:
                raise AssertionError("should refuse after exit")
            assert len(sessions) == 2 and not errors
        finally:
            if session:
                session.cancel()
            hop.close()
        assert not folder.exists() and not mihomo._owners(hop.port)
        assert not hop.alive() and hop.proc.poll() is not None
        print("No reconnect or residual listener, runtime directory removed")

        # A change of the fixed proxy requires a new session with fresh credentials.
        relay6 = "2606:4700:4700::1111"
        cfg6 = settings.validate(dict(cfg, secondHop=dict(FIXED, host=relay6, scheme="http-basic")))
        other = mihomo.FirstHop()
        session = None
        try:
            with patch.object(mihomo, "_payload", local_node):
                runtime = other.start(cfg6, countries)
            assert up["password"] != runtime["upstream"]["password"]
            session = core.Session(core.Config.read(runtime))
            session.countries = countries
            reader, writer = await asyncio.wait_for(core._open_chain(session, DEST), 4)
            writer.write(b"IPv6")
            await writer.drain()
            assert await asyncio.wait_for(reader.readexactly(4), 2) == b"IPv6"
            assert received[-2:] == [(relay6, RELAY[1]), DEST] and len(sessions) == 3 and not errors
            other.close()
            try:
                assert not await asyncio.wait_for(reader.read(1), 2)
            except ConnectionError:
                pass
            print("IPv6 relay, HTTP Basic second hop, rotated credentials and manual stop verified")
        finally:
            if session:
                session.cancel()
            other.close()


def owner():
    # No connections are opened. The parent will kill this test process while
    # it still owns the only handle to the job containing the new core.
    from types import SimpleNamespace
    if "VMGATE_TEST_CORE" in os.environ:
        mihomo.EXE = Path(os.environ["VMGATE_TEST_CORE"]).resolve(strict=True)
    cfg = settings.validate(dict(settings.DEFAULT, upstream=dict(scheme="mihomo", node=UP), secondHop=FIXED))
    hop = mihomo.FirstHop()
    try:
        hop.start(cfg, SimpleNamespace(lookup=lambda addr: "US"))
        print(hop.proc.pid, hop.port, flush=True)
        sys.stdin.readline()
    finally:
        hop.close()


async def check_owner_death():
    import _winapi
    with tempfile.TemporaryDirectory() as tmp:
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-B", "-X", "utf8", str(Path(__file__).resolve()), "--owner",
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ, TMP=tmp, TEMP=tmp),
            creationflags=subprocess.CREATE_NO_WINDOW)
        handle = None
        try:
            row = await asyncio.wait_for(child.stdout.readline(), 12)
            pid, port = map(int, row.split())
            assert [owner for _, owner in mihomo._owners(port)] == [pid]
            handle = _winapi.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE, no write access
            child.kill()
            await asyncio.wait_for(child.wait(), 3)
            assert _winapi.WaitForSingleObject(handle, 3000) == _winapi.WAIT_OBJECT_0
            assert not mihomo._owners(port)
            print("Owner terminated without cleanup, Windows reclaimed the child process and listener")
        finally:
            if handle is not None:
                _winapi.CloseHandle(handle)
            if child.returncode is None:
                child.stdin.close()
                await asyncio.wait_for(child.wait(), 5)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Smoke checks require Python assertions")
    if sys.argv[1:] == ["--owner"]:
        owner()
    else:
        asyncio.run(exercise())
        asyncio.run(check_owner_death())
