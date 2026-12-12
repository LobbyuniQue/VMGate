"""Windows only. Real owner-PID lookup + proxy handshake on IPv4 loopback, no external peers."""
import asyncio
import contextlib
from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import mock

from test_strict_core import core, output_stream, strict_session

ROOT = Path(__file__).resolve().parents[1]
HARNESS = """
using System;
using System.Net;
using System.IO;
internal static class Sample {
    public static void Main(string[] args) {
        bool accepted = false;
        try { Observer.FromSettings(new[]{"127.0.0.1","127.0.0.2","1234",new String('a',64)}); accepted = true; }
        catch (InvalidDataException) { }
        if (accepted) throw new Exception("Unsafe observer config");
        var helper = new Observer(IPAddress.Loopback,IPAddress.Loopback,Int32.Parse(args[0]),new byte[32]);
        try { helper.Connect(); } catch (IOException) { }
    }
}
"""


async def until(predicate):
    async def spin():
        while not predicate():
            await asyncio.sleep(.025)
    await asyncio.wait_for(spin(), 8)


async def smoke(exe):
    session = strict_session()
    session.config = replace(session.config, guest="127.0.0.1")
    session.traffic.authorize(bytes(32))
    engine = core.Engine.__new__(core.Engine)
    engine._session = session
    engine._epoch, engine._probes = 1, set()
    engine._emit = mock.Mock()
    engine.admit_gate = lambda: True
    session.server = await asyncio.start_server(lambda r,w:engine._accept(session,r,w),"127.0.0.1",0)
    engine._snapshot()
    port = session.server.sockets[0].getsockname()[1]
    child = await asyncio.create_subprocess_exec(str(exe),str(port),creationflags=subprocess.CREATE_NO_WINDOW)
    pairs = []
    remote = []
    curl = None
    async def tunnel(*args):
        reader = asyncio.StreamReader()
        remote.append(reader)
        return reader,output_stream()
    try:
        with mock.patch.object(core,"_resolve",return_value=["8.8.8.8"]), mock.patch.object(core,"_tunnel",tunnel):
            await until(lambda:session.traffic.ready)
            assert engine.status()["active"] == 0
            for _ in range(4):
                reader,writer = await asyncio.open_connection("127.0.0.1",port)
                writer.write(b"GET http://example.org/never-log-this HTTP/1.1\r\nCookie: hidden-data\r\n\r\n")
                await writer.drain()
                pairs.append((reader,writer))
            def identified():
                rows = engine.connections()["rows"]
                return len(rows)==4 and all(r["pid"] == os.getpid() and r["app"] for r in rows)
            await until(identified)
            snap = engine.connections()
            assert "hidden-data" not in json.dumps(snap) and "never-log" not in json.dumps(snap)
            assert engine.status()["active"]==4 and len(remote)==4
            assert {w.get_extra_info("sockname")[1] for r,w in pairs}=={r["sourcePort"] for r in snap["rows"]}
            # Hold one genuine curl request while identifying a second Windows
            # process. Both DNS and the destination remain in-process fixtures.
            curl_exe = Path(os.environ["WINDIR"])/"System32/curl.exe"
            curl = await asyncio.create_subprocess_exec(str(curl_exe),"-q","--silent","--max-time","15",
                    "--proxy","http://127.0.0.1:"+str(port),"--noproxy","","http://example.org/test",
                    stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,
                    creationflags=subprocess.CREATE_NO_WINDOW)
            await until(lambda:any(row["app"]=="curl.exe" and row["pid"]==curl.pid
                                 for row in engine.connections()["rows"]))
            assert len(remote)==5
            remote[4].feed_data(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            remote[4].feed_eof()
            body,_ = await asyncio.wait_for(curl.communicate(),4)
            assert curl.returncode==0 and body==b"hello"
            await until(lambda:len(session.traffic.live)==4)
            assert any(r["state"]=="closed" and r["app"]=="curl.exe"
                       for r in engine.connections()["rows"])
            print("Verified curl.exe PID, response and finished-flow attribution.")
            print("Verified Windows PID, port, authenticated replies and labels for 4 parallel connections:",
                  {r["app"] for r in snap["rows"]})
            async def blocked_client(index):
                local_read, local_write = await asyncio.open_connection("127.0.0.1",port)
                try:
                    local_port = local_write.get_extra_info("sockname")[1]
                    host = ("example.cn","example.hk","example.mo")[index % 3]
                    local_write.write(("CONNECT "+host+":443 HTTP/1.1\r\n\r\n").encode())
                    await local_write.drain()
                    response = await asyncio.wait_for(local_read.read(),2)
                    assert response.startswith(b"HTTP/1.1 403")
                    return local_port
                finally:
                    local_write.close()
                    await local_write.wait_closed()

            ports=[]
            for batch in range(4):
                ports.extend(await asyncio.gather(*(blocked_client(i) for i in range(12))))
            recent=[r for r in engine.connections()["rows"] if r["state"]=="blocked"]
            assert len(recent)==len(ports)==48 and len(remote)==5
            assert sorted(r["sourcePort"] for r in recent)==sorted(ports)
            assert all(not r["ip"] and r["stage"]=="policy" and r["pid"] in (None,os.getpid()) for r in recent)
            attributed=sum(r["pid"]==os.getpid() and bool(r["app"]) for r in recent)
            print("Immediate denials: %d/48 attributed, no mismatched PIDs or additional upstream calls."%attributed)
            assert attributed >= 44, "Too few short connections matched"
            session.traffic.authorize(None)
            await asyncio.wait_for(child.wait(),8)
            assert child.returncode == 0
            assert not session.traffic.ready and len(session.traffic.live)==4
            for r in remote[:4]:
                r.feed_data(b"HTTP/1.0 200 OK\r\n\r\nhello")
            for reader,writer in pairs:
                assert await asyncio.wait_for(reader.readexactly(24),2) == b"HTTP/1.0 200 OK\r\n\r\nhello"
            def ongoing():
                return [r for r in engine.connections()["rows"] if r["state"]=="active"]
            await until(lambda:len(ongoing())==4 and all(r["downloaded"]==24 for r in ongoing()))
            assert all(r["firstByteMs"] is not None for r in engine.connections()["rows"] if r["ip"])
            assert all(r["firstByteMs"] is None and not r["downloaded"] for r in recent)
            await engine._stop()
            assert not engine.connections() and not engine.status()["running"]
            print("Revocation preserved active data streams. Lock closed all streams and cleared the view.")
    finally:
        session.cancel()
        await session.server.wait_closed()
        for _,writer in pairs:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
        if curl is not None and curl.returncode is None:
            curl.kill()
            await curl.wait()
        if child.returncode is None:
            child.kill()
            await child.wait()


def run():
    if os.name!="nt":
        raise SystemExit("Requires Windows")
    compiler = Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        harness,exe = folder/"Sample.cs",folder/"Observer-Test.exe"
        harness.write_text(HARNESS,"ascii")
        subprocess.run([str(compiler),"/nologo","/target:exe","/main:Sample","/codepage:65001",
                        "/r:System.Windows.Forms.dll","/r:System.Drawing.dll","/out:"+str(exe),
                        str(ROOT/"deploy/Observer.cs"),str(harness)],check=True,creationflags=subprocess.CREATE_NO_WINDOW)
        asyncio.run(smoke(exe))


if __name__=="__main__":
    run()
