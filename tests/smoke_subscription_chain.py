"""Opt-in, Windows full-package loopback integration; never use a live provider.

The official Mihomo binary connects only to an async SOCKS fixture on this
machine. Both SOCKS authentications and nested TLS run over actual sockets.
Only the first outbound's transport address is substituted. The test CA lives
in this process; no key, certificate, or profile enters the operating system.
"""
import argparse
import asyncio
from collections import Counter
import gzip
import importlib.util
import json
import os
from pathlib import Path
import socket
import ssl
import statistics
import subprocess
import tempfile
import time
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import core
from host_version import VERSION
import mihomo
from node_service import NodeService, PublicError
import settings


def fixture(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Do not let a fixture prepend a checkout containing different code or no
# generated adapter manifest when the embedded interpreter loads the package.
with patch.dict(os.environ, VMGATE_TEST_APP=str(Path(core.__file__).resolve().parent)):
    local_hops = fixture("smoke_mihomo")

HOST = "127.0.0.1"
PROVIDER = "provider.example.org"
URI = "https://" + PROVIDER + "/offline?key=sample"
TARGET = "example.com"
SECOND = local_hops.FIXED


def contexts(tmp):
    key, cert = tmp / "temporary.key", tmp / "temporary.crt"
    names = ["DNS:" + h for h in (PROVIDER, TARGET, core.RESOLVER_NAME, core.TRACE_NAME)]
    subprocess.run([os.environ["VMGATE_OPENSSL"], "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-keyout", key, "-out", cert, "-subj", "/CN="+PROVIDER, "-addext", "subjectAltName="+",".join(names)],
                   check=True, timeout=12, capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert, key)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cafile=cert)
    assert client.verify_mode == ssl.CERT_REQUIRED and client.check_hostname
    return server, client


def expired_context(tmp):
    """Re-sign the isolated fixture with a fixed validity window, without changing the clock."""
    key, expired = tmp / "temporary.key", tmp / "expired.crt"
    subprocess.run([os.environ["VMGATE_OPENSSL"], "x509", "-in", tmp / "temporary.crt", "-signkey", key,
                    "-not_before", "190101000000Z", "-not_after", "200101000000Z", "-out", expired],
                   check=True, timeout=12, capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(expired, key)
    return server


async def rejected_first_certificate(tmp, tls, *, issue="authority", sni=PROVIDER):
    """Feed the real kernel a provider's opt-in upgrade. TLS must fail before application data."""
    names, accepted, ports = [], [], []
    tls.set_servername_callback(lambda sslobj, name, ctx: names.append(name))
    async def invalid(reader, writer):
        accepted.append(True)
        writer.close()
    service = NodeService(tmp / ("bad-entry-" + issue))
    cfg = dict(settings.DEFAULT, secondHop=SECOND)
    state = service.command({"op": "list"}, cfg, "isolated")
    def command(op, **values):
        nonlocal state
        result = service.command(dict(op=op, revision=state["revision"], token=state["token"], **values), cfg, "isolated")
        if "nodes" in result:
            state = result
        return result
    raw = """proxies:
  - {type: trojan, name: Strict, server: 9.9.9.9, sni: provider.example.org, port: 1443, password: test, skip-cert-verify: true}
"""
    proposal = command("prepare", text=raw.replace(PROVIDER, sni), name="strict", forceVerify=True)
    assert proposal["preview"]["verifiedOnUse"] == 1
    command("confirm", proposal=proposal["proposal"])
    async with await asyncio.start_server(invalid, HOST, 0, ssl=tls) as server:
        port = server.sockets[0].getsockname()[1]
        payload = mihomo._payload
        def local(node, *args, entry_transport=None):
            assert entry_transport is None and node["server"] == "9.9.9.9" and node["sni"] == sni
            assert not node.get("skip-cert-verify")
            ports.append(args[1])
            return payload(dict(node, server=HOST, port=port), *args)
        with patch.object(mihomo, "_payload", local):
            await asyncio.to_thread(command, "test", id=state["nodes"][0]["id"], trusted=True)
        last = state["nodes"][0]["last"]
        assert not last["ok"] and names and set(names) == {sni} and not accepted, (last, len(names))
        assert last["reason"] == "入口证书未通过", last
        assert (last["failedStage"], last["failureCode"], last["certificateIssue"]) == ("firstHop", "certificate", issue)
        assert sni not in json.dumps(last) and "x509:" not in json.dumps(last)
        assert not any(mihomo._owners(port) for port in ports)
        print("Real Mihomo rejected untrusted Trojan TLS before application data; SNI intact:", issue, last["total"])
    tls.set_servername_callback(None)


async def main(tmp, benchmark=None, guest=False, guards=False):
    assert mihomo.installed()
    server_tls, client_tls = contexts(tmp)
    if guards:
        matrix = fixture("smoke_guard_matrix")
        control = matrix.Fixture()
    if not benchmark and not guest and not guards:
        await rejected_first_certificate(tmp, server_tls)
        await rejected_first_certificate(tmp, server_tls, issue="name", sni="other.example.org")
        await rejected_first_certificate(tmp, expired_context(tmp), issue="validity")
    events, errors, kernels = Counter(), [], []
    scenario = ""
    paused = asyncio.Event()
    release = asyncio.Event()
    opened = set()

    async def emulator(reader, writer):
        opened.add(writer)
        mode = scenario
        try:
            async with asyncio.timeout(8):
                if benchmark:
                    await asyncio.sleep(.050)
                peer = await local_hops.accept_socks(reader, writer, b"primary", b"node-only")
                assert peer == local_hops.RELAY
                events["node"] += 1
                if mode == "lost-second":
                    return
                if mode == "second-auth":
                    # Complete SOCKS5 method negotiation, then reject RFC 1929
                    # authentication before the relay can receive a target.
                    read = reader.readexactly
                    version, count = await read(2)
                    assert version == 5 and 2 in await read(count)
                    writer.write(b"\5\2")
                    await writer.drain()
                    assert await read(1) == b"\1"
                    assert await read((await read(1))[0]) == b"relay"
                    assert await read((await read(1))[0]) == b"double-only"
                    writer.write(b"\1\1")
                    await writer.drain()
                    events["auth-denied"] += 1
                    return
                if benchmark:
                    await asyncio.sleep(.050)
                address, port = await local_hops.accept_socks(reader, writer, b"relay", b"double-only")
                assert port == 443 and address in {core.RESOLVER_IP, "8.8.4.4", "9.9.9.9"}
                events["fixed"] += 1
                await writer.start_tls(server_tls, ssl_handshake_timeout=3)
                request = await reader.readuntil(b"\r\n\r\n")
                first, headers = core._parse_headers(request)
                host = headers[b"host"][0].decode("ascii")
                assert b"authorization" not in request.lower()
                method, target, version = first.decode("ascii").split(" ")
                assert version == "HTTP/1.1"
                status, media, body = "200 OK", "text/plain", b""
                if host == core.RESOLVER_NAME:
                    assert address == core.RESOLVER_IP and method == "GET"
                    query = parse_qs(urlsplit(target).query)
                    qtype = 1 if query["type"] == ["A"] else 28
                    qname = query["name"][0]
                    assert (qname in {TARGET, PROVIDER, "edge.example.org", "badcert.example.org", core.RESOLVER_NAME}
                            or (guards and qname in matrix.BLOCKED))
                    ip = "9.9.9.9" if qname != TARGET else "8.8.4.4"
                    if guards and qname in matrix.BLOCKED:
                        ip = matrix.BLOCKED[qname]
                        control.checked.add((qname, qtype))
                    question = dict(name=qname, type=qtype)
                    records = [dict(question, data=ip)] if qtype == 1 else []
                    if mode=="mixed" and qname==PROVIDER and qtype==1:
                        records.append(dict(question, data="114.114.114.114"))
                    media = "application/dns-json"
                    body = json.dumps(dict(Question=[question], Answer=records, TC=False, Status=0)).encode()
                    events["doh"] += 1
                elif host == core.TRACE_NAME:
                    assert address == core.RESOLVER_IP and target=="/cdn-cgi/trace"
                    if guards and control.silent:
                        control.suppressed.set()
                        await reader.read()
                        return
                    body = b"loc=HK\nip=8.8.4.4\n" if mode=="region" else b"loc=US\nip=8.8.4.4\n"
                    events["exit"] += 1
                elif host == TARGET:
                    assert method == "HEAD" and address == "8.8.4.4"
                    events["target"] += 1
                    if mode=="pause":
                        paused.set()
                        await release.wait()
                    else:
                        await asyncio.sleep(.020)
                elif mode == "matrix":
                    assert guards and host == PROVIDER and method == "GET" and address == "9.9.9.9"
                    await control.stream(writer)
                    return
                elif mode == "guest":
                    assert host == PROVIDER and method == "GET" and address == "9.9.9.9"
                    events["guest"] += 1
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nOK")
                    await writer.drain()
                    await release.wait()
                    return
                else:
                    assert host==PROVIDER and address=="9.9.9.9" and method=="GET" and target=="/offline?key=sample"
                    events["provider"] += 1
                    media = "application/yaml"
                    body = b"proxies:\n  - {type: trojan, name: Test, server: edge.example.org, port: 443, password: test}\n"
                    if mode=="gzip-html":
                        assert headers[b"user-agent"] == [b"clash.meta"]
                        media = "text/html; charset=utf-8\r\nContent-Encoding: gzip"
                        body = gzip.compress(body)
                    if mode=="login":
                        media = "text/html"
                        body = b"<html><body>Login</body></html>"
                    if mode=="redirect":
                        status = "302 Found\r\nLocation: https://elsewhere.example.org/"
                head = f"HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
                writer.write(head.encode()+body)
                await writer.drain()
        except (OSError, asyncio.IncompleteReadError):
            if guards and mode in {"matrix", "invalid-certificate", "region"}:
                # The first-hop worker can be stopped while this socket is active.
                return
            if mode == "guest" and paused.is_set():
                return  # The disposable core was interrupted mid-stream.
            if mode not in {"pause", "region", "badcert", "lost-second", "mixed"}:
                errors.append("unexpected connection failure")
        except Exception as exc:
            errors.append(type(exc).__name__)
        finally:
            opened.discard(writer)
            writer.close()

    service = NodeService(tmp)
    cfg = dict(settings.DEFAULT, secondHop=SECOND)
    state = service.command({"op":"list"},cfg,"isolated")

    async def action(op, **kw):
        nonlocal state
        request = dict(op=op, token=state["token"], revision=state["revision"], **kw)
        result = await asyncio.to_thread(service.command, request, cfg, "isolated")
        if "nodes" in result:
            state = result
        return result

    async def measure(mode):
        ids = [row["id"] for row in state["nodes"]]
        assert len(set(ids)) == len(ids) == 6
        expected = Counter(node=24, fixed=24, target=6, doh=12, exit=6)
        await action("test", id=ids[0], trusted=True)  # Warm up outside the timings.
        assert state["nodes"][0]["last"]["ok"]
        durations = []
        for sample in range(1, 4):
            events.clear()
            kernels.clear()
            start = time.perf_counter()
            if mode == "batch":
                result = await action("test-batch", ids=ids, trusted=True)
                assert result["progress"]["success"] == 6 and result["progress"]["active"] == []
            else:
                for entry in ids:
                    await action("test", id=entry, trusted=True)
            elapsed = round((time.perf_counter() - start) * 1000)
            await asyncio.sleep(.09)  # Let local peer shutdown callbacks finish.
            assert all(row["last"]["ok"] for row in state["nodes"])
            assert events == expected and len(kernels) == 6, (events, len(kernels))
            assert not errors and not opened, (errors, len(opened))
            assert not any(mihomo._owners(p) for p in set(kernels))
            durations.append(elapsed)
            print(json.dumps(dict(version=VERSION, mode=mode, sample=sample, verified=6,
                                  ms=elapsed, events=events, listenerLeak=False)), flush=True)
        print(json.dumps(dict(version=VERSION, mode=mode, medianMs=statistics.median(durations))))

    # These IPs are identifiers for the real region policy. The only actual
    # outbound is the loopback fixture selected below, for every lane.
    addresses = ("9.9.9.9", "1.1.1.1", "8.8.4.4")
    entries = [dict(local_hops.UP, server=addresses[i // 2], port=1234 + i)
               for i in range(6 if benchmark else 1)]
    rows = "\n".join(f"socks5://{n['username']}:{n['password']}@{n['server']}:{n['port']}#Local{i}"
                     for i, n in enumerate(entries))
    proposal = await action("prepare", name="offline", text=rows)
    await action("confirm",proposal=proposal["proposal"])
    ident = state["nodes"][0]["id"]
    async with await asyncio.start_server(emulator,HOST,0) as server:
        port = server.sockets[0].getsockname()[1]
        real = mihomo._payload
        connect = asyncio.open_connection

        def local(node, *args, entry_transport=None):
            assert entry_transport is None and node in entries
            kernels.append(args[1])
            endpoint = silent.getsockname()[1] if scenario == "first-refused" else port
            return real(dict(node,server=HOST,port=endpoint), *args)

        async def loopback(host, port, *args, **kwargs):
            assert host == HOST and port in kernels
            return await connect(host, port, *args, **kwargs)

        with (patch.object(mihomo,"_payload",local), patch.object(asyncio,"open_connection",loopback),
              patch.object(ssl,"create_default_context",return_value=client_tls)):
            if benchmark:
                await measure(benchmark)
                return
            if guards:
                pipe = fixture("smoke_agentless_pipe")
                route = dict(cfg, upstream=dict(scheme="mihomo", node=service.library.node(ident)))
                await matrix.no_relay(pipe, tmp, route)
                scenario = "invalid-certificate"
                no_ca = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                with patch.object(ssl, "create_default_context", return_value=no_ca):
                    await matrix.no_certificate(pipe, tmp, route)
                scenario = "region"
                await pipe.reject(tmp, route)
                assert not control.streams
                scenario = "matrix"
                await matrix.run(pipe, tmp, route, PROVIDER, control)
                async with asyncio.timeout(2):
                    while opened:
                        await asyncio.sleep(.02)
                assert not errors and not any(mihomo._owners(port) for port in kernels), errors
                print("Loopback matrix complete. No network adapter, provider or VM was used.")
                return
            if guest:
                pipe = fixture("smoke_agentless_pipe")
                upstream = dict(scheme="mihomo", node=service.library.node(ident))
                route = dict(cfg, upstream=upstream)
                scenario = "region"
                await pipe.reject(tmp, route)
                assert events["exit"] == 1 and events["guest"] == events["target"] == 0
                scenario = "guest"
                await pipe.run(tmp, route, PROVIDER, paused, release)
                await asyncio.sleep(.1)
                assert events["guest"] == 1 and events["exit"] >= 3
                assert not errors and not opened, (errors, len(opened))
                assert len(kernels) == 2 and not any(mihomo._owners(port) for port in kernels)
                return
            # Together with the name mismatch above, exercise all four hard
            # rejection cases over the actual packaged kernel and real sockets.
            with socket.socket() as silent:
                silent.bind((HOST, 0))  # prevent port reuse, never listen
                for scenario, stage, code in (("first-refused", "firstHop", "refused"),
                                              ("second-auth", "secondHop", "auth"),
                                              ("region", "exit", "policy")):
                    await action("test", id=ident, trusted=True)
                    last = state["nodes"][0]["last"]
                    assert last["ok"] is False and not state["nodes"][0]["stale"], last
                    assert (last.get("failedStage"), last.get("failureCode")) == (stage, code), last
                    assert not events["target"] and not events["guest"] and not errors
                    if scenario == "first-refused":
                        assert not events
                    elif scenario == "second-auth":
                        assert events == Counter(node=1, **{"auth-denied": 1})
                    else:
                        assert events["exit"] == 1
                    assert not any(mihomo._owners(p) for p in kernels)
                    print("Rejected offline speed test:", scenario, stage, code, last["timingsMs"])
                    events.clear()
            scenario = ""
            await action("test",id=ident,trusted=True)
            sample = state["nodes"][0]["last"]
            assert sample["ok"] and sample["ms"] >= 15, (sample,errors)
            assert events["node"]==events["fixed"]==4 and events["doh"]==2
            timings = sample["timingsMs"]
            for key in ("firstHop", "secondHop", "relayGreeting", "relayAuth", "relayConnect",
                        "exit", "dns", "targetTls", "total"):
                assert type(timings[key]) is int and 0 <= timings[key] <= timings["total"]
            assert sample["transport"] == "tcp"
            assert ("firstReady" in timings) == ("relayReply" in timings)
            assert not {"firstTcp", "firstQuic", "firstTls"}.intersection(timings)
            print("Offline stage intervals, ms", timings)
            print("First real local HTTPS measurement, ms:",sample["ms"],"including checks:",sample["total"])
            result = await action("prepare",name="remote",url=URI,via=ident,trusted=True)
            assert events["provider"]==1 and result["preview"]["pending"]==1
            await action("confirm",proposal=result["proposal"])
            await action("resolve",id=state["nodes"][-1]["id"],via=ident,trusted=True)
            assert state["nodes"][-1]["address"]=="9.9.9.9"
            print("Verified two-hop TLS GET, YAML import, protected DNS pin and source isolation.")
            scenario="gzip-html"
            update = await action("update",id=state["sources"][-1]["id"],via=ident,trusted=True)
            assert update["preview"]["accepted"] == 1
            await action("confirm",proposal=update["proposal"])
            print("Verified real nested TLS, gzip and text/html with a YAML body.")
            for scenario in ["redirect","login","mixed","badcert","region","lost-second"]:
                saved = service.library.path.read_bytes()
                before = events["provider"]
                attempts = events["node"]
                try:
                    if scenario=="badcert":
                        await action("prepare",name="wrong-host",url="https://badcert.example.org/",via=ident,trusted=True)
                    else:
                        await action("update",id=state["sources"][-1]["id"],via=ident,trusted=True)
                except PublicError:
                    assert service.library.path.read_bytes()==saved
                    assert events["provider"]-before == int(scenario in ("redirect", "login"))
                    if scenario=="lost-second":
                        assert events["node"] == attempts + 1, "cold failure opened additional tunnels"
                else:
                    raise AssertionError("Accepted "+scenario)
                print("Fail closed without replacing the library:",scenario)
            scenario="pause"
            request = asyncio.create_task(action("test",id=ident,trusted=True))
            await asyncio.wait_for(paused.wait(),6)
            service.cancel()
            try:
                await asyncio.wait_for(request,3)
            except PublicError:
                pass
            else:
                raise AssertionError("Cancellation lost")
            release.set()
            await asyncio.sleep(.1)
            assert not any(mihomo._owners(p) for p in set(kernels))
            assert not errors and not opened, (errors,len(opened))
            assert service.library.path.read_bytes()==saved
            print("Cancelled during HTTPS. All temporary listeners released. Counts:",dict(events))


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Smoke checks require Python assertions")
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group()
    mode.add_argument("--benchmark", choices=("serial", "batch"),
                      help="Run only the 6-node loopback benchmark with one warm-up and 3 samples.")
    mode.add_argument("--guest", action="store_true",
                      help="Run an in-memory guest against the agentless pipe and interrupt the test core.")
    mode.add_argument("--guards", action="store_true",
                      help="Inject exit and adapter faults into the isolated in-memory guest.")
    options = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="vmgate-chain-") as folder:
        asyncio.run(main(Path(folder), options.benchmark, options.guest, options.guards))
