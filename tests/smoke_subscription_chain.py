"""Opt-in, Windows full-package loopback integration; never use a live provider.

The official Mihomo binary connects only to an async SOCKS fixture on this
machine. Both SOCKS authentications and nested TLS run over actual sockets.
Only the first outbound's transport address is substituted. The test CA lives
in this process; no key, certificate, or profile enters the operating system.
"""
import asyncio
from collections import Counter
import gzip
import importlib.util
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import core
import mihomo
from node_service import NodeService, PublicError
import settings

spec = importlib.util.spec_from_file_location("local_hops", Path(__file__).with_name("smoke_mihomo.py"))
local_hops = importlib.util.module_from_spec(spec)
spec.loader.exec_module(local_hops)

HOST = "127.0.0.1"
PROVIDER = "provider.example.org"
URI = "https://" + PROVIDER + "/offline?key=sample"
TARGET = "example.com"
NODES = "socks5://primary:node-only@9.9.9.9:1234#Local"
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


async def rejected_first_certificate(tmp, tls):
    """Feed the real kernel a provider's opt-in upgrade. TLS must fail before application data."""
    names, accepted, ports = [], [], []
    tls.set_servername_callback(lambda sslobj, name, ctx: names.append(name))
    async def invalid(reader, writer):
        accepted.append(True)
        writer.close()
    service = NodeService(tmp / "bad-entry")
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
    proposal = command("prepare", text=raw, name="strict", forceVerify=True)
    assert proposal["preview"]["verifiedOnUse"] == 1
    command("confirm", proposal=proposal["proposal"])
    async with await asyncio.start_server(invalid, HOST, 0, ssl=tls) as server:
        port = server.sockets[0].getsockname()[1]
        payload = mihomo._payload
        def local(node, *args):
            assert node["server"] == "9.9.9.9" and node["sni"] == PROVIDER
            assert not node.get("skip-cert-verify")
            ports.append(args[1])
            return payload(dict(node, server=HOST, port=port), *args)
        with patch.object(mihomo, "_payload", local):
            await asyncio.to_thread(command, "test", id=state["nodes"][0]["id"])
        last = state["nodes"][0]["last"]
        assert not last["ok"] and names and set(names) == {PROVIDER} and not accepted, (last, len(names))
        assert last["reason"] == "入口证书未通过", last
        assert not any(mihomo._owners(port) for port in ports)
        print("Real Mihomo rejected untrusted Trojan TLS before application data; SNI intact:",last["reason"])
    tls.set_servername_callback(None)


async def main(tmp):
    assert mihomo.installed()
    server_tls, client_tls = contexts(tmp)
    await rejected_first_certificate(tmp, server_tls)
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
                peer = await local_hops.accept_socks(reader, writer, b"primary", b"node-only")
                assert peer == local_hops.RELAY
                events["node"] += 1
                if mode == "lost-second":
                    return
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
                    assert qname in {TARGET, PROVIDER, "edge.example.org", "badcert.example.org"}
                    ip = "9.9.9.9" if qname != TARGET else "8.8.4.4"
                    question = dict(name=qname, type=qtype)
                    records = [dict(question, data=ip)] if qtype == 1 else []
                    if mode=="mixed" and qname==PROVIDER and qtype==1:
                        records.append(dict(question, data="114.114.114.114"))
                    media = "application/dns-json"
                    body = json.dumps(dict(Question=[question], Answer=records, TC=False, Status=0)).encode()
                    events["doh"] += 1
                elif host == core.TRACE_NAME:
                    assert address == core.RESOLVER_IP and target=="/cdn-cgi/trace"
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

    proposal = await action("prepare",name="offline",text=NODES)
    await action("confirm",proposal=proposal["proposal"])
    ident = state["nodes"][0]["id"]
    async with await asyncio.start_server(emulator,HOST,0) as server:
        port = server.sockets[0].getsockname()[1]
        real = mihomo._payload
        connect = asyncio.open_connection

        def local(node, *args):
            assert node == dict(local_hops.UP, server="9.9.9.9")
            kernels.append(args[1])
            return real(dict(node,server=HOST,port=port), *args)

        async def loopback(host, port, *args, **kwargs):
            assert host == HOST and port in kernels
            return await connect(host, port, *args, **kwargs)

        with (patch.object(mihomo,"_payload",local), patch.object(asyncio,"open_connection",loopback),
              patch.object(ssl,"create_default_context",return_value=client_tls)):
            await action("test",id=ident)
            sample = state["nodes"][0]["last"]
            assert sample["ok"] and sample["ms"] >= 15, (sample,errors)
            assert events["node"]==events["fixed"]==4 and events["doh"]==2
            print("First real local HTTPS measurement, ms:",sample["ms"],"including checks:",sample["total"])
            result = await action("prepare",name="remote",url=URI,via=ident)
            assert events["provider"]==1 and result["preview"]["pending"]==1
            await action("confirm",proposal=result["proposal"])
            await action("resolve",id=state["nodes"][-1]["id"],via=ident)
            assert state["nodes"][-1]["address"]=="9.9.9.9"
            print("Verified two-hop TLS GET, YAML import, protected DNS pin and source isolation.")
            scenario="gzip-html"
            update = await action("update",id=state["sources"][-1]["id"],via=ident)
            assert update["preview"]["accepted"] == 1
            await action("confirm",proposal=update["proposal"])
            print("Verified real nested TLS, gzip and text/html with a YAML body.")
            for scenario in ["redirect","login","mixed","badcert","region","lost-second"]:
                saved = service.library.path.read_bytes()
                before = events["provider"]
                attempts = events["node"]
                try:
                    if scenario=="badcert":
                        await action("prepare",name="wrong-host",url="https://badcert.example.org/",via=ident)
                    else:
                        await action("update",id=state["sources"][-1]["id"],via=ident)
                except PublicError:
                    assert service.library.path.read_bytes()==saved
                    assert events["provider"]-before == int(scenario in ("redirect", "login"))
                    if scenario=="lost-second":
                        assert events["node"] == attempts + 1, "cold failure opened additional tunnels"
                else:
                    raise AssertionError("Accepted "+scenario)
                print("Fail closed without replacing the library:",scenario)
            scenario="pause"
            request = asyncio.create_task(action("test",id=ident))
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
    with tempfile.TemporaryDirectory(prefix="vmgate-chain-") as folder:
        asyncio.run(main(Path(folder)))
