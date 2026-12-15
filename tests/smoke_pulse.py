"""Keep a G7 stream alive while selectively withholding replies on *new* sockets.

Loopback only. Uses the real controller clock, G7 listeners, HTTP/SOCKS handshakes,
and revocation. Simulate guest pairing, DNS, preflight and the exit HTTPS payload.
"""
import argparse
import contextlib
from dataclasses import replace
import json
from pathlib import Path
import socket
import socketserver
import tempfile
import threading
import time
from unittest.mock import AsyncMock, patch

from test_expiry import Controller, FakeDeploy, LocalServer, core, enroll, hello, read_head
from test_transparent import LOCAL, SITE, OK, packet, receive
from experimental.g7_console import G7Controller, PairedWebEngine
import link_guard


class LocalG7(PairedWebEngine):
    ports = (0, 0, 0)

    def _check_listener(self, session):
        assert session.config.listen == session.config.guest == session.config.upstream == LOCAL
        assert session.config.regional and session.config.second.scheme == "socks5"


class Monitor(Controller):
    _heartbeat_lead = G7Controller._heartbeat_lead


def check(mode):
    stop, ready, fault = threading.Event(), threading.Event(), threading.Event()
    stalled = []
    errors = []

    class Peer(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(16)
            try:
                head = read_head(sock)
                if not head:
                    return
                assert head.startswith(b"CONNECT 8.8.4.4:1080 ")
                silent = fault.is_set()
                if silent and mode in ("firstHop", "prepared"):
                    stalled.append(time.monotonic())
                    stop.wait(15)
                    return
                sock.sendall(OK)
                assert receive(sock, 3) == b"\x05\x01\x00"
                if silent and mode == "secondHop":
                    stalled.append(time.monotonic())
                    stop.wait(15)
                    return
                sock.sendall(b"\x05\x00")
                if active.is_set():
                    ready.set()
                request = receive(sock, 10)
                assert request[:4] == b"\x05\x01\x00\x01" and request[8:] == b"\x01\xbb"
                sock.sendall(b"\x05\x00\x00\x01" + bytes(6))
                if request[4:8] == socket.inet_aton("8.8.8.8"):
                    assert sock.recv(4096)
                    sock.sendall(b"ACK")
                    sock.recv(1)
                else:
                    assert request[4:8] == socket.inet_aton(core.RESOLVER_IP)
                    if silent:
                        stalled.append(time.monotonic())
                        stop.wait(15)
                        return
                    # At least one prepared connection can still complete the check.
                    if not stop.wait(1.0):
                        sock.sendall(b"Y")
            except (OSError, EOFError):
                pass
            except Exception as exc:
                errors.append(type(exc).__name__)

    async def preflight(session):
        session.exit_marker = b"fixture"
        return dict(ok=True, exitCountry="US")

    async def check_exit(session):
        reader, writer = await core._tunnel(session, core.RESOLVER_IP, 443)
        try:
            assert await reader.readexactly(1) == b"Y"
            session.exit_marker = b"fixture"
            return "US"
        finally:
            session.drop(writer)

    active = threading.Event()
    with tempfile.TemporaryDirectory() as tmp, LocalServer((LOCAL, 0), Peer) as proxy:
        thread = threading.Thread(target=proxy.serve_forever, args=(.01,), daemon=True)
        thread.start()
        deploy = FakeDeploy()
        deploy.link_snapshot = lambda cfg: link_guard.sample(dict(cfg, listenIp=LOCAL))
        gate = Monitor(tmp, deploy, LocalG7)
        try:
            gate.config["upstream"].update(host=LOCAL, port=proxy.server_address[1])
            gate.config["secondHop"] = dict(scheme="socks5", host="8.8.4.4", port=1080,
                                             username="", password="")
            enroll(gate)
            config = replace(core.Config.read(gate.config), listen=LOCAL, guest=LOCAL)
            with patch.object(core.Config, "read", return_value=config), \
                    patch.object(core, "_probe", preflight), patch.object(core, "_verify_exit", check_exit), \
                    patch.object(core, "_query_both", AsyncMock(return_value=("8.8.8.8",))):
                gate.perform("start", {"revision": gate._start_revision()})
                ports = gate.engine.status()["ingressPorts"]
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
                    dns.settimeout(2)
                    dns.sendto(packet(), (LOCAL, ports["dns"]))
                    assert dns.recv(512).endswith(socket.inet_aton(LOCAL))
                with gate.operation, socket.create_connection((LOCAL, ports["tls"]), 2) as client:
                    client.sendall(hello(SITE))
                    assert receive(client, 3) == b"ACK"
                    active.set()
                    if mode in ("prepared", "manual"):
                        assert ready.wait(6)
                    began = time.monotonic()
                    if mode == "manual":
                        # This is deliberately inside the busy operation lock.
                        gate.perform("stop", {})
                    else:
                        fault.set()
                    client.settimeout(14)
                    with contextlib.suppress(ConnectionAbortedError, ConnectionResetError):
                        assert not client.recv(1)
                    end = time.monotonic()
                    for _ in range(100):
                        if not gate._admit() and not gate.engine.status()["running"]:
                            break
                        time.sleep(.01)
                    assert not gate._admit() and not gate.engine.status()["running"]
                    if mode == "manual":
                        assert "手动断网" in gate.last_lock["message"]
                        assert end - began < 1
                        stage = "manual"
                    else:
                        assert gate.last_lock.get("heartbeatFailure") == "timeout", gate.last_lock
                        stage = gate.last_lock["failedStage"]
                        assert stage == ("firstHop" if mode == "prepared" else mode), stage
                        assert stalled
                        assert end - began < link_guard.HEARTBEAT_LEASE + .35
                    assert not errors, errors
                    for port in ports.values():
                        with socket.socket() as new:
                            new.settimeout(.2)
                            assert new.connect_ex((LOCAL, port)) != 0
                    return dict(mode=mode, stage=stage, locked=True, newConnectionDenied=True,
                                disconnectMs=round((end - began) * 1000, 2),
                                stalledMs=round((end - stalled[0]) * 1000, 2) if stalled else None)
        finally:
            stop.set()
            gate.close()
            proxy.shutdown()
            thread.join(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--mode", choices=("manual", "prepared", "firstHop", "secondHop", "exit"))
    args = parser.parse_args()
    results = []
    for _ in range(args.repeat):
        for mode in ([args.mode] if args.mode else ("manual", "prepared", "firstHop", "secondHop", "exit")):
            results.append(check(mode))
            print(json.dumps(results[-1]), flush=True)
    if args.output:
        args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
