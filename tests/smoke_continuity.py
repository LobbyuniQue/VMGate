"""Time-bounded offline endurance test using a single real loopback TCP tunnel."""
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
import link_guard


def endurance(seconds, output=None):
    finish = threading.Event()
    spacing = min(5.0, seconds / 12)

    class Counter(socketserver.StreamRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.connection.settimeout(10)
                if not read_head(self.connection):
                    return
                self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                self.connection.recv(4096)
                i = 0
                while not finish.is_set():
                    self.connection.sendall(i.to_bytes(4, "big"))
                    i += 1
                    finish.wait(spacing)

    def record(data):
        if output:
            with output.open("a", encoding="utf-8") as log:
                log.write(json.dumps(data) + "\n")
        else:
            print(json.dumps(data), flush=True)

    with tempfile.TemporaryDirectory() as tmp, LocalServer(("127.0.0.1", 0), Counter) as proxy:
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        deploy = FakeDeploy()
        counts = {"samples":0, "pulses":0}
        def check_listener(cfg):
            counts["samples"] += 1
            return link_guard.sample({**cfg, "listenIp":"127.0.0.1"})
        async def simulated_dns(session, host, qtype):
            assert host == "example.com" and qtype == "A"
            counts["pulses"] += 1
            return ["8.8.8.8"]
        deploy.link_snapshot = check_listener
        gate = Controller(tmp, deploy, background=True)
        try:
            gate.config["upstream"].update(host="127.0.0.1", port=proxy.server_address[1])
            enroll(gate)
            with socket.socket() as candidate:
                candidate.bind(("127.0.0.1", 0))
                address = candidate.getsockname()
            cfg = replace(core.Config.read(gate.config), listen=address[0], guest=address[0],
                          port=address[1], regional=False, upstream="127.0.0.1",
                          upstream_port=proxy.server_address[1])
            with patch.object(core.Config, "read", return_value=cfg), \
                    patch.object(core, "_probe", AsyncMock(return_value={"ok":True})), \
                    patch.object(core, "_dns", simulated_dns):
                gate.perform("start", {"revision":gate._start_revision()})
                with socket.create_connection(address, 8) as client:
                    client.sendall(b"CONNECT 8.8.8.8:443 HTTP/1.1\r\n\r\n")
                    assert b"200" in read_head(client)
                    client.sendall(hello(None))
                    client.settimeout(15)
                    start = time.monotonic()
                    cpu = time.process_time()
                    i, report = 0, -60
                    while True:
                        payload = b""
                        while len(payload) < 4:
                            data = client.recv(4-len(payload))
                            if not data:
                                raise AssertionError("Connection closed before the deadline")
                            payload += data
                        assert i == int.from_bytes(payload, "big")
                        i += 1
                        elapsed = time.monotonic() - start
                        if elapsed >= report + 60 or elapsed >= seconds:
                            state = gate.state()
                            assert state["status"]["active"] == 1 and state["status"]["online"]
                            rows = gate.connections()["traffic"]["rows"]
                            assert len(rows) == 1 and rows[0]["state"] == "active"
                            assert rows[0]["app"] is None and rows[0]["ip"] == "8.8.8.8"
                            assert rows[0]["firstByteMs"] is not None and rows[0]["connectMs"] is not None
                            assert rows[0]["downloaded"] >= (i-1)*4
                            record(dict(elapsed=round(elapsed, 2), packets=i, online=True, measured=rows[0]["downloaded"],
                                        checks=state["metrics"]["passed"], **counts,
                                        cpuSeconds=round(time.process_time() - cpu, 3)))
                            report = elapsed
                        if elapsed >= seconds:
                            break
                    if seconds > 20:
                        assert counts["pulses"] > seconds // (link_guard.HEARTBEAT * 2)
                    gate.perform("stop", {})
                    with contextlib.suppress(ConnectionAbortedError, ConnectionResetError):
                        assert not client.recv(1)
                    assert not gate.state()["status"]["running"]
                    assert gate.connections()["traffic"] is None
                    record(dict(elapsed=round(elapsed, 2), packets=i, online=False, stopVerified=True))
        finally:
            finish.set()
            gate.close()
            proxy.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=3600)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 86400:
        parser.error("Choose a duration from 1 to 86400 seconds")
    endurance(args.seconds, args.output)
