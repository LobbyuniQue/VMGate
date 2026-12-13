"""Use real loopback TCP, OS listener metadata and the production transport. No public traffic."""
import argparse
import contextlib
from dataclasses import replace
import json
from pathlib import Path
import socket
import socketserver
import threading
import time
from unittest.mock import AsyncMock, patch

from test_expiry import Controller, FakeDeploy, LocalServer, core, enroll, hello, read_head
import link_guard
import tempfile


def check(mode):
    failure = threading.Event()
    close = threading.Event()
    samples = []

    class Proxy(socketserver.StreamRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.connection.settimeout(20)
                if not read_head(self.connection):
                    return
                if failure.is_set():
                    if mode == "auth":
                        self.connection.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    else:
                        close.wait(20)  # The listener still exists. No reply at all.
                    return
                self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                self.connection.recv(4096)
                self.connection.sendall(b"ACK")
                self.connection.recv(1)

    with tempfile.TemporaryDirectory() as tmp, LocalServer(("127.0.0.1", 0), Proxy) as proxy:
        worker = threading.Thread(target=proxy.serve_forever, args=(.01,), daemon=True)
        worker.start()
        deploy = FakeDeploy()
        def snapshot(cfg):
            began = time.perf_counter()
            mark = link_guard.sample({**cfg, "listenIp":"127.0.0.1"})
            samples.append(time.perf_counter() - began)
            return mark
        deploy.link_snapshot = snapshot
        c = Controller(tmp, deploy, background=True)
        try:
            c.config["upstream"].update(host="127.0.0.1", port=proxy.server_address[1])
            enroll(c)
            with socket.socket() as candidate:
                candidate.bind(("127.0.0.1", 0))
                address = candidate.getsockname()
            cfg = replace(core.Config.read(c.config), listen=address[0], guest=address[0],
                          port=address[1], regional=False, second=None)
            with patch.object(core.Config, "read", return_value=cfg), \
                    patch.object(core, "_probe", AsyncMock(return_value={"ok": True})):
                c.perform("start", {"revision": c.revision})
            assert c._admit() and c.state()["health"]["heartbeatActive"]
            # Simulate a stuck slow audit, with no browser running.
            with c.operation, socket.create_connection(address, 3) as client, contextlib.ExitStack() as others:
                client.sendall(b"CONNECT 8.8.8.8:443 HTTP/1.1\r\n\r\n")
                assert b"200" in read_head(client)
                client.sendall(hello(None))
                assert client.recv(3) == b"ACK"
                client.settimeout(link_guard.HEARTBEAT_LEASE + 2)
                if mode == "listener":
                    proxy.shutdown()
                start = time.perf_counter()
                failure.set()
                if mode == "listener":
                    proxy.server_close()
                elif mode == "auth":
                    fresh = others.enter_context(socket.create_connection(address, 2))
                    fresh.sendall(b"CONNECT 8.8.8.8:443 HTTP/1.1\r\n\r\n")
                try:
                    assert client.recv(1) == b""
                except (ConnectionResetError, ConnectionAbortedError):
                    pass
                elapsed = time.perf_counter() - start
                for _ in range(100):
                    if not c._admit() and not c.engine.status().get("running"):
                        break
                    time.sleep(.01)
                assert not c._admit() and not c.engine.status()["running"]
                assert not c.state()["verification"]["upstream"]["ok"]
                assert c.last_lock["level"] == "error"
                if mode == "silent":
                    assert elapsed >= link_guard.HEARTBEAT_TIMEOUT
                    assert elapsed < link_guard.HEARTBEAT_LEASE + 1
                else:
                    assert elapsed < 1.5
                with socket.socket() as new:
                    new.settimeout(.35)
                    assert new.connect_ex(address) != 0
                return dict(mode=mode, disconnectMs=round(elapsed * 1000, 2), samples=len(samples),
                            meanSampleMs=round(1000*sum(samples)/len(samples), 3), locked=True,
                            stage=c.last_lock.get("failedStage"), newConnectionDenied=True)
        finally:
            close.set()
            c.close()
            proxy.shutdown()
            worker.join(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    results = []
    for mode in ["listener"] * args.repeat + ["auth", "silent"]:
        results.append(check(mode))
        print(json.dumps(results[-1]), flush=True)
    if args.output:
        args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
