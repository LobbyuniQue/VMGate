"""Use real loopback TCP, OS listener metadata and the production transport. No public traffic."""
import argparse
import base64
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
    relay = {"socks-auth":"socks5", "http-auth":"http-basic"}.get(mode)
    accepted = b"HTTP/1.1 200 OK\r\n\r\n"
    auth = b"Proxy-Authorization: Basic " + base64.b64encode(b"demo:sample")

    class Proxy(socketserver.StreamRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.connection.settimeout(20)
                first = read_head(self.connection)
                if not first:
                    return
                if relay:
                    # The first and second proxies are both simulated within this
                    # one loopback socket. Never open a connection to the target.
                    assert first.startswith(b"CONNECT 8.8.4.4:1080 ") and auth not in first
                    self.connection.sendall(accepted)
                    if relay == "socks5":
                        assert self.rfile.read(3) == b"\x05\x01\x02"
                        self.connection.sendall(b"\x05\x02")
                        assert self.rfile.read(13) == b"\x01\x04demo\x06sample"
                        if failure.is_set():
                            self.connection.sendall(b"\x01\x01")
                            return
                        self.connection.sendall(b"\x01\x00")
                        assert self.rfile.read(10) == b"\x05\x01\x00\x01\x08\x08\x08\x08\x01\xbb"
                        self.connection.sendall(b"\x05\x00\x00\x01" + bytes(6))
                    else:
                        second = read_head(self.connection)
                        assert second.startswith(b"CONNECT 8.8.8.8:443 ") and auth in second
                        if failure.is_set():
                            self.connection.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                            return
                        self.connection.sendall(accepted)
                elif failure.is_set():
                    if mode == "auth":
                        self.connection.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    else:
                        close.wait(20)  # The listener still exists. No reply at all.
                    return
                else:
                    self.connection.sendall(accepted)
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
            if relay:
                c.config["secondHop"] = dict(scheme=relay,host="8.8.4.4",port=1080,
                                             username="demo",password="sample")
            cfg = replace(core.Config.read(c.config), listen=address[0], guest=address[0],
                          port=address[1], regional=False)
            with patch.object(core.Config, "read", return_value=cfg), \
                    patch.object(core, "_probe", AsyncMock(return_value={"ok": True})):
                c.perform("start", {"revision": c._start_revision()})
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
                elif mode == "auth" or relay:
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
                if relay:
                    assert c.last_lock.get("failedStage") == "secondHop"
                    assert c.last_lock.get("heartbeatFailure") == "auth"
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
    for mode in ["listener"] * args.repeat + ["auth", "silent", "http-auth", "socks-auth"]:
        results.append(check(mode))
        print(json.dumps(results[-1]), flush=True)
    if args.output:
        args.output.write_text(json.dumps(results, indent=2), encoding="utf-8")
