"""Local regression tests. The relay's only peer is a loopback fake upstream."""
import asyncio
import contextlib
import dataclasses
import queue
import socket
import socketserver
import ssl
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core


def hello(name):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    # OpenSSL omits SNI for literal IPs. Newer Python requires a verification target.
    tls = ssl.create_default_context().wrap_bio(incoming, outgoing, server_hostname=name or "127.0.0.1")
    with contextlib.suppress(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


def read_head(stream):
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        part = stream.recv(1)
        if not part:
            break
        head.extend(part)
    return bytes(head)


def fixture():
    return dict(listenIp="192.168.133.1", listenPort=17891, guestIp="192.168.133.2",
                upstream=dict(scheme="http", host="127.0.0.1", port=12450, username="demo", password="secret"),
                blockRegions=True)


class InnerWrites(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.writer = mock.Mock(drain=mock.AsyncMock())
        self.reader = mock.Mock(read=mock.AsyncMock(return_value=b"server handshake"))
        with mock.patch.object(ssl, "create_default_context"):
            self.stream = core.InnerTLS(self.reader, self.writer, "probe.invalid")
        self.bio = self.stream.outgoing
        self.tls = self.stream.tls

        def handshake():
            if not self.stream.incoming.pending:
                self.bio.write(b"hello")
                raise ssl.SSLWantReadError
            self.bio.write(b"finished")

        self.tls.do_handshake.side_effect = handshake
        self.tls.write.side_effect = lambda data: self.bio.write(b"record")

    async def test_request_flushes_verified_records_in_one_write(self):
        await self.stream.request(b"test")
        self.assertEqual(self.writer.write.call_args_list,
                         [mock.call(b"hello"), mock.call(b"finishedrecord")])
        self.assertEqual(self.writer.drain.await_count, 2)
        self.tls.write.assert_called_once_with(b"test")

    async def test_standalone_handshake_still_flushes(self):
        await self.stream.handshake()
        self.assertEqual(self.writer.write.call_args_list,
                         [mock.call(b"hello"), mock.call(b"finished")])
        self.tls.write.assert_not_called()

    async def test_rejected_handshake_sends_no_request(self):
        self.tls.do_handshake.side_effect = ssl.SSLCertVerificationError()
        with self.assertRaises(ssl.SSLCertVerificationError):
            await self.stream.request(b"test")
        self.tls.write.assert_not_called()
        self.writer.write.assert_not_called()


class PolicyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name, "db")
        self.file.write_text("1.1.1.1,1.1.1.1,AU\n8.8.8.8,8.8.8.8,US\n"
                             "1.2.3.4,1.2.3.4,CN\n1.2.3.5,1.2.3.5,HK\n1.2.3.6,1.2.3.6,MO\n"
                             "1.2.3.7,1.2.3.7,ZZ\n2606:4700::,2606:4700::ffff,US\n", encoding="ascii")
        self.data = core.Countries(self.file)
        self.session = core.Session(core.Config.read(fixture()))
        self.session.countries = self.data

    def test_regions_unknown_and_special_ips(self):
        self.assertEqual(core._public_ip("2606:4700::3", self.data), "2606:4700::3")
        for ip in ["1.2.3.4", "1.2.3.5", "1.2.3.6", "1.2.3.7", "1.2.3.8", "10.0.0.1",
                   "224.0.0.5", "2002:0808:0808::", "::ffff:8.8.8.8", "64:ff9b::808:808"]:
            with self.subTest(ip=ip), self.assertRaises(core.Denied):
                core._public_ip(ip, self.data)
        self.assertEqual(core._public_ip("1.2.3.4", None), "1.2.3.4")

    def test_domains_and_ambiguous_addresses(self):
        for name in ["home", "127.1", "0x7f.0x1", "fake.local", "test.hk", "x.mo.", "www.香港", "x.中國",
                     "host.macau.cn", "::ffff:1.1.1.1%bad", ".google.com", "google.com.."]:
            with self.subTest(name=name), self.assertRaises(core.Denied):
                core._hostname(name, True)
        self.assertEqual(core._hostname("WWW.EXAMPLE.COM.", True), "www.example.com")

    def test_bad_db_refused(self):
        self.file.write_text("a,b,c\n")
        with self.assertRaises(core.Denied):
            core.Countries(self.file)

    def test_mixed_dns_set_cannot_select_allowed_answer(self):
        async def dns(s, h, typ):
            return ["8.8.8.8", "1.2.3.5"] if typ == "A" else []
        with mock.patch.object(core, "_dns", dns), self.assertRaises(core.Denied):
            asyncio.run(core._resolve(self.session, "example.com"))

    def test_hostname_and_sni_must_agree(self):
        async def verify(name, sni):
            reader = asyncio.StreamReader()
            reader.feed_data(hello(sni))
            reader.feed_eof()
            return await core._secure_hello(reader, self.session, name, "8.8.8.8")
        self.assertTrue(asyncio.run(verify("example.com", "example.com")))
        for name, sni in [("example.com", "a.mo"), ("example.com", "unrelated.com"), ("8.8.8.8", "x.cn")]:
            with self.subTest(name=name, sni=sni), self.assertRaises(core.Denied):
                asyncio.run(verify(name, sni))

    def test_request_smuggling_and_authority(self):
        cases = [(b"CONNECT dns.example.com:53 HTTP/1.1", {}),
                 (b"GET http://google.com/ HTTP/1.1", {b"host": [b"other.hk"]}),
                 (b"GET http://google.com/ HTTP/1.1", {b"transfer-encoding": [b"chunked"]}),
                 (b"GET http://google.com/ HTTP/1.1", {b"content-length": [b"0", b"2"]})]
        for head, headers in cases:
            with self.subTest(head=head), self.assertRaises(core.Denied):
                core._request(head, headers)


class FakeUpstream(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(3)
        with contextlib.suppress(OSError):
            head = read_head(self.connection)
            self.server.commands.put(head)
            if not head:
                return
            if getattr(self.server, "chain", False):
                self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                head = read_head(self.connection)
                self.server.commands.put(head)
                if getattr(self.server, "reject_second", False):
                    self.connection.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    return
            self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            if b":80 HTTP/1.1" in head:
                request = read_head(self.connection)
                self.server.requests.put(request)
                self.connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            else:
                self.server.requests.put(self.connection.recv(4096))
                self.connection.sendall(b"FAKE-TLS-ACK")
                self.connection.recv(128)


class LocalServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class RelayTests(unittest.TestCase):
    def setUp(self):
        self.upstream = LocalServer(("127.0.0.1", 0), FakeUpstream)
        self.upstream.commands = queue.Queue()
        self.upstream.requests = queue.Queue()
        thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.upstream.server_close)
        self.addCleanup(self.upstream.shutdown)
        raw = fixture()
        raw["blockRegions"] = False
        raw["upstream"]["port"] = self.upstream.server_address[1]
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        config = dataclasses.replace(core.Config.read(raw), listen="127.0.0.1", guest="127.0.0.1", port=self.port)
        self.config_mock = mock.patch.object(core.Config, "read", return_value=config)
        self.config_mock.start()
        self.addCleanup(self.config_mock.stop)
        self.engine = core.Engine()
        self.addCleanup(self.engine.close)
        self.raw = raw

    def start(self, second=None):
        if second:
            self.config_mock.target.read.return_value = dataclasses.replace(
                self.config_mock.target.read.return_value, second=second)
        with mock.patch.object(core, "_probe", mock.AsyncMock(return_value={"ok": True})):
            self.engine.start(self.raw)

    def client(self):
        sock = socket.create_connection(("127.0.0.1", self.port), 2)
        sock.settimeout(2)
        self.addCleanup(sock.close)
        return sock

    def test_http_upstream_receives_pinned_ip_and_no_proxy_headers(self):
        self.start()
        sock = self.client()
        async def dns(s, h, typ):
            return ["8.8.8.8"] if typ == "A" else []
        with mock.patch.object(core, "_dns", dns):
            sock.sendall(b"GET http://example.com/a?q=1 HTTP/1.1\r\nHost: example.com\r\n"
                         b"Proxy-Authorization: Basic guestvalue\r\n\r\n")
            self.assertIn(b"200", read_head(sock))
            self.assertEqual(sock.recv(2), b"OK")
        connect = self.upstream.commands.get(timeout=1)
        self.assertIn(b"CONNECT 8.8.8.8:80 ", connect)
        self.assertNotIn(b"guestvalue", connect)
        request = self.upstream.requests.get(timeout=1)
        self.assertIn(b"GET /a?q=1 HTTP/1.1", request)
        self.assertIn(b"Host: example.com", request)
        self.assertNotIn(b"uthorization", request)

    def test_private_target_never_opens_upstream(self):
        self.start()
        sock = self.client()
        sock.sendall(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", read_head(sock))
        self.assertTrue(self.upstream.commands.empty())

    def test_two_hops_send_correct_targets_and_separate_credentials(self):
        self.upstream.chain = True
        self.start(core.Hop("http", "1.1.1.1", 8443, b"second-credential"))
        sock = self.client()
        sock.sendall(b"GET http://8.8.8.8/file HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\n")
        self.assertIn(b"200", read_head(sock))
        first, second = (self.upstream.commands.get(timeout=1) for _ in range(2))
        self.assertIn(b"CONNECT 1.1.1.1:8443 ", first)
        self.assertNotIn(b"second-credential", first)
        self.assertIn(b"CONNECT 8.8.8.8:80 ", second)
        self.assertIn(b"Proxy-Authorization: Basic second-credential", second)
        self.assertNotIn(b"ZGVtbzpzZWNyZXQ=", second)

    def test_failed_second_hop_has_no_first_hop_fallback(self):
        self.upstream.chain = True
        self.upstream.reject_second = True
        self.start(core.Hop("http", "1.1.1.1", 8443, b""))
        sock = self.client()
        sock.sendall(b"GET http://8.8.8.8/file HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\n")
        self.assertIn(b"403", read_head(sock))
        self.assertEqual(self.upstream.commands.qsize(), 2)
        self.assertTrue(self.upstream.requests.empty())

    def test_stop_closes_established_tunnel(self):
        self.start()
        sock = self.client()
        sock.sendall(b"CONNECT 8.8.8.8:443 HTTP/1.1\r\n\r\n")
        self.assertIn(b"200", read_head(sock))
        sock.sendall(hello(None))
        self.assertEqual(sock.recv(32), b"FAKE-TLS-ACK")
        self.engine.stop()
        with contextlib.suppress(ConnectionResetError, ConnectionAbortedError):
            self.assertEqual(sock.recv(1), b"")
        self.assertFalse(self.engine.status()["running"])
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", self.port), 0.5)

    def test_stop_during_probe_prevents_late_listener(self):
        entered = threading.Event()
        async def pending(session):
            entered.set()
            await asyncio.sleep(60)
        errors = []
        def start():
            try:
                self.engine.start(self.raw)
            except ValueError as exc:
                errors.append(exc)
        with mock.patch.object(core, "_probe", pending):
            th = threading.Thread(target=start)
            th.start()
            self.assertTrue(entered.wait(2))
            self.engine.stop()
            th.join(2)
        self.assertFalse(th.is_alive())
        self.assertTrue(errors)
        self.assertFalse(self.engine.status()["running"])

    def test_validation_failure_keeps_locked(self):
        self.start()
        with mock.patch.object(core, "_probe", mock.AsyncMock(side_effect=core.Denied("unreachable"))):
            with self.assertRaises(core.Denied):
                self.engine.start(self.raw)
        self.assertFalse(self.engine.status()["running"])
        self.assertTrue(self.upstream.commands.empty())


if __name__ == "__main__":
    unittest.main()
