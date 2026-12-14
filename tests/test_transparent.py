"""Socket-level acceptance checks. Every socket peer is on loopback.
The two proxy hops, resolved targets, geo fixture and host identity are simulated.
"""
import asyncio
import contextlib
import dataclasses
import queue
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
from experimental import web_gateway as web
from test_core import hello, read_head, fixture
from test_strict_core import with_ech

LOCAL = "127.0.0.1"
SITE = "assets.example.org"
OK = b"HTTP/1.1 200 OK\r\n\r\n"
TLS_OK = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\n"
GET = b"GET /lab?q=1 HTTP/1.1\r\nHost: assets.example.org\r\n\r\n"


def packet(host=SITE, typ=1):
    name = b"".join(bytes([len(label)]) + label.encode() for label in host.split("."))
    return web.HEADER.pack(17, 256, 1, 0, 0, 0) + name + struct.pack("!BHH", 0, typ, 1)


def receive(s, n):
    data = bytearray()
    while len(data) < n:
        block = s.recv(n-len(data))
        if not block:
            raise EOFError
        data.extend(block)
    return bytes(data)


class LocalUpstream(socketserver.ThreadingTCPServer):
    daemon_threads = True


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        with contextlib.suppress(ConnectionError, EOFError, TimeoutError, ssl.SSLError):
            self.respond()

    def respond(self):
        s = self.request
        s.settimeout(4)
        lab = self.server
        first = read_head(s)
        lab.requests.put(first)
        if not first.startswith(b"CONNECT 8.8.4.4:1080 "):
            return
        s.sendall(OK)
        second = read_head(s)
        lab.requests.put(second)
        if lab.fail:
            s.sendall(b"HTTP/1.1 407 Unauthorized\r\n\r\n")
            return
        s.sendall(OK)
        if second.startswith(b"CONNECT 8.8.8.8:443 "):
            if lab.ctx:
                with lab.ctx.wrap_socket(s, server_side=True) as tls:
                    lab.requests.put(read_head(tls))
                    tls.sendall(TLS_OK+b"secure")
                    # Send close_notify for Schannel clients before closing TCP.
                    with contextlib.suppress(OSError):
                        tls.unwrap().close()
            else:
                data = receive(s, 5)
                lab.requests.put(data + receive(s, int.from_bytes(data[3:], "big")))
                s.sendall(b"ACK")
                s.recv(1)
        elif second.startswith(b"CONNECT 8.8.8.8:80 "):
            lab.requests.put(read_head(s))
            s.sendall(OK+b"welcome")


class LabEngine(web.WebEngine):
    ports = (0, 0, 0)

    async def _bind(self, session):
        if session.config.listen != LOCAL or session.config.upstream != LOCAL:
            raise AssertionError("lab is loopback-only")
        return await super()._bind(session)


class TransparentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        db = self.root/"regions.csv"
        db.write_text("8.8.4.4,8.8.4.4,US\n8.8.8.8,8.8.8.8,US\n"
                      "1.2.3.4,1.2.3.4,CN\n1.2.3.5,1.2.3.5,HK\n1.2.3.6,1.2.3.6,MO\n"
                      "2606:4700::1,2606:4700::1,HK\n", "ascii")
        self.proxy = LocalUpstream((LOCAL, 0), Handler)
        self.proxy.requests = queue.Queue()
        self.proxy.fail, self.proxy.ctx = False, None
        self.addCleanup(self.proxy.server_close)
        threading.Thread(target=self.proxy.serve_forever, args=(.01,), daemon=True).start()
        self.addCleanup(self.proxy.shutdown)
        cfg = fixture()
        cfg["upstream"]["port"] = self.proxy.server_address[1]
        cfg["secondHop"] = dict(host="8.8.4.4", port=1080, scheme="http")
        self.cfg = dataclasses.replace(core.Config.read(cfg), listen=LOCAL, guest=LOCAL)
        self.engine = LabEngine(data_path=db)
        self.addCleanup(self.engine.close)
        self.admit, self.paired = True, True
        self.failure = queue.Queue()
        self.engine.admit_gate = lambda: self.admit
        self.engine.peer_gate = lambda: self.paired
        self.engine.link_failure = lambda *args: self.failure.put(args)
        self.targets = ("8.8.8.8",)

        async def answers(session, name):
            return self.targets
        self.enterContext(mock.patch.object(core, "_query_both", answers))
        self.enterContext(mock.patch.object(core, "_probe", mock.AsyncMock(
            return_value={"ok": True, "exitCountry": "US"})))
        self.start()

    def start(self):
        with mock.patch.object(core.Config, "read", return_value=self.cfg):
            self.engine.start({})
        self.group = self.engine._session.server
        self.ports = {key:self.group.port(key) for key in self.group.tcp}

    def client(self, key):
        return self.enterContext(socket.create_connection((LOCAL, self.ports[key]), 2))

    def query(self, name=SITE, typ=1, tcp=False):
        msg = packet(name, typ)
        if tcp:
            s = self.client("dns")
            s.sendall(len(msg).to_bytes(2, "big")+msg)
            return receive(s, int.from_bytes(receive(s, 2), "big"))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.connect((LOCAL, self.ports["dns"]))
            s.send(msg)
            return s.recv(1232)

    def request(self, data=GET):
        with self.client("http") as s:
            s.sendall(data)
            return read_head(s)

    def assertClosed(self, s):
        try:
            self.assertEqual(s.recv(8), b"")
        except (ConnectionAbortedError, ConnectionResetError):
            pass

    def assertLocked(self):
        self.assertFalse(self.engine.status()["running"])
        self.assertFalse(self.group.leases)
        for port in self.ports.values():
            with socket.socket() as s:
                s.settimeout(.5)
                self.assertNotEqual(s.connect_ex((LOCAL, port)), 0)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(.2)
            udp.sendto(packet(), (LOCAL, self.ports["dns"]))
            with self.assertRaises((TimeoutError, ConnectionResetError, ConnectionRefusedError)):
                udp.recv(512)

    def test_dns(self):
        """DNS · 两种传输只返回隔离入口地址"""
        for tcp in (False, True):
            reply = self.query(tcp=tcp)
            self.assertEqual(reply[-4:], socket.inet_aton(LOCAL))
            self.assertEqual(web.HEADER.unpack_from(reply), (17, 0x8180, 1, 1, 0, 0))
        for typ in (28, 64, 65):
            self.assertEqual(web.HEADER.unpack_from(self.query(typ=typ))[3], 0)
        self.assertEqual(self.query(typ=16)[3]&15, 5)

    def test_http(self):
        """HTTP · 无系统代理的源站请求经两跳转发"""
        self.query()
        s = self.client("http")
        s.sendall(GET)
        self.assertEqual(read_head(s), OK)
        self.assertEqual(receive(s, 7), b"welcome")
        self.assertTrue(self.proxy.requests.get(timeout=1).startswith(b"CONNECT 8.8.4.4:1080 "))
        self.assertTrue(self.proxy.requests.get(timeout=1).startswith(b"CONNECT 8.8.8.8:80 "))
        self.assertIn(b"GET /lab?q=1 HTTP/1.1", self.proxy.requests.get(timeout=1))

    def test_https(self):
        """HTTPS · 临时测试证书完成 TLS 握手与响应"""
        openssl = None
        if sys.platform == "win32":
            binary = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
            if binary.is_file():
                openssl = str(binary)
        else:
            openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("本机缺少可用于生成一次性测试证书的 OpenSSL")
        key, cert = self.root/"local.key", self.root/"local.pem"
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", key, "-out", cert, "-subj", "/CN="+SITE,
                        "-addext", "subjectAltName=DNS:"+SITE], check=True, capture_output=True,
                       timeout=12, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.proxy.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.proxy.ctx.load_cert_chain(cert, key)
        self.query()
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cafile=str(cert))
        with client.wrap_socket(self.client("tls"), server_hostname=SITE) as s:
            s.sendall(GET)
            self.assertEqual(read_head(s), TLS_OK)
            self.assertEqual(receive(s, 6), b"secure")

    def test_regions(self):
        """地区 · 大陆、香港、澳门和未知地区均阻断"""
        for suffix in ("cn", "hk", "mo"):
            self.assertEqual(self.query("sample."+suffix)[3]&15, 5)
        for target in ("1.2.3.4", "1.2.3.5", "1.2.3.6", "1.2.3.7", "10.1.2.3", "2606:4700::1"):
            self.targets = ("8.8.8.8", target)
            self.assertEqual(self.query()[3]&15, 5, target)
        self.assertFalse(self.group.leases)
        self.assertTrue(self.proxy.requests.empty())

    def test_release_table(self):
        """地区 · 用正式地区库验证三地拦截和损坏锁定"""
        self.engine.stop()
        source = core.geodb.path_for(Path(core.__file__).parent)
        db = self.root/"country.vmg"
        if source.suffix == ".vmg":
            db.write_bytes(source.read_bytes())
        else:
            db.write_bytes(core.geodb.compile_csv(source))
        self.engine._path = db
        self.start()
        for address in ("1.0.1.0", "1.32.192.0", "17.91.136.0"):
            self.targets = (address,)
            self.assertEqual(self.query()[3]&15, 5, address)
        self.targets = ("8.8.8.8",)
        self.assertEqual(self.query()[-4:], socket.inet_aton(LOCAL))
        self.assertTrue(self.proxy.requests.empty())
        self.engine.stop()
        db.write_bytes(b"not a database")
        with self.assertRaises(core.Denied):
            self.start()
        self.assertFalse(self.engine.status()["running"])

    def test_recheck(self):
        """地区 · 连接前重查，解析变化不能沿用旧决定"""
        self.query()
        self.targets = ("1.2.3.5",)
        self.assertIn(b"403", self.request())
        self.assertTrue(self.proxy.requests.empty())

    def test_lease(self):
        """域名 · 未查询、过期和跨会话记录失效"""
        self.assertIn(b"403", self.request())
        self.query()
        self.group.leases[SITE] = 0
        self.assertIn(b"403", self.request())
        self.query()
        self.engine.stop()
        self.start()
        self.assertIn(b"403", self.request())
        self.assertTrue(self.proxy.requests.empty())

    def test_tls_names(self):
        """TLS · 缺失主机名、ECH 和未授权主机被拒绝"""
        self.query()
        for msg in (hello(None), hello("other.example.org"), with_ech(SITE, b"opaque")):
            s = self.client("tls")
            s.sendall(msg)
            self.assertClosed(s)
        self.assertTrue(self.proxy.requests.empty())

    def test_no_explicit(self):
        """协议 · 禁止显式代理、跨域请求和歧义 Host"""
        self.query()
        for data in (GET.replace(b"/lab", b"http://assets.example.org/lab"),
                     GET.replace(b"/lab", b"//other.example.org"),
                     GET.replace(b"Host:", b"Host: assets.example.org\r\nHost:"),
                     b"CONNECT assets.example.org:443 HTTP/1.1\r\n\r\n"):
            self.assertIn(b"403", self.request(data))
        self.assertTrue(self.proxy.requests.empty())

    def open_stream(self):
        self.query()
        s = self.client("tls")
        msg = hello(SITE)
        s.sendall(msg)
        self.assertEqual(receive(s, 3), b"ACK")
        self.proxy.requests.get(timeout=1)
        self.proxy.requests.get(timeout=1)
        self.assertEqual(self.proxy.requests.get(timeout=1), msg)
        return s

    def test_lock(self):
        """断线 · 主动锁网终止旧连接并关闭所有入口"""
        s = self.open_stream()
        self.engine.stop()
        self.assertClosed(s)
        self.assertLocked()

    def test_auth(self):
        """断线 · 第二跳拒绝认证后整组锁定"""
        s = self.open_stream()
        self.proxy.fail = True
        with contextlib.suppress(ConnectionError):
            self.request()
        self.assertEqual(self.failure.get(timeout=2), ("secondHop", "auth"))
        self.assertClosed(s)
        self.assertLocked()

    def test_busy(self):
        """启动 · 端口冲突时不开放任何入口"""
        self.engine.stop()
        with socket.socket() as other:
            other.bind((LOCAL, 0))
            other.listen()
            self.engine.ports = (0, other.getsockname()[1], 0)
            with self.assertRaises(core.Denied):
                self.start()
        self.assertFalse(self.engine.status()["running"])

    def test_incomplete(self):
        """启动 · 地区保护关闭或缺少身份检查时拒绝开启"""
        self.engine.stop()
        self.cfg = dataclasses.replace(self.cfg, regional=False)
        with self.assertRaises(core.Denied):
            self.start()
        self.cfg = dataclasses.replace(self.cfg, regional=True)
        self.engine.peer_gate = None
        with self.assertRaises(core.Denied):
            self.start()
        self.assertFalse(self.engine.status()["running"])

    def test_expired_admission(self):
        """断线 · 无新请求时，准入过期也中断已有连接"""
        s = self.open_stream()
        self.admit = False
        self.assertEqual(self.failure.get(timeout=2), ("firstHop", "ingress"))
        self.assertClosed(s)
        self.assertLocked()

    def test_identity(self):
        """身份 · 来宾配对失效后不能继续传输"""
        s = self.open_stream()
        self.paired = False
        with contextlib.suppress(ConnectionError):
            self.request()
        self.assertEqual(self.failure.get(timeout=2), ("firstHop", "ingress"))
        self.assertClosed(s)
        self.assertLocked()

    def test_listener(self):
        """断线 · 任一个入口意外消失时停止其余入口"""
        s = self.open_stream()
        self.engine._loop.call_soon_threadsafe(self.group.tcp["http"].close)
        self.assertEqual(self.failure.get(timeout=2), ("firstHop", "ingress"))
        self.assertClosed(s)
        self.assertLocked()

    def test_guarded_scope(self):
        """启动 · 拒绝将实验服务绑定到真实网卡"""
        self.engine.stop()
        self.cfg = dataclasses.replace(self.cfg, listen="192.168.200.1")
        with self.assertRaisesRegex(core.Denied, "仅开放隔离实验"):
            self.start()
        self.assertFalse(self.engine.status()["running"])

    def test_lease_bound(self):
        """DNS · 限制解析记录数量，锁定后清除"""
        with mock.patch.object(web, "MAX_LEASES", 2):
            for i in range(3):
                self.query(str(i)+".example.org")
            self.assertEqual(list(self.group.leases), ["1.example.org", "2.example.org"])
        self.engine.stop()
        self.assertFalse(self.group.leases)

    def test_query_format(self):
        """DNS · 拒绝多问题、压缩指针和截断报文"""
        valid = packet()
        for data in (valid[:15], valid+b"!", valid[:5]+b"\2"+valid[6:],
                     valid[:12]+b"\xc0\x0c"+valid[-4:]):
            with self.assertRaises(ValueError):
                web.question(data)


if __name__ == "__main__":
    unittest.main()
