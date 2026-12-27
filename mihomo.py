"""VMGate's optional Windows x64 first hop. No shared daemon or management API."""
import asyncio
import ctypes
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time

import link_guard
import node_import

VERSION = "v1.19.35"
ZIP_SHA = "802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18"
EXE_SHA = "ae3ac5ffb692123e0ab06a0a2620a73381d945a5222ed9c3a843038e0c203db0"
EXE = Path(__file__).resolve().parent / "components" / "mihomo.exe"
HOST = "127.0.0.1"
MISSING = "未找到可用的 Mihomo 内核。请将 Windows x64 完整包解压到空目录，或手动选择外部代理。"
FAILED = "Mihomo 启动失败或监听不匹配，未开放出网。请核对节点和内核文件。"


def installed():
    if sys.platform != "win32" or ctypes.sizeof(ctypes.c_void_p) != 8 or not EXE.is_file():
        return False
    # All packaged workers, including direct Python entry points, must honor the
    # edition. Leftover components from an overlay extraction never promote Lite.
    app = EXE.parent.parent
    try:
        try:
            (app / "VMGate-Lite.txt").lstat()
        except FileNotFoundError:
            pass
        else:
            return False
        full = app / "VMGate-Full.txt"
        try:
            meta = full.lstat()
        except FileNotFoundError:
            # Unbundled source checkouts and isolated component tests.
            return not (app.parent / "runtime" / "python314._pth").exists()
        expected = b"VMGate Full\n"
        return (stat.S_ISREG(meta.st_mode) and not meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                and meta.st_size == len(expected) and full.read_bytes() == expected)
    except OSError:
        return False


def enabled(cfg):
    return cfg["upstream"]["scheme"] == "mihomo"


def check_route(cfg, countries):
    import core
    if not cfg.get("secondHop") or cfg.get("blockRegions") is not True or countries is None:
        raise ValueError("独立内核需要地区封锁和固定境外第二跳。")
    node = node_import.upstream(cfg["upstream"])["node"]
    from subscriptions import check_node
    try:
        if not check_node(node, countries):
            raise core.PolicyDenied("请先核对节点地址。")
    except core.Denied as exc:
        raise core.PolicyDenied(f"第一跳节点未通过地区检查。{exc}") from None
    relay = core.Hop.read(cfg["secondHop"])
    try:
        core._public_ip(relay.address, countries)
    except core.Denied as exc:
        raise core.PolicyDenied(f"固定第二跳未通过地区检查。{exc}") from None
    if (node["server"], node["port"]) == (relay.address, relay.port):
        raise ValueError("节点不能与第二跳相同。")
    return node, relay


class EntryTransport:
    """Opt-in from the embedding host only. Never parsed from a profile or URL.

    One exact TLS node over a previously authenticated local CONNECT listener.
    This is not an alternative gateway route or a selectable proxy group.
    """
    __slots__ = ("_node", "_owner", "_port", "_user", "_password")

    def __init__(self, upstream, owner, node):
        import core
        self._node = node_import.parse(node)
        if (self._node["type"] != "trojan" or not self._node.get("sni") or "network" in self._node
                or upstream.get("scheme") != "http" or upstream.get("host") != HOST
                or not upstream.get("password") or not core._credentials(upstream)
                or type(owner) is not int or owner <= 0):
            raise ValueError("前置传输需要指定的 TLS 节点与可核验的本机认证入口。")
        self._owner, self._port = owner, core._port(upstream.get("port"))
        self._user, self._password = upstream["username"], upstream["password"]
        if not self.available():
            raise ValueError("前置传输的监听身份无效。")

    def available(self):
        try:
            return _owners(self._port) == ((socket.inet_aton(HOST), self._owner),)
        except (OSError, link_guard.Unavailable, ValueError):
            return False

    def adapter(self, node, port):
        if node != self._node or port == self._port or not self.available():
            raise ValueError("前置传输的节点或本机监听已变化，拒绝启动。")
        return dict(name="VMGATE-TRANSPORT", type="http", server=HOST, port=self._port,
                    username=self._user, password=self._password, udp=False)


def _payload(node, relay, port, user, password, diagnostics=False, *, entry_transport=None):
    # A single permitted route, no provider, group, API, or automatic fallback.
    # Even a client with the per-run password can only CONNECT to this one relay.
    peer = ipaddress.ip_address(relay.address)
    if node["type"] == "socks5" and "sni" in node:
        # The pinned SOCKS adapter exposes name-cert-verify, not HTTP's sni.
        node = dict(node)
        node["name-cert-verify"] = node.pop("sni")
    proxies = [dict(node, name="VMGATE", udp=False)]
    if entry_transport is not None:
        adapter = entry_transport.adapter(node, port)
        proxies[0]["dialer-proxy"] = adapter["name"]
        proxies.append(adapter)
    match = f"AND,((NETWORK,TCP),(DST-PORT,{relay.port}),(IP-CIDR,{peer}/{peer.max_prefixlen},no-resolve)),VMGATE"
    return json.dumps({
        "port": port, "allow-lan": False, "bind-address": HOST, "mode": "rule",
        "authentication": [user + ":" + password], "log-level": "info" if diagnostics else "silent",
        "tun": {"enable": False}, "dns": {"enable": False}, "sniffer": {"enable": False},
        "find-process-mode": "off", "ipv6": peer.version == 6, "geo-auto-update": False,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "proxies": proxies, "rules": [match, "MATCH,REJECT"]
    }, separators=(",", ":")).encode()


def _job(proc):
    # x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION. Assign before providing stdin.
    from ctypes import wintypes as w
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateJobObjectW.argtypes = (ctypes.c_void_p, w.LPCWSTR)
    api.CreateJobObjectW.restype = w.HANDLE
    api.SetInformationJobObject.argtypes = (w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD)
    api.AssignProcessToJobObject.argtypes = (w.HANDLE, w.HANDLE)
    api.CloseHandle.argtypes = (w.HANDLE,)
    job = api.CreateJobObjectW(None, None)
    if not job:
        raise OSError
    limits = (w.DWORD * 36)()
    limits[4] = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if (not api.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits))
            or not api.AssignProcessToJobObject(job, int(proc._handle))):
        api.CloseHandle(job)
        raise OSError
    return lambda: api.CloseHandle(job)


@contextmanager
def _verified_image():
    # Keep the exact read-only executable open across validation and creation.
    if not installed():
        raise ValueError(MISSING)
    import msvcrt
    from ctypes import wintypes as w
    open_file = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    open_file.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE)
    open_file.restype = w.HANDLE
    if EXE.resolve(strict=True) != EXE:
        raise ValueError(MISSING)
    handle = open_file(str(EXE), 0x80000000, 1, None, 3, 0x80, None)
    if handle == w.HANDLE(-1).value:
        raise OSError
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except OSError:
        ctypes.WinDLL("kernel32").CloseHandle(w.HANDLE(handle))
        raise
    with os.fdopen(fd, "rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != EXE_SHA:
            raise ValueError("Mihomo 文件校验失败，已拒绝运行。请修复安装或把完整包重新解压到空目录。")
        yield


def validate_candidate(cfg, countries):
    """Do not overwrite a working external route with an unusable local component."""
    check_route(cfg, countries)
    try:
        with _verified_image():
            return
    except OSError:
        raise ValueError(MISSING) from None


CERTIFICATE_REJECTED = "入口证书未通过"
DIAL_REASONS = {
    "certificate": CERTIFICATE_REJECTED,
    "timeout": "入口节点超时",
    "refused": "入口拒绝连接",
    "unreachable": "入口网络不可达",
    "tls": "入口 TLS 失败",
    "quic": "入口 QUIC 失败",
    "tcp": "入口 TCP 失败",
    "kernel": "入口内核已停止",
}


def _transport(node):
    """Configured transport only. A local CONNECT says nothing about remote latency."""
    if node["type"] in ("tuic", "hysteria2"):
        return "quic"
    if node["type"] == "trojan" or node.get("tls"):
        return "tcpTls"
    return "tcp"


def _dial_issue(line):
    """Only return fixed labels. Input may contain addresses, usernames or URLs."""
    data = line.lower()
    if b"dial vmgate" not in data or b"error:" not in data:
        return None
    detail = data.partition(b"error:")[2]
    if b"x509:" in detail or b"failed to verify certificate" in detail:
        return CERTIFICATE_REJECTED
    if b"timeout" in detail or b"deadline exceeded" in detail or b"timed out" in detail:
        return DIAL_REASONS["timeout"]
    if b"connection refused" in detail or b"actively refused" in detail:
        return DIAL_REASONS["refused"]
    if b"no route to host" in detail or b"network is unreachable" in detail:
        return DIAL_REASONS["unreachable"]
    if b"tls:" in detail or b"tls handshake" in detail:
        return DIAL_REASONS["tls"]
    if b"quic:" in detail or b"quic handshake" in detail:
        return DIAL_REASONS["quic"]
    if b"dial tcp " in detail:
        return DIAL_REASONS["tcp"]
    return None


def _certificate_issue(line):
    """Only classify an explicit x509 reason. Never retain names or certificate data."""
    _, marker, reason = line.lower().partition(b"error:")[2].partition(b"x509:")
    if not marker or b"x509:" in reason:
        return None
    reason = reason.lstrip()
    if reason.startswith(b"certificate signed by unknown authority"):
        return "authority"
    if reason.startswith((b"certificate has expired", b"certificate is not yet valid")):
        return "validity"
    if ((reason.startswith(b"certificate is valid for ") and b", not " in reason)
            or reason.startswith(b"certificate is not valid for any names, but wanted to match ")
            or (reason.startswith(b"cannot validate certificate for ") and
                b"because it doesn't contain any ip sans" in reason)):
        return "name"
    return None


def _spawn(folder, diagnostics=False):
    with _verified_image():
        # Do not inherit CLASH_* overrides, proxy variables, startup hooks or a shared cache.
        env = {"SystemRoot": os.environ["SystemRoot"], "TEMP": folder, "TMP": folder,
               "USERPROFILE": folder, "LOCALAPPDATA": folder, "APPDATA": folder}
        return subprocess.Popen([str(EXE), "-d", folder, "-f", "-"], cwd=folder, env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE if diagnostics else subprocess.DEVNULL,
                                stderr=subprocess.STDOUT if diagnostics else subprocess.DEVNULL,
                                creationflags=subprocess.CREATE_NO_WINDOW)


def _owners(port):
    return tuple(link_guard._windows_listeners(ipaddress.ip_address(HOST), port))


class FirstHop:
    """One disposable process per activation or offline probe. Never restarted."""
    def __init__(self, *, on_certificate_error=None, entry_transport=None):
        self._entry_transport = entry_transport
        self._on_certificate_error = on_certificate_error
        self.transport = None
        self.certificate_issue = None
        self._first_peer = self._first_start = self._ready_at = self._reply_at = None
        self._entry_peer = self._entry_tcp_at = None
        self._tcp_pending = False
        self._issue = self._reader = None
        self._received = threading.Event()
        self.closed = threading.Event()
        self._lock = threading.Lock()
        self._job_close = self._temp = self.proc = self.config = None

    def _drain_warnings(self, pipe):
        # For offline checks only. Read bounded chunks continuously to avoid
        # blocking the child. Keep no output or remote endpoint on the object.
        with pipe:
            while True:
                raw = pipe.readline(4096)
                if not raw:
                    break
                peer = self._first_peer
                if (peer and self._ready_at is None and peer in raw and b" using VMGATE" in raw
                        and b"level=info" in raw):
                    # This event is an adapter boundary, NOT a TCP, TLS or QUIC
                    # handshake timestamp. Never keep the log line or its target.
                    self._ready_at = time.monotonic_ns()
                issue = _dial_issue(raw)
                if issue == CERTIFICATE_REJECTED and self._issue != CERTIFICATE_REJECTED:
                    self.certificate_issue = _certificate_issue(raw)
                del raw
                if issue and self._issue != CERTIFICATE_REJECTED:
                    self._issue = issue
                    self._received.set()
                    # A failed TLS verification cannot be repaired by the
                    # kernel's dial retries. Interrupt only this offline check.
                    if issue == CERTIFICATE_REJECTED and self._on_certificate_error and not self.closed.is_set():
                        self._on_certificate_error()

    def observe_first(self, writer):
        # Only the first probe tunnel in this disposable process is eligible.
        # No pending metrics from a prior port owner or a parallel DNS tunnel.
        if not self._reader or self._first_start is not None:
            return
        local = writer.get_extra_info("sockname")
        if isinstance(local, tuple) and len(local) == 2 and local[0] == HOST and type(local[1]) is int:
            self._first_peer = f"[TCP] {HOST}:{local[1]} --> ".encode("ascii")
            self._first_start = time.monotonic_ns()

    def relay_greeted(self):
        if self._first_peer is not None:
            self._reply_at = time.monotonic_ns()
            self._first_peer = None

    async def observe_transport(self):
        """Bounded sampling for the first speed-test tunnel, never for live traffic."""
        if self.transport == "quic" or not self._entry_peer or not self.proc:
            return
        for delay in (.025, .075, .15, .25, .5, 1., 2.):
            await asyncio.sleep(delay)
            if self._ready_at is not None or self._reply_at is not None or not self.alive():
                return
            if self._first_start is None:
                continue
            peer = self._entry_peer
            if not peer:
                return
            observed = await asyncio.to_thread(link_guard.entry_tcp_state, self.proc.pid, *peer)
            if not self.alive() or self._ready_at is not None or self._reply_at is not None:
                return
            if observed == "tcpConnected":
                self._entry_tcp_at = time.monotonic_ns()
                return
            self._tcp_pending |= observed == "tcpPending"

    def entry_signal(self):
        if self._first_start is None:
            return None
        if self._ready_at is not None or self._reply_at is not None:
            return "adapterReady"
        if self.transport != "quic" and self._entry_tcp_at is not None:
            return "tcpConnected"
        if self._issue == DIAL_REASONS["timeout"]:
            return "quicTimeout" if self.transport == "quic" else "dialTimeout"
        return "tcpPending" if self._tcp_pending else "notObserved"

    def first_timings(self):
        # Bound the estimate to the first response. A delayed or missing pipe
        # event cannot establish either side of the split.
        start, ready, reply = self._first_start, self._ready_at, self._reply_at
        result = {}
        if start is None:
            return result
        tcp = self._entry_tcp_at
        if (self.transport != "quic" and tcp is not None and tcp >= start
                and (ready is None or tcp <= ready) and (reply is None or tcp <= reply)):
            # First observation is an upper bound, never a TCP round trip time.
            result["entryTcp"] = (tcp - start) // 1_000_000
        if ready is None or (reply is not None and ready > reply) or ready < start:
            return result
        result["firstReady"] = (ready - start) // 1_000_000
        if reply is not None:
            result["relayReply"] = (reply - ready) // 1_000_000
        return result

    def dial_issue(self):
        if self._reader:
            self._received.wait(.05)
        return self._issue

    def alive(self, *, exit_wait=0):
        if self.closed.is_set() or self.proc is None:
            return False
        if exit_wait:
            # Windows can close the socket before signalling the process.
            # Only post-revocation diagnostics opt in to waiting.
            try:
                self.proc.wait(timeout=exit_wait)
            except subprocess.TimeoutExpired:
                pass
        return self.proc.poll() is None and not self.closed.is_set()

    @property
    def has_entry_transport(self):
        return self._entry_transport is not None

    def owns_port(self):
        try:
            return (self.alive() and _owners(self.port) == ((socket.inet_aton(HOST), self.proc.pid),)
                    and (self._entry_transport is None or self._entry_transport.available())
                    and self.alive())
        except (OSError, link_guard.Unavailable, ValueError):
            return False

    def start(self, cfg, countries, lost=None):
        node, relay = check_route(cfg, countries)
        self.transport = _transport(node)
        if not installed():
            raise ValueError(MISSING)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((HOST, 0))
                self.port = s.getsockname()[1]
            if self.port == cfg["listenPort"]:
                raise OSError
            user, secret = secrets.token_hex(12), secrets.token_hex(24)
            diagnostics = self._on_certificate_error is not None
            if diagnostics and self.transport != "quic" and self._entry_transport is None:
                self._entry_peer = (ipaddress.ip_address(node["server"]), node["port"])
            data = _payload(node, relay, self.port, user, secret, diagnostics,
                            entry_transport=self._entry_transport)
            with self._lock:
                if self.closed.is_set() or self.proc:
                    raise OSError
                self._temp = tempfile.TemporaryDirectory(prefix="VMGate-mh-")
                self.proc = _spawn(self._temp.name, diagnostics)
                self._job_close = _job(self.proc)
                if diagnostics:
                    reader = threading.Thread(target=self._drain_warnings, args=(self.proc.stdout,),
                                              name="VMGate offline diagnostics", daemon=True)
                    reader.start()
                    self._reader = reader
                with self.proc.stdin as stream:
                    stream.write(data)
            deadline = time.monotonic() + 5
            while self.alive() and time.monotonic() < deadline:
                if self.owns_port():
                    # Replace only the in-memory first hop. Preserve the original
                    # second-hop negotiation, region checks, DNS and leases.
                    up = dict(scheme="http", host=HOST, port=self.port, username=user, password=secret)
                    self.config = dict(cfg, upstream=up, _local_core=self)
                    if lost:
                        threading.Thread(target=self._watch, args=(lost,), daemon=True,
                                         name="VMGate Mihomo exit").start()
                    return self.config
                self.closed.wait(.025)
        except ValueError:
            self.close()
            raise
        except (OSError, subprocess.SubprocessError, RuntimeError):
            pass
        self.close()
        raise ValueError(FAILED)

    def _watch(self, lost):
        if self._entry_transport is None:
            self.proc.wait()
        else:
            while self.alive() and self._entry_transport.available():
                # Wake on process exit even between transport ownership checks.
                try:
                    self.proc.wait(timeout=.25)
                    break
                except subprocess.TimeoutExpired:
                    continue
        if not self.closed.is_set():
            lost()

    def close(self):
        self.closed.set()
        with self._lock:
            self._first_peer = None
            self._entry_peer = None
            self.config = None
            if self._job_close:
                self._job_close()
                self._job_close = None
            if self.proc is not None:
                if self.proc.stdin and not self.proc.stdin.closed:
                    self.proc.stdin.close()
                if self.proc.poll() is None:
                    self.proc.kill()
                # poll() can observe the exit code while Windows still holds
                # the working directory. Popen.wait() then returns its cached
                # code immediately. Wait for the actual process handle too.
                import _winapi
                if _winapi.WaitForSingleObject(int(self.proc._handle), 3000) != _winapi.WAIT_OBJECT_0:
                    raise OSError("Mihomo 退出超时，网关保持锁定。")
                self.proc.wait(timeout=3)
                if self._reader is not None:
                    self._reader.join(timeout=1)
                elif self.proc.stdout:
                    self.proc.stdout.close()
            if self._temp is not None:
                self._temp.cleanup()
                self._temp = None
