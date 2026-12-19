"""DNS-directed HTTP/S ingress, not a router or an open recursive resolver.

One address per isolated guest. Only the shared core may open upstream sockets.
A short DNS lease is necessary but never sufficient to authorize a web flow.
"""
import asyncio
from collections import OrderedDict
import ipaddress
import socket
import struct
import time
import core


TTL = 30
MAX_LEASES = 512
MAX_PENDING = 24
HEADER = struct.Struct("!6H")
DNS_BUDGET = 7.0
TCP_BUDGET = 8.0
DNS_WRITE_MARGIN = .25


def domain(value):
    target = core._hostname(value, True)
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return target
    raise core.PolicyDenied("透明入口要求可核对的域名")


def question(data):
    """Accept one plain IN question, optionally followed by one EDNS0 OPT."""
    if not 17 <= len(data) <= 1232:
        raise ValueError
    ident, flags, qd, an, ns, ar = HEADER.unpack_from(data)
    # RFC 6840 §5.7: AD on a query signals client support, not proof.
    # Only RD is echoed below. Never assert AD on a synthetic answer.
    if flags & ~0x0130 or (qd, an, ns) != (1, 0, 0) or ar > 1:
        raise ValueError
    i = 12
    labels = []
    while i < len(data) and data[i]:
        length = data[i]
        label = data[i+1:i+1+length]
        if length > 63 or len(label) != length or b"." in label:
            raise ValueError
        labels.append(label.decode("ascii"))
        i += length + 1
    if not labels or i >= 267 or i+5 > len(data):
        raise ValueError
    qtype, qclass = struct.unpack_from("!HH", data, i+1)
    i += 5
    if qclass != 1:
        raise ValueError
    if ar:
        if len(data) < i+11:
            raise ValueError
        root, typ, size, meta, rdlen = struct.unpack_from("!BHHIH", data, i)
        if root or typ != 41 or meta & ~0x8000 or len(data) != i+11+rdlen:
            raise ValueError
    elif len(data) != i:
        raise ValueError
    return ident, flags & 0x0100, ".".join(labels), qtype, data[12:i]


def origin_request(head, headers):
    parts = head.split(b" ")
    hosts = headers.get(b"host", [])
    if (len(parts) != 3 or not parts[1].startswith(b"/") or parts[1].startswith(b"//")
            or len(hosts) != 1 or parts[0] == b"CONNECT"):
        raise core.Denied("透明入口只接受带唯一 Host 的源站请求")
    host, port = core._destination(hosts[0].decode("ascii"), 80)
    host = domain(host)
    if port != 80:
        raise core.Denied("明文请求只支持 80 端口")
    parts[1] = b"http://" + host.encode("ascii") + parts[1]
    return core._request(b" ".join(parts), headers)


class _Datagrams(asyncio.DatagramProtocol):
    def __init__(self, group):
        self.group = group

    def datagram_received(self, data, peer):
        self.group.submit(peer, data)

    def connection_lost(self, exc):
        if self.group.ready:
            self.group.fail()


class Ingress:
    answer_ttl = TTL

    def __init__(self, engine, session):
        self.engine, self.session = engine, session
        self.tcp, self.leases = {}, OrderedDict()
        self.udp = None
        self.ready = False
        self.pending = 0
        self.dns_timeouts = 0
        self.timer = None
        self.active_once = False
        self.bound_at = None

    def valid(self, peer):
        s = self.session
        if not self.ready or s is not self.engine._session or s.closed or not peer or peer[0] != s.config.guest:
            return False
        try:
            if self.engine.admit_gate() and self.engine.peer_gate():
                self.active_once = True
                return True
        except Exception:
            self.fail()
            return False
        if self.active_once:
            self.fail()
        return False

    def watchdog(self):
        # The controller only grants admission after Engine.start returns.
        if not self.ready:
            return
        try:
            if not self.is_serving():
                return self.fail()
            if self.engine.admit_gate():
                self.active_once = True
            elif self.active_once or time.monotonic() - self.bound_at >= 3:
                return self.fail()
        except Exception:
            return self.fail()
        self.timer = asyncio.get_running_loop().call_later(.15, self.watchdog)

    def fail(self):
        self.engine._lost_proxy(self.session, "firstHop", "ingress")

    def authorized(self, host):
        if self.leases.get(host, 0) <= time.monotonic():
            raise core.PolicyDenied("未取得本次会话的域名解析记录，已拒绝")

    async def answer(self, data, peer, *, deadline=None):
        loop = asyncio.get_running_loop()
        limit = loop.time() + DNS_BUDGET
        if deadline is not None:
            limit = min(limit, deadline)
        if not self.valid(peer):
            return
        try:
            seq, rd, name, typ, query = question(data)
        except (ValueError, struct.error):
            return
        code, address = 0, None
        try:
            target = domain(name)
            if typ == 1:
                if loop.time() >= limit:
                    raise TimeoutError
                async with asyncio.timeout_at(limit):
                    # Mixed A/AAAA sets must pass as a whole, including here.
                    await core._resolve(self.session, target)
                # Reject a late result even if the event loop ran the resolver
                # callback before its overdue timeout callback.
                if loop.time() >= limit:
                    raise TimeoutError
                if not self.valid(peer):
                    return
                self.leases[target] = time.monotonic() + TTL
                self.leases.move_to_end(target)
                if len(self.leases) > MAX_LEASES:
                    self.leases.popitem(last=False)
                address = socket.inet_aton(self.session.config.listen)
            elif typ not in (28, 64, 65):
                code = 5
        except core.PolicyDenied:
            code = 5
        except TimeoutError:
            self.dns_timeouts += 1
            code = 2
        except (ValueError, OSError, EOFError):
            code = 2
        if not self.valid(peer):
            return
        response = HEADER.pack(seq, 0x8080 | rd | code, 1, int(bool(address)), 0, 0) + query
        if address:
            response += struct.pack("!HHHIH", 0xc00c, 1, 1, self.answer_ttl, 4) + address
        return response

    def submit(self, peer, data):
        if self.pending >= MAX_PENDING or not self.valid(peer) or len(data) > 1232:
            return

        deadline = asyncio.get_running_loop().time() + DNS_BUDGET

        async def send():
            response = await self.answer(data, peer, deadline=deadline)
            if response and self.valid(peer):
                self.udp.sendto(response, peer)

        self.pending += 1
        task = asyncio.create_task(send())
        self.session.tasks.add(task)

        def done(t):
            self.pending -= 1
            self.session.tasks.discard(t)
            if not t.cancelled() and t.exception() is not None and self.ready:
                self.fail()

        task.add_done_callback(done)

    def accept(self, reader, writer):
        if not self.valid(writer.get_extra_info("peername")):
            core._abort(writer)
            return
        self.engine._accept(self.session, reader, writer)

    def port(self, name):
        return self.tcp[name].sockets[0].getsockname()[1]

    async def bind(self, ports):
        address = self.session.config.listen
        def exclusive(kind, port):
            sock = socket.socket(socket.AF_INET, kind)
            try:
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                sock.bind((address, port))
                sock.setblocking(False)
                return sock
            except BaseException:
                sock.close()
                raise

        pending = None
        try:
            for name, port in zip(("http", "tls", "dns"), ports, strict=True):
                pending = exclusive(socket.SOCK_STREAM, port)
                self.tcp[name] = await asyncio.start_server(
                    self.accept, sock=pending, start_serving=False, limit=core.HEADER_LIMIT, backlog=32)
                pending = None
            pending = exclusive(socket.SOCK_DGRAM, self.port("dns"))
            self.udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: _Datagrams(self), sock=pending)
            return self
        except BaseException:
            if pending:
                pending.close()
            self.close()
            raise

    async def start_serving(self):
        for server in self.tcp.values():
            await server.start_serving()
        if self.session.closed or self.udp.is_closing():
            raise core.Denied("入口启动已取消")
        self.ready = True
        self.bound_at = time.monotonic()
        self.watchdog()

    def is_serving(self):
        return self.ready and not self.udp.is_closing() and all(s.is_serving() for s in self.tcp.values())

    def close(self):
        self.ready = False
        if self.timer:
            self.timer.cancel()
        self.leases.clear()
        if self.udp:
            self.udp.close()
        for server in self.tcp.values():
            server.close()


class WebEngine(core.Engine):
    """A separate engine; no proxy auto-detection, fallback or mixed ports."""
    ports = (80, 443, 53)
    ingress_type = Ingress

    def _check_listener(self, session):
        if not ipaddress.ip_address(session.config.listen).is_loopback:
            raise core.Denied("尚无对应的来宾保护回执，仅开放隔离实验")

    async def _verify(self, session):
        if (not session.config.regional or not callable(self.admit_gate)
                or not callable(self.peer_gate) or not callable(self.link_failure)):
            raise core.Denied("实验入口需要地区保护、链路监控与来宾身份核验")
        # G6's receipt certifies only one explicit proxy port. A different
        # Windows firewall and identity contract is required for the VMnet pilot.
        self._check_listener(session)
        return await super()._verify(session)

    def _snapshot(self):
        super()._snapshot()
        s = self._session
        # Never advertise the classic proxy port for a web-only session.
        ports = {k:s.server.port(k) for k in s.server.tcp} if self._view["running"] else {}
        self._view = dict(self._view, listenPort=0, ingressPorts=ports, mode="web-lab")

    async def _bind(self, session):
        if not session.config.regional or session.countries is None:
            raise core.Denied("地区校验未就绪")
        return await self.ingress_type(self, session).bind(self.ports)

    def _http_errors(self, session, writer):
        return writer.get_extra_info("sockname")[1] == session.server.port("http")

    async def _incoming(self, session, reader, writer):
        group = session.server
        port = writer.get_extra_info("sockname")[1]
        peer = writer.get_extra_info("peername")
        if port == group.port("dns"):
            # Framing and lookup share the TCP deadline. Leave time to send
            # SERVFAIL instead of silently closing a well-formed request.
            end = asyncio.get_running_loop().time() + TCP_BUDGET
            try:
                async with asyncio.timeout_at(end):
                    n = int.from_bytes(await reader.readexactly(2), "big")
                    if not 17 <= n <= 1232:
                        return
                    data = await reader.readexactly(n)
                    response = await group.answer(data, peer, deadline=end - DNS_WRITE_MARGIN)
                    if response and group.valid(peer):
                        writer.write(len(response).to_bytes(2, "big") + response)
                        await writer.drain()
            except TimeoutError:
                group.dns_timeouts += 1
                raise
            return
        async with asyncio.timeout(TCP_BUDGET):
            if port == group.port("tls"):
                record, body = await core._read_hello(reader)
                # Without explicit CONNECT we cannot authenticate the inner
                # hostname of ECH. Never transfer a classic ECH exception.
                sni, ech = core._server_name(body, region_filter=True, allow_ech=False)
                if ech or not sni:
                    raise core.PolicyDenied("透明模式无法确认 TLS 主机名")
                result = ("TLS_STREAM", domain(sni), 443, record, 0)
            elif port == group.port("http"):
                result = origin_request(*await core._headers(reader))
            else:
                raise core.Denied("未知入口")
            if not group.valid(peer):
                raise core.Denied("入口已锁定")
            group.authorized(result[1])
            return result
