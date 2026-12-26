"""Read-only local route and first-hop listener supervision. No DNS or outbound I/O."""
from __future__ import annotations

import contextlib
import ctypes as ct
from functools import lru_cache
import ipaddress
from pathlib import Path
import re
import socket
import struct
import sys

INTERVAL = 0.05
LEASE = 1.5
HEARTBEAT = 2
# Absolute budgets, in seconds. A prepared SOCKS stream may finish after
# the proxy has stopped answering new connections. Its exit reply must not
# reset the clock for a CONNECT or SOCKS acknowledgement received earlier.
HEARTBEAT_TIMEOUT = 2.75
HOP_SILENCE = 4.5
HEARTBEAT_LEASE = 5  # also enforced by admission and an independent worker


class Unavailable(ValueError):
    """Only static, non-sensitive messages may be sent to the console."""
    failed_stage = "firstHop"


def _ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def sample(config):
    return _sample(config, virtual=False)


def sample_private_switch(config):
    """Only for the agentless adapter. Its IP must NOT belong to Windows."""
    if sys.platform != "win32":
        raise Unavailable("专用虚拟交换机仅支持 Windows。")
    return _sample(config, virtual=True)


def _sample(config, *, virtual):
    host = config["upstream"]["host"]
    port = config["upstream"]["port"]
    if port is None:
        raise Unavailable("请先在出网链路中填写上游代理端口。")
    address = _ip("127.0.0.1" if host == "localhost" else host)
    listen = _ip(config["listenIp"])
    if sys.platform == "win32":
        if virtual:
            if not isinstance(listen, ipaddress.IPv4Address):
                raise Unavailable("专用 VMnet 需要独立的 IPv4 地址。")
            routes, local = _windows_network(address, listen, private_switch=True)
        else:
            routes, local = _windows_network(address, listen)
        listeners = _windows_listeners
    elif sys.platform.startswith("linux"):
        routes, local = _linux_network(address, listen)
        listeners = _linux_listeners
    else:
        raise Unavailable("当前系统不支持链路复核。")
    if virtual and listen in local:
        raise Unavailable("专用网关地址已被宿主网卡占用。")
    if not virtual and not local.get(listen):
        raise Unavailable("宿主监听地址已失效，请检查隔离网卡。")
    # Do not resolve a name outside the proxy. Remote endpoints have an active
    # through-chain check. Local endpoints additionally pin the listener owner.
    owners = ()
    if address and (address.is_loopback or address in local):
        candidates = [address]
        if host == "localhost":
            candidates.append(_ip("::1"))
        owners = tuple(sorted(owner for ip in candidates for owner in listeners(ip, port)))
        if not owners and address.version == 4 and host != "localhost":
            # A dual-stack proxy may be represented by a single IPv6 wildcard.
            # Reachability on IPv4 is still proved by the full preflight.
            mapped = _ip("::ffff:" + str(address))
            owners = tuple(sorted(listeners(mapped, port)))
        if not owners:
            raise Unavailable("本机上游代理已停止监听，请先启动代理并核对端口。")
    return tuple(sorted(routes)), local.get(listen), local.get(address), owners


# Windows IP Helper. Use native alignment and fixed-width fields on both x64
# and ARM64. Neither mutable route lifetimes nor IPv6 privacy addresses are keys.
_U8, _U16, _U32, _U64 = ct.c_uint8, ct.c_uint16, ct.c_uint32, ct.c_uint64
_P = ct.c_void_p


class _Inet(ct.Structure):
    _fields_ = [("family", _U16), ("port", _U16), ("data", _U32 * 6)]

    def packed(self):
        if self.family == socket.AF_INET:
            return bytes(self.data)[:4]
        if self.family == socket.AF_INET6:
            return bytes(self.data)[4:20]
        raise Unavailable("无法识别本机路由。")


class _Route(ct.Structure):
    _fields_ = [("luid", _U64), ("index", _U32), ("destination", _Inet),
                ("length", _U8), ("hop", _Inet), ("site", _U8),
                ("valid", _U32), ("preferred", _U32), ("metric", _U32), ("protocol", _U32),
                ("flags", _U8 * 4), ("age", _U32), ("origin", _U32)]


class _Table(ct.Structure):
    _fields_ = [("count", _U32), ("first", _Route)]


class _Unicast(ct.Structure):
    pass


_Unicast._fields_ = [("length", _U32), ("flags", _U32), ("next", ct.POINTER(_Unicast)),
                     ("address", _P), ("size", _U32)]


class _Adapter(ct.Structure):
    pass


_Adapter._fields_ = [("length", _U32), ("index", _U32), ("next", ct.POINTER(_Adapter)),
                     ("name", _P), ("unicast", ct.POINTER(_Unicast)), ("unused", _P * 4),
                     ("description", ct.c_wchar_p), ("friendly", ct.c_wchar_p),
                     ("mac", _U8 * 8), ("maclen", _U32), ("flags", _U32), ("mtu", _U32),
                     ("type", _U32), ("status", _U32), ("index6", _U32), ("zone", _U32 * 16),
                     ("prefix", _P), ("tx", _U64), ("rx", _U64), ("wins", _P), ("gateway", _P),
                     ("metric", _U32), ("metric6", _U32), ("luid", _U64)]


@lru_cache(maxsize=1)
def _iphlp():
    lib = ct.WinDLL("iphlpapi.dll", winmode=0x800)  # System32 only
    if ct.sizeof(_Route) != 104 or _Table.first.offset != 8:
        raise Unavailable("当前系统路由格式不受支持。")
    lib.GetIpForwardTable2.argtypes = [_U16, ct.POINTER(_P)]
    lib.FreeMibTable.argtypes = [_P]
    lib.FreeMibTable.restype = None
    lib.GetAdaptersAddresses.argtypes = [_U32, _U32, _P, _P, ct.POINTER(_U32)]
    lib.GetExtendedTcpTable.argtypes = [_P, ct.POINTER(_U32), _U32, _U32, _U32, _U32]
    return lib


def _buffer(read, initial):
    size = _U32(initial)
    for _ in range(4):
        if not 4 <= size.value <= 16 * 1024 * 1024:
            break
        buf = ct.create_string_buffer(size.value)
        result = read(buf, ct.byref(size))
        if not result:
            return buf
        if result not in (111, 122):  # ERROR_BUFFER_OVERFLOW / INSUFFICIENT_BUFFER
            break
    raise Unavailable("无法读取当前网络状态，请检查网卡和本机代理。")


def _route_kind(dev):
    # The IP Helper type for a virtual driver can be Ethernet. Never return
    # its description, friendly name, interface index or an address.
    name = f"{dev.description or ''} {dev.friendly or ''}".casefold()
    if (dev.type == 131 or (dev.type == 53 and "tun" in name)
            or re.search(r"wintun|wireguard|openvpn|\b(?:tun|tap|vpn)\b|tun adapter|隧道", name)):
        return "tunnel"
    if dev.type == 53 or re.search(r"virtual|vmware|vbox|hyper-v|虚拟", name):
        return "virtual"
    return {6: "ethernet", 71: "wifi"}.get(dev.type, "other")


def route_hint(address):
    """Best-interface hint at test start. Never a route instruction or proof of transit."""
    ip = _ip(address) if isinstance(address, str) else None
    if (sys.platform != "win32" or not isinstance(ip, ipaddress.IPv4Address)
            or not ip.is_global or ip.is_reserved or ip.is_multicast):
        return "unknown"
    try:
        lib = _iphlp()
        target = _Inet.from_buffer_copy(struct.pack("=H2x4s20x", socket.AF_INET, ip.packed))
        index = _U32()
        best = lib.GetBestInterfaceEx
        best.argtypes = [ct.POINTER(_Inet), ct.POINTER(_U32)]
        if best(ct.byref(target), ct.byref(index)) or not index.value:
            return "unknown"
        # No unicast, anycast, multicast or DNS server address lists needed.
        buf = _buffer(lambda b, n: lib.GetAdaptersAddresses(socket.AF_INET, 15, None, b, n), 32768)
        adapters = ct.cast(buf, ct.POINTER(_Adapter))
        while adapters:
            dev = adapters.contents
            if dev.length < ct.sizeof(_Adapter):
                break
            if dev.index == index.value:
                return _route_kind(dev) if dev.status == 1 else "unknown"
            adapters = dev.next
    except (AttributeError, OSError, ValueError, ct.ArgumentError):
        pass  # A missing diagnostic never changes admission or the live guard.
    return "unknown"


def _windows_network(address, listen, *, private_switch=False):
    lib = _iphlp()
    # GAA_FLAG_SKIP_ANYCAST | SKIP_MULTICAST | SKIP_DNS_SERVER
    buf = _buffer(lambda b, n: lib.GetAdaptersAddresses(0, 14, None, b, n), 32768)
    adapters = ct.cast(buf, ct.POINTER(_Adapter))
    local, links, routes = {}, {}, []
    wanted = {a.packed for a in (listen, address) if a}
    while adapters:
        dev = adapters.contents
        if dev.length < ct.sizeof(_Adapter):
            raise Unavailable("当前网卡信息不完整。")
        ipv4 = []
        item = dev.unicast
        while item:
            uni = item.contents
            if dev.status == 1 and uni.address and uni.size in (16, 28):
                offset, size = (4, 4) if uni.size == 16 else (8, 16)
                raw = ct.string_at(uni.address + offset, size)
                if size == 4:
                    ipv4.append(raw)
                    if private_switch and _covers(raw, 24, listen):
                        raise Unavailable("宿主地址占用了专用 VMnet 网段。")
                if raw in wanted:
                    addr = ipaddress.ip_address(raw)
                    if addr in local and local[addr] != (dev.luid, dev.index):
                        raise Unavailable("同一本机地址出现在多张网卡上，请检查隔离网络。")
                    local[addr] = (dev.luid, dev.index)
            item = uni.next
        links[dev.luid] = (dev.status, dev.metric, dev.metric6, dev.mtu, tuple(sorted(ipv4)))
        adapters = dev.next
    table = _P()
    if lib.GetIpForwardTable2(0, ct.byref(table)) or not table.value:
        raise Unavailable("当前路由表不可用。")
    try:
        count = _U32.from_address(table.value).value
        if count > 1_000_000:
            raise Unavailable("路由表超出可复核范围。")
        rows = (_Route * count).from_address(table.value + _Table.first.offset)
        for row in rows:
            # Includes split defaults used by TUNs and specific routes to the first hop.
            prefix = row.destination.packed()
            if private_switch and row.length > 1 and _covers(prefix, min(24, row.length), listen):
                raise Unavailable("专用 VMnet 网段有新的宿主路由。")
            if row.length > 1 and not _covers(prefix, row.length, address):
                continue
            routes.append((row.luid, row.index, prefix, row.length, row.hop.packed(),
                           row.metric, links.get(row.luid, ())))
    finally:
        lib.FreeMibTable(table)
    return routes, local


def _covers(prefix, bits, address):
    if address is None or len(prefix) != len(address.packed):
        return False
    shift = len(prefix) * 8 - bits
    return int.from_bytes(prefix, "big") >> shift == int(address) >> shift


def _windows_listeners(address, port):
    v4 = address.version == 4
    family = socket.AF_INET if v4 else socket.AF_INET6
    lib = _iphlp()
    # TCP_TABLE_OWNER_PID_LISTENER. IPv4 rows start with a state DWORD,
    # IPv6 rows start with 16 address bytes and a scope ID.
    buf = _buffer(lambda b, n: lib.GetExtendedTcpTable(b, n, 0, family, 3, 0), 8192)
    count, = struct.unpack_from("<I", buf)
    stride, start, p, owner = (24, 4, 8, 20) if v4 else (56, 0, 20, 52)
    if 4 + count * stride > len(buf):
        raise Unavailable("本机代理监听信息不完整。")
    for off in range(4, 4 + count * stride, stride):
        if struct.unpack_from("!H", buf, off + p)[0] != port:
            continue
        ip = buf[off + start:off + start + len(address.packed)]
        if ip in (address.packed, bytes(len(ip))):
            yield ip, struct.unpack_from("<I", buf, off + owner)[0]


def entry_tcp_state(pid, address, port):
    """Observe only this worker's outbound socket. Never open a probe connection."""
    if not isinstance(address, ipaddress.IPv4Address) or not pid:
        return None
    try:
        lib = _iphlp()
        # TCP_TABLE_OWNER_PID_CONNECTIONS, array of MIB_TCPROW_OWNER_PID.
        buf = _buffer(lambda b, n: lib.GetExtendedTcpTable(b, n, 0, socket.AF_INET, 4, 0), 32768)
        count, = struct.unpack_from("<I", buf)
        if 4 + count * 24 > len(buf):
            return None
        pending = False
        for off in range(4, 4 + count * 24, 24):
            if (struct.unpack_from("<I", buf, off + 20)[0] != pid or
                    buf[off+12:off+16] != address.packed or
                    struct.unpack_from("!H", buf, off+16)[0] != port):
                continue
            state, = struct.unpack_from("<I", buf, off)
            if state == 5:
                return "tcpConnected"
            pending |= state == 3
        return "tcpPending" if pending else None
    except (OSError, ValueError, AttributeError, Unavailable, ct.ArgumentError, struct.error):
        # Missing telemetry is not evidence of failure or permission to connect.
        return None


@contextlib.contextmanager
def route_notifications(wake):
    """Wake a reader on Windows route changes. Polling also covers dropped notifications."""
    if sys.platform != "win32":
        yield
        return
    api = _iphlp()
    handle = _P()
    callback_type = ct.WINFUNCTYPE(None, _P, _P, ct.c_int)
    callback = callback_type(lambda *_: wake.set())
    api.NotifyRouteChange2.argtypes = [_U16, callback_type, _P, _U8, ct.POINTER(_P)]
    api.CancelMibChangeNotify2.argtypes = [_P]
    registered = api.NotifyRouteChange2(0, callback, None, 0, ct.byref(handle)) == 0
    try:
        yield
    finally:
        if registered and api.CancelMibChangeNotify2(handle):
            # If the OS still owns this registration, keep the callback alive.
            _retained.append(callback)


_retained = []

def _linux_network(address, listen, proc=Path("/proc/net")):
    # No shelling out to privileged networking tools in the fast path.
    local, routes = {}, []
    for record in (proc / "route").read_text("ascii").splitlines()[1:]:
        dev, dst, hop, flags, _, _, metric, mask, *_ = record.split()
        prefix = int(dst, 16).to_bytes(4, sys.byteorder)
        bits = int(mask, 16).bit_count()
        if bits <= 1 or _covers(prefix, bits, address):
            routes.append((dev, dst, hop, flags, metric, mask))
    if (proc / "ipv6_route").exists():
        for record in (proc / "ipv6_route").read_text("ascii").splitlines():
            dst, length, src, slen, hop, metric, _, _, flags, dev = record.split()
            bits = int(length, 16)
            if bits <= 1 or _covers(bytes.fromhex(dst), bits, address):
                routes.append((dev, dst, hop, flags, metric, length, src, slen))
    prev = ""
    for line in (proc / "fib_trie").read_text("ascii").splitlines():
        if line.strip().endswith("/32 host LOCAL"):
            ip = _ip(prev.split()[-1])
            if ip in (listen, address):
                local[ip] = True
        prev = line
    if address and address.version == 6 and (proc / "if_inet6").exists():
        for record in (proc / "if_inet6").read_text("ascii").splitlines():
            ip, dev, *_ = record.split()
            if ip == address.packed.hex():
                local[address] = dev
    return routes, local


def _linux_listeners(address, port, proc=Path("/proc/net")):
    path = proc / ("tcp" if address.version == 4 else "tcp6")
    if address.version == 6 and not path.exists():
        return
    for line in path.read_text("ascii").splitlines()[1:]:
        fields = line.split()
        if fields[3] != "0A":
            continue
        raw, p = fields[1].split(":")
        if int(p, 16) == port:
            ip = b"".join(int(raw[i:i+8], 16).to_bytes(4, sys.byteorder)
                          for i in range(0, len(raw), 8))
            if ip in (address.packed, bytes(len(ip))):
                yield ip, int(fields[9])  # socket inode
