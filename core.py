"""VMGate's explicit proxy. All external sockets terminate at the configured upstream."""

import asyncio
import base64
import bisect
import contextlib
import csv
import hashlib
import ipaddress
import json
import queue
import re
import secrets
import socket
import ssl
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic_ns
from urllib.parse import urlsplit

import claude_rules
import domain_policy
import geodb
import link_guard
import mihomo
import strict_upstream
from traffic import Traffic, HELLO, elapsed


HEADER_LIMIT = 24 * 1024
DNS_LIMIT = 64 * 1024
DNS_IDLE_SECONDS = 10
DNS_REUSE_TIMEOUT = 1.4
DNS_PAIR_WAIT = .35
SETUP_TIMEOUT = 18
SPEED_FIRST_TUNNEL_TIMEOUT = 8
PROBE_STAGES = ("firstHop", "secondHop", "exit", "dns", "targetTls")
RELAY_TIMINGS = ("relayGreeting", "relayAuth", "relayConnect", "relayTls")
PROBE_TIMINGS = (*PROBE_STAGES, *RELAY_TIMINGS, "firstReady", "relayReply", "entryTcp", "total")
ENTRY_SIGNALS = ("tcpPending", "tcpConnected", "adapterReady", "notObserved", "quicTimeout", "dialTimeout")
PROBE_FAILURES = (*mihomo.DIAL_REASONS, *strict_upstream.RelayHandshakeError.MESSAGES,
                  "auth", "network", "policy", "unverified")
IDLE_TIMEOUT = 120
MAX_CLIENTS = 64
RESOLVER_IP = "1.1.1.1"
_MARKER_KEY = secrets.token_bytes(32)
RESOLVER_NAME = "cloudflare-dns.com"
TRACE_NAME = "one.one.one.one"
BLOCKED_COUNTRIES = {"CN", "HK", "MO"}
UNKNOWN_COUNTRIES = {"ZZ", "XX", "EU", "AP", "UN"}
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}
SPECIAL_V6 = tuple(ipaddress.ip_network(net) for net in ("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"))
NATIVE_V6 = ipaddress.ip_network("2000::/3")
# Anthropic's inbound ranges: https://platform.claude.com/docs/en/api/ip-addresses
ANTHROPIC_INGRESS = tuple(ipaddress.ip_network(prefix) for prefix in (
    "160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"))


class Denied(ValueError):
    """A public diagnostic safe to expose in the activity log."""


class ProxyAuthDenied(Denied):
    pass


class KernelLost(Denied):
    gateway_stage = "firstHop"

    def __init__(self):
        super().__init__("Mihomo 内核已退出或监听身份已变化，拒绝连接。")


class RelayDenied(Denied):
    def __init__(self, error):
        self.code = error.code
        super().__init__(strict_upstream.RelayHandshakeError.MESSAGES[self.code])


class _ResponseEnded(Denied):
    """The authenticated peer closed before the requested frame was complete."""


class PolicyDenied(Denied):
    """A target or address explicitly excluded by the gateway policy."""


class BlockedRegion(PolicyDenied):
    """Expose a policy code without exposing any DNS answer or hostname."""

    def __init__(self, country):
        self.country = country
        super().__init__("目标 IP 属于已封锁地区 " + country)


class ECHRequired(Denied):
    """An exact-host exception could help. Other denials are never actionable."""


class GrantExpired(PolicyDenied):
    def __init__(self):
        super().__init__("临时白名单已到期，相关 ECH 连接已关闭")


def _grant_remaining(end):
    remaining = end - claude_rules.grant_now()
    if remaining <= 0:
        raise GrantExpired()
    return remaining


class ProbeError(Denied):
    """A public reason with fixed stage identifiers and elapsed milliseconds only."""
    def __init__(self, message, failed_stage, timings_ms, *, failure_code=None):
        super().__init__(message)
        self.failed_stage = failed_stage
        self.timings_ms = timings_ms
        self.failure_code = failure_code


def probe_fields(timings, stage=None, code=None):
    """One public allowlist for the control panel and the node library."""
    out = {}
    if isinstance(timings, dict):
        out["timingsMs"] = {k: timings[k] for k in PROBE_TIMINGS
                            if type(timings.get(k)) is int and 0 <= timings[k] <= 3_600_000}
    if stage in PROBE_STAGES:
        out["failedStage"] = stage
        if code in PROBE_FAILURES and (code != "auth" or stage in ("firstHop", "secondHop")):
            out["failureCode"] = code
    return out


def probe_diagnostics(session, result=None):
    """Publish only measured intervals and known codes, never peer or kernel text."""
    kernel = getattr(getattr(session, "config", None), "local_core", None)
    transport = getattr(kernel, "transport", None)
    out = {}
    if transport in ("tcp", "tcpTls", "quic"):
        out["transport"] = transport
    stage = code = None
    if isinstance(result, dict):
        raw = result.get("timingsMs")
    elif isinstance(result, ProbeError):
        raw = result.timings_ms
        stage, code = result.failed_stage, result.failure_code
    else:
        raw = getattr(session, "cancelled_probe_ms", None)
    timings = dict(raw) if isinstance(raw, dict) else {}
    if kernel:
        capture = getattr(kernel, "first_timings", None)
        split = capture() if callable(capture) else None
        if isinstance(split, dict):
            timings.update({k: split[k] for k in ("firstReady", "relayReply", "entryTcp") if k in split})
        # The local proxy can acknowledge CONNECT before dialing. A genuine
        # relay reply or explicit auth failure takes precedence over warnings.
        if (result is None or (stage == "secondHop" and code in ("relayGreeting", "timeout")
                               and "relayAuth" not in timings and "relayConnect" not in timings)):
            issue = getattr(kernel, "dial_issue", None)
            label = issue() if callable(issue) else None
            observed = next((k for k, v in mihomo.DIAL_REASONS.items() if v == label), None)
            alive = getattr(kernel, "alive", None)
            if observed and (observed == "certificate" or "firstReady" not in timings):
                stage, code = "firstHop", observed
            elif callable(alive) and alive() is False:
                stage, code = "firstHop", "kernel"
        if stage in ("firstHop", "secondHop"):
            signal = getattr(kernel, "entry_signal", None)
            event = signal() if callable(signal) else None
            if event in ENTRY_SIGNALS:
                out["entrySignal"] = event
    if stage == "firstHop" and code == "certificate":
        issue = getattr(kernel, "certificate_issue", None)
        if issue in ("name", "authority", "validity"):
            out["certificateIssue"] = issue
    out.update(probe_fields(timings if timings or isinstance(raw, dict) else None, stage, code))
    return out


class HeartbeatError(ProbeError):
    """Only fixed public labels cross from the heartbeat into the control panel."""
    REASONS = {
        "kernel": "Mihomo 内核已退出或监听身份已变化，已锁网。请重新验证链路。",
        "changed": "出口 IP 或地区与启用时不同，已锁网。请核对代理节点，再测试链路。",
        "timeout": "出口心跳超时，已锁网。请检查代理连通性，再测试链路。",
        "auth": "出口心跳时代理拒绝认证，已锁网。请核对相应代理的凭据。",
        "tls": "出口心跳的 TLS 验证失败，已锁网。请核对证书和宿主时间。",
        "network": "出口心跳连接中断，已锁网。请检查代理链路。",
        "unverified": "出口心跳未取得可信的核验结果，已锁网。请检查代理链路。",
    }

    def __init__(self, code, stage):
        self.code = code
        super().__init__(self.REASONS[code], stage, {})


class _ProbeTimings:
    """Measure whole operations and their nested hops. Concurrent DNS hops overlap."""
    def __init__(self):
        self.start = monotonic_ns()
        self.active = {}
        self.elapsed = {}
        self.failure_stages = {}
        self.interrupted = None

    @contextlib.contextmanager
    def stage(self, name):
        # Count the union of intervals for this stage, not both DNS waits.
        start, count = self.active.get(name, (monotonic_ns(), 0))
        self.active[name] = (start, count + 1)
        stage = "secondHop" if name in RELAY_TIMINGS else name
        try:
            yield
        except asyncio.CancelledError:
            self.interrupted = self.interrupted or stage
            raise
        except Exception as exc:
            # A and AAAA can both fail before gather propagates one error.
            # Match its innermost stage without retaining exception payloads.
            self.failure_stages.setdefault(id(exc), stage)
            raise
        finally:
            start, count = self.active[name]
            if count == 1:
                del self.active[name]
                self.elapsed[name] = self.elapsed.get(name, 0) + (monotonic_ns() - start)
            else:
                self.active[name] = (start, count - 1)

    def report(self):
        durations = dict(self.elapsed, total=monotonic_ns() - self.start)
        return {name: ns // 1_000_000 for name, ns in durations.items()}


def _port(value):
    if isinstance(value, bool) or not str(value).isascii() or not str(value).isdecimal():
        raise Denied("端口格式错误")
    port = int(value)
    if not 1 <= port <= 65535:
        raise Denied("端口超出范围")
    return port


def _hostname(value, region_filter=False):
    try:
        return domain_policy.hostname(value, region_filter)
    except domain_policy.DomainPolicyError as exc:
        raise PolicyDenied(str(exc)) from None


class Countries:
    def __init__(self, path):
        self.index = None
        if Path(path).suffix == ".vmg":
            try:
                self.index = geodb.Index(geodb.unpack(Path(path)))
            except (OSError, ValueError):
                raise Denied("地区数据库缺失或校验失败，拒绝出网") from None
            self.country_codes = self.index.country_codes
            return
        self.families = {}
        self.country_codes = set()
        rows = {4: [], 6: []}
        try:
            with Path(path).open(encoding="utf-8-sig", newline="") as stream:
                for row in csv.reader(stream):
                    if not row or row[0].startswith("#"):
                        continue
                    left, right, country = row
                    a, b = ipaddress.ip_address(left), ipaddress.ip_address(right)
                    if a.version != b.version or int(a) > int(b) or not re.fullmatch("[A-Z]{2}", country):
                        raise ValueError("bad range")
                    rows[a.version].append((int(a), int(b), country))
                    self.country_codes.add(country)
            for family, entries in rows.items():
                if not entries:
                    raise ValueError("missing address family")
                entries.sort()
                if any(entries[n][0] <= entries[n - 1][1] for n in range(1, len(entries))):
                    raise ValueError("overlapping ranges")
                self.families[family] = ([r[0] for r in entries], entries)
        except (OSError, ValueError, csv.Error, UnicodeError):
            raise Denied("地区数据库缺失或格式错误，拒绝出网") from None

    def lookup(self, addr):
        if self.index is not None:
            return self.index.lookup(addr)
        starts, rows = self.families[addr.version]
        value = int(addr)
        index = bisect.bisect_right(starts, value) - 1
        return rows[index][2] if index >= 0 and value <= rows[index][1] else "ZZ"


def _public_ip(value, countries):
    if not isinstance(value, str) or "%" in value:
        raise PolicyDenied("解析返回了无效 IP")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        raise Denied("解析返回了无效 IP") from None
    if (not addr.is_global or addr.is_multicast or addr.is_reserved
            or (addr.version == 6 and (addr not in NATIVE_V6 or any(addr in net for net in SPECIAL_V6)))
            or (addr.version == 4 and addr in ipaddress.ip_network("192.0.0.0/24"))):
        raise PolicyDenied("内网、保留或转换地址不可达")
    if countries is not None:
        cc = countries.lookup(addr)
        if isinstance(cc, str) and cc in BLOCKED_COUNTRIES:
            raise BlockedRegion(cc)
        codes = getattr(countries, "country_codes", None)
        if (not isinstance(cc, str) or cc in UNKNOWN_COUNTRIES or not re.fullmatch("[A-Z]{2}", cc)
                or isinstance(codes, (set, frozenset)) and cc not in codes):
            raise PolicyDenied("目标 IP 地区未知，拒绝出网")
    return str(addr)


def _credentials(up):
    name, secret = up.get("username", ""), up.get("password", "")
    if (not isinstance(name, str) or not isinstance(secret, str) or ":" in name
            or len(name) + len(secret) > 1500 or (secret and not name)
            or any(ord(c) < 32 or ord(c) == 127 for c in name + secret)):
        raise Denied("上游凭据格式错误")
    return base64.b64encode(f"{name}:{secret}".encode("utf-8")) if name else b""


@dataclass(frozen=True)
class Hop:
    scheme: str
    address: str
    port: int
    auth: bytes = field(repr=False)

    @classmethod
    def read(cls, value):
        if value is None:
            return None
        if value["scheme"] not in ("http", "https", "http-basic", "socks5"):
            raise Denied("第二跳仅支持 HTTP、HTTPS CONNECT 或 SOCKS5 代理")
        if value["scheme"] == "http-basic" and (not value.get("username") or not value.get("password")):
            raise ProxyAuthDenied("HTTP 第二跳账号登录需要用户名和密码。")
        try:
            addr = str(ipaddress.ip_address(value["host"]))
        except ValueError:
            raise Denied("第二跳请填写固定公网 IP 地址") from None
        scheme = "http" if value["scheme"] == "http-basic" else value["scheme"]
        return cls(scheme, _public_ip(addr, None), _port(value["port"]), _credentials(value))


@dataclass(frozen=True)
class Config:
    listen: str
    port: int
    guest: str
    scheme: str
    upstream: str
    upstream_port: int
    auth: bytes = field(repr=False)
    regional: bool = False
    second: Hop | None = None
    allowed_rule_ids: frozenset[str] = frozenset()
    custom_domains: frozenset[str] = frozenset()
    custom_deadlines: tuple[tuple[str, int], ...] = ()
    local_core: object = field(default=None, repr=False)

    @classmethod
    def read(cls, value):
        try:
            listen = ipaddress.IPv4Address(value["listenIp"])
            guest = ipaddress.IPv4Address(value["guestIp"])
            up = value["upstream"]
            scheme, host = up["scheme"], up["host"]
            if host != "localhost":
                host = _hostname(host)
            auth = _credentials(up)
            private = [ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
            if not all(any(addr in net for net in private) for addr in (listen, guest)) or listen == guest:
                raise Denied("监听地址和来宾地址必须为不同的内网 IPv4")
            regional = value["blockRegions"]
            if scheme not in ("http", "https") or type(regional) is not bool:
                raise Denied("请选择明确的上游类型和地区策略")
            try:
                allowed_rule_ids = frozenset(claude_rules.normalize_ids(value))
                custom = claude_rules.normalize_custom(value.get("customRules", []))
                enabled = frozenset(item["domain"] for item in custom if item["enabled"])
                deadlines = tuple((row["domain"], row["expiresAt"]) for row in custom
                                  if row["enabled"] and "expiresAt" in row)
            except ValueError as exc:
                raise Denied(str(exc)) from None
            if up.get("port") is None:
                raise Denied("请先在出网链路中填写上游代理端口")
            port, up_port = _port(value["listenPort"]), _port(up["port"])
            if host == str(listen) and up_port == port:
                raise Denied("上游不能是网关自身")
            second = Hop.read(value.get("secondHop"))
            if second and second.address == host and second.port == up_port:
                raise Denied("第一跳和第二跳不能是同一个代理")
            return cls(str(listen), port, str(guest), scheme, host, up_port, auth, regional,
                       second, allowed_rule_ids, enabled, deadlines, value.get("_local_core"))
        except Denied:
            raise
        except (ValueError, TypeError, KeyError, AttributeError):
            raise Denied("网关配置不完整或格式错误") from None


def _authority(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _parse_headers(block):
    if not block.endswith(b"\r\n\r\n") or len(block) > HEADER_LIMIT:
        raise Denied("HTTP 请求头无效或过大")
    head, *lines = block[:-4].split(b"\r\n")
    headers = {}
    if len(lines) > 100:
        raise Denied("HTTP 头数量超限")
    for line in lines:
        name, sep, raw = line.partition(b":")
        if not sep or not TOKEN.fullmatch(name) or any(c < 32 and c != 9 or c == 127 for c in raw):
            raise Denied("HTTP 头格式无效")
        headers.setdefault(name.lower(), []).append(raw.strip())
    return head, headers


async def _headers(reader):
    try:
        raw = await reader.readuntil(b"\r\n\r\n")
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        raise Denied("HTTP 请求或上游响应不完整") from None
    return _parse_headers(raw)


def _abort(writer):
    if writer is not None:
        writer.transport.abort()


@dataclass
class _PendingDNS:
    task: asyncio.Task
    waiters: int = 0


class Session:
    def __init__(self, config):
        self.config = config
        self.countries = None
        self.exit_country = None
        self.exit_marker = None
        self.tasks = set()
        self.pending_dns: dict[str, _PendingDNS] = {}
        self.dns_idle = None
        self.dns_reopen = None
        self.dns_slot = None
        self.dns_borrowers: set[asyncio.Task] = set()
        self.dns_reused = 0
        self.pulse_due = None
        self.pulse_hops = None
        self.pulse_prepare = None
        self.probe_timings = None
        self.cancelled_probe_ms = None
        self.speed_test = False
        self.writers = set()
        self.server = None
        self.closed = False
        self.active = 0
        self.observers = 0
        self.traffic = Traffic()
        self.link_failure = self.guard_token = None

    def keep(self, writer):
        if self.closed:
            _abort(writer)
            raise Denied("网关已锁定")
        self.writers.add(writer)
        return writer

    def drop(self, writer):
        self.writers.discard(writer)
        _abort(writer)

    def cancel(self):
        self.closed = True
        if self.server:
            self.server.close()
        self.cancel_clients()

    def cancel_clients(self, preserve=()):
        # A mode transition retains only authenticated local replies. A full
        # stop always calls this without exceptions, including in mid-switch.
        if self.pulse_prepare is not None:
            self.pulse_prepare.close()
            self.pulse_prepare = None
        for writer in tuple(self.writers):
            if writer not in preserve:
                self.drop(writer)
        for query in self.pending_dns.values():
            query.task.cancel()
        self.pending_dns.clear()
        if self.dns_idle is not None:
            for _, expiry in self.dns_idle.values():
                expiry.cancel()
            self.dns_idle.clear()
        self.traffic.clear()
        for task in tuple(self.tasks):
            if task not in preserve:
                task.cancel()


async def _connect_request(reader, writer, addr, port, auth, label):
    target = _authority(addr, port).encode("ascii")
    req = b"CONNECT " + target + b" HTTP/1.1\r\nHost: " + target + b"\r\n"
    if auth:
        req += b"Proxy-Authorization: Basic " + auth + b"\r\n"
    writer.write(req + b"\r\n")
    await writer.drain()
    status, _ = await _headers(reader)
    if re.match(rb"HTTP/1\.[01] 407(?: |$)", status):
        raise ProxyAuthDenied(label + "拒绝 CONNECT，请检查代理及凭据")
    if not re.fullmatch(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?", status):
        raise Denied(label + "拒绝 CONNECT，请检查代理及凭据")


async def _upgrade_tls(writer, ip):
    context = ssl.create_default_context()
    if hasattr(writer, "start_tls"):
        await writer.start_tls(context, server_hostname=ip, ssl_handshake_timeout=8)
    else:
        # Python 3.10 lacks StreamWriter.start_tls. Unsupported transport upgrades
        # raise here, never switching to a cleartext second hop.
        protocol = writer._protocol
        transport = await asyncio.get_running_loop().start_tls(
            writer.transport, protocol, context, server_hostname=ip, ssl_handshake_timeout=8)
        if transport is None:
            raise Denied("第二跳 TLS 连接已关闭")
        writer._transport = transport
        protocol._stream_writer = writer


def _check_chain(session):
    cfg = session.config
    if cfg.local_core and (not cfg.regional or not cfg.second):
        raise Denied("独立内核或受保护的双跳链路已失效。")
    if cfg.local_core and not cfg.local_core.alive():
        if session.link_failure and not session.closed:
            session.link_failure(session, "firstHop", "kernel")
        raise KernelLost()
    if cfg.regional and session.countries is None:
        raise Denied("地区数据库尚未就绪，拒绝出网")
    if cfg.second:
        _public_ip(cfg.second.address, session.countries)
    elif cfg.regional:
        if cfg.scheme != "https":
            raise Denied("地区封锁要求固定境外第二跳，或使用固定境外公网 IP 的 HTTPS 上游")
        try:
            _public_ip(cfg.upstream, session.countries)
        except Denied as exc:
            raise Denied("HTTPS 单跳上游必须是固定境外公网 IP：" + str(exc)) from None


@contextlib.asynccontextmanager
async def _hop_window(session, stage):
    # Only a heartbeat probe has a pulse_due. Regular requests and the parallel
    # preflight tunnels neither consume nor refresh the heartbeat's clocks.
    if session.pulse_due is None:
        timer = session.probe_timings
        with timer.stage(stage) if timer else contextlib.nullcontext():
            yield
        return

    previous = session.pulse_hops.get(stage)
    deadline = session.pulse_due + link_guard.HEARTBEAT_TIMEOUT
    if previous is not None:
        deadline = min(deadline, previous + link_guard.HOP_SILENCE)
    left = deadline - monotonic_ns() / 1e9
    if left <= 0:
        raise TimeoutError
    async with asyncio.timeout(left):
        yield
    # A busy event loop can deliver the reply before the overdue timer runs.
    finished = monotonic_ns() / 1e9
    if finished >= deadline:
        raise TimeoutError
    session.pulse_hops[stage] = finished


async def _tunnel(session, addr, port, *, on_greeting=None):
    return await _open_chain(session, (addr, port), on_greeting)


async def _open_chain(session, target, on_greeting=None, *, on_first=None):
    """A missing target only authenticates a guarded SOCKS stream, with no CONNECT."""
    _check_chain(session)
    cfg = session.config
    second = cfg.second
    diagnostics = session.probe_timings if cfg.local_core else None
    if session.closed:
        raise Denied("网关已锁定")
    if target is None and (not session.guard_token or not cfg.regional or not second or second.scheme != "socks5"
                           or session.pulse_due is not None or session.probe_timings is not None):
        raise Denied("当前链路不能提前准备代理连接")
    writer = None
    relay_tls = False
    stage = "firstHop"
    try:
        async with _hop_window(session, stage):
            # This is the only call that opens a network socket. Its peer is always the upstream.
            kwargs = {}
            if cfg.scheme == "https":
                kwargs = dict(ssl=ssl.create_default_context(), server_hostname=cfg.upstream)
            reader, stream = await asyncio.open_connection(cfg.upstream, cfg.upstream_port, limit=HEADER_LIMIT, **kwargs)
            writer = session.keep(stream)
            # Do not send proxy credentials to a replacement listener between
            # lease checks, including on probes and authenticated warm streams.
            if cfg.local_core and not await asyncio.to_thread(cfg.local_core.owns_port):
                raise KernelLost()
            first_target = (second.address, second.port) if second else target
            if diagnostics and hasattr(cfg.local_core, "observe_first"):
                cfg.local_core.observe_first(writer)
            await _connect_request(reader, writer, *first_target, cfg.auth, "第一跳")
            if on_first is not None:
                on_first()
        if second:
            stage = "secondHop"
            async with _hop_window(session, stage):
                if second.scheme == "https":
                    relay_tls = True
                    with diagnostics.stage("relayTls") if diagnostics else contextlib.nullcontext():
                        await _upgrade_tls(writer, second.address)
                    relay_tls = False
                if second.scheme == "socks5":
                    try:
                        if target is None:
                            await strict_upstream.socks5_authenticate(reader, writer, second.auth,
                                                                      on_greeting=on_greeting)
                            return reader, writer
                        options = {} if session.pulse_due is None else {"connect_at": session.pulse_due}
                        if diagnostics:
                            options["measure"] = diagnostics.stage
                            if on_greeting is None:
                                on_greeting = getattr(cfg.local_core, "relay_greeted", None)
                        if on_greeting is not None:
                            options["on_greeting"] = on_greeting
                        await strict_upstream.socks5_connect(reader, writer, *target, second.auth, **options)
                    except strict_upstream.FixedRelayAuthError as exc:
                        raise ProxyAuthDenied(str(exc)) from None
                    except strict_upstream.RelayHandshakeError as exc:
                        raise RelayDenied(exc) from None
                    except strict_upstream.FixedRelayError as exc:
                        raise Denied(str(exc)) from None
                else:
                    with diagnostics.stage("relayConnect") if diagnostics else contextlib.nullcontext():
                        await _connect_request(reader, writer, *target, second.auth, "第二跳")
        return reader, writer
    except BaseException as exc:
        if writer is not None:
            session.drop(writer)
        # A single target refusing a connection is not a failed proxy. An inability
        # to reach the configured peer, fixed relay, or authenticate is terminal.
        if (isinstance(exc, Exception) and not session.closed and session.link_failure and
                ((stage == "firstHop" and (writer is None or second is not None)) or
                 relay_tls or isinstance(exc, (ProxyAuthDenied, ssl.SSLCertVerificationError)) or
                 (isinstance(exc, RelayDenied) and exc.code in {"relayGreeting", "relayAuthReply", "relayProtocol"}))):
            if isinstance(exc, KernelLost):
                session.link_failure(session, stage, "kernel")
            elif relay_tls or isinstance(exc, ssl.SSLCertVerificationError):
                session.link_failure(session, stage, "tls")
            elif isinstance(exc, ProxyAuthDenied):
                session.link_failure(session, stage, "auth")
            else:
                session.link_failure(session, stage)
        # Keep the original exception identity for the concurrent probe timer.
        if isinstance(exc, (Exception, asyncio.CancelledError)):
            exc.gateway_stage = stage
        raise


class InnerTLS:
    """Authenticated TLS inside the upstream tunnel (including HTTPS-over-HTTPS)."""
    def __init__(self, reader, writer, hostname):
        self.reader, self.writer = reader, writer
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = ssl.create_default_context().wrap_bio(self.incoming, self.outgoing, server_hostname=hostname)
        self.buf = bytearray()

    async def _flush(self):
        data = self.outgoing.read()
        if data:
            self.writer.write(data)
            await self.writer.drain()

    async def _do(self, operation, *, flush=True):
        while True:
            try:
                result = operation()
            except ssl.SSLWantReadError:
                await self._flush()
                data = await self.reader.read(16384)
                if data:
                    self.incoming.write(data)
                else:
                    self.incoming.write_eof()
            except ssl.SSLWantWriteError:
                await self._flush()
            else:
                if flush:
                    await self._flush()
                return result

    async def handshake(self, *, flush=True):
        await self._do(self.tls.do_handshake, flush=flush)

    async def request(self, data):
        # Let the first write drain the completed handshake and the request
        # together. All blocking reads and standalone handshakes still flush.
        # Application bytes are produced only after successful verification.
        await self.handshake(flush=False)
        await self._do(lambda: self.tls.write(data))

    async def until(self, marker, limit):
        while marker not in self.buf:
            if len(self.buf) >= limit:
                raise Denied("上游响应长度超限")
            received = await self._do(lambda: self.tls.read(16384))
            if not received:
                raise _ResponseEnded("上游响应提前结束")
            self.buf.extend(received)
        length = self.buf.index(marker) + len(marker)
        if length > limit:
            raise Denied("上游响应长度超限")
        data = bytes(self.buf[:length])
        del self.buf[:length]
        return data

    async def exact(self, n):
        while len(self.buf) < n:
            received = await self._do(lambda: self.tls.read(16384))
            if not received:
                raise Denied("上游响应提前结束")
            self.buf.extend(received)
        data = bytes(self.buf[:n])
        del self.buf[:n]
        return data

    async def body(self, headers, media_type, limit):
        types = headers.get(b"content-type", [])
        if len(types) != 1 or types[0].split(b";")[0].strip().lower() != media_type:
            raise Denied("验证端点响应类型错误")
        if b"transfer-encoding" in headers:
            if [v.lower() for v in headers[b"transfer-encoding"]] != [b"chunked"] or b"content-length" in headers:
                raise Denied("验证端点响应编码无效")
            chunks = bytearray()
            while True:
                line = (await self.until(b"\r\n", 80))[:-2].split(b";", 1)[0]
                if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", line):
                    raise Denied("验证端点响应格式无效")
                size = int(line, 16)
                if size == 0:
                    if await self.exact(2) != b"\r\n":
                        raise Denied("验证端点响应结束标记无效")
                    return bytes(chunks)
                if len(chunks) + size > limit:
                    raise Denied("验证端点响应过大")
                chunks.extend(await self.exact(size))
                if await self.exact(2) != b"\r\n":
                    raise Denied("验证端点响应不完整")
        lengths = headers.get(b"content-length", [])
        if not lengths and media_type == b"text/plain":
            while len(self.buf) <= limit:
                received = await self._do(lambda: self.tls.read(limit + 1))
                if not received:
                    return bytes(self.buf)
                self.buf.extend(received)
            raise Denied("验证端点响应过大")
        if len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,6}", lengths[0]) or int(lengths[0]) > limit:
            raise Denied("验证端点响应长度无效")
        return await self.exact(int(lengths[0]))


def _dns_clean(tls):
    # Never assign an in-flight, closing or unconsumed HTTP stream to a new query.
    return not (tls.buf or tls.tls.pending() or tls.incoming.pending or tls.reader.at_eof()
                or tls.writer.is_closing() or getattr(tls.reader, "_buffer", None))


def _dns_take(session):
    pool = session.dns_idle
    while pool:
        writer, (tls, expiry) = pool.popitem()
        expiry.cancel()
        if expiry.when() > asyncio.get_running_loop().time() and _dns_clean(tls):
            return tls
        session.drop(writer)
    return None


def _dns_return(session, tls):
    pool, writer = session.dns_idle, tls.writer
    if session.closed or pool is None or len(pool) >= 4 or not _dns_clean(tls):
        return False

    def expire():
        if pool.pop(writer, None) is not None:
            session.drop(writer)

    pool[writer] = tls, asyncio.get_running_loop().call_later(DNS_IDLE_SECONDS, expire)
    return True


async def _dns_head(tls, request):
    await tls.request(request)
    return await tls.until(b"\r\n\r\n", HEADER_LIMIT)


def _dns_fields(pairs):
    # Duplicate Answer/data keys could otherwise discard a denied address
    # before the address-family and country checks ever see it.
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise Denied("加密 DNS 响应含重复字段")
    return fields


def _dns_addresses(session, host, typ, records):
    """Validate every address and bind it to the single queried CNAME chain."""
    if not isinstance(records, list) or len(records) > 128:
        raise Denied("加密 DNS 记录异常")
    aliases, owners, addresses = {}, set(), []
    blocked = None
    for record in records:
        if (not isinstance(record, dict) or type(record.get("type")) is not int
                or not isinstance(record.get("name"), str) or not isinstance(record.get("data"), str)):
            raise Denied("加密 DNS 记录异常")
        owner = _hostname(record["name"], session.config.regional)
        if record["type"] == 5:
            target = _hostname(record["data"], session.config.regional)
            try:
                ipaddress.ip_address(target)
            except ValueError:
                pass
            else:
                raise Denied("加密 DNS 别名不能指向 IP 字面量")
            if aliases.setdefault(owner, target) != target:
                raise Denied("加密 DNS 别名指向多个目标")
        elif record["type"] in (1, 28):
            try:
                ip = _public_ip(record["data"], session.countries)
            except BlockedRegion as exc:
                # Valid public IP, forbidden destination. Still check the type,
                # remaining records and owners before classifying the response.
                blocked = exc.country
                ip = record["data"]
            if record["type"] != typ or (":" in ip) != (typ == 28):
                raise Denied("加密 DNS 地址类型错误")
            owners.add(owner)
            addresses.append(ip)
    # Answers can be unordered. Consume each reachable edge exactly once,
    # rejecting loops, unrelated branches, and data on intermediate aliases.
    terminal, seen = host, set()
    while terminal in aliases:
        if terminal in seen:
            raise Denied("加密 DNS 别名循环")
        seen.add(terminal)
        terminal = aliases[terminal]
    if len(seen) != len(aliases) or owners - {terminal}:
        raise Denied("加密 DNS 地址与查询名称不匹配")
    if blocked is not None:
        raise BlockedRegion(blocked)
    return addresses


def _transport_dns(session):
    return (session.dns_slot is not None
            and getattr(session.config.local_core, "has_entry_transport", False) is True)


async def _dns(session, host, qtype, *, can_reopen=None, fresh=False, idle_only=False):
    resolver = _public_ip(RESOLVER_IP, session.countries)
    persistent = session.dns_idle is not None
    if persistent:
        _check_chain(session)
    connection = "keep-alive" if persistent else "close"
    req = (f"GET /dns-query?name={host}&type={qtype} HTTP/1.1\r\nHost: {RESOLVER_NAME}\r\n"
           f"Accept: application/dns-json\r\nConnection: {connection}\r\n\r\n").encode("ascii")
    tls = None if fresh else _dns_take(session)
    writer = None
    borrower = None
    try:
        for retry in (False, True):
            if tls is None:
                break
            if session.dns_reopen is not None:
                borrower = asyncio.current_task()
                session.dns_borrowers.add(borrower)
            writer = tls.writer
            session.dns_reused += 1
            try:
                if session.dns_reopen is None:
                    head = await _dns_head(tls, req)
                else:
                    async with asyncio.timeout(DNS_REUSE_TIMEOUT):
                        head = await _dns_head(tls, req)
                break
            except (ConnectionError, _ResponseEnded, ssl.SSLEOFError, TimeoutError):
                # One replacement before any header bytes, using the same
                # resolver and original query budget. Never replay a refusal.
                if retry or tls.buf or session.closed or not session.dns_reopen:
                    raise
                if can_reopen is not None and not can_reopen():
                    raise
                session.dns_borrowers.discard(borrower)
                borrower = None
                session.drop(writer)
                writer = tls = None
                # A transported cold dial can cost several seconds. Give the
                # other reader a bounded chance to return its verified stream.
                # Never wait on ourselves or hold a stale socket while waiting.
                borrow = not idle_only and _transport_dns(session)
                if borrow and not session.dns_idle and session.dns_borrowers:
                    await asyncio.wait(tuple(session.dns_borrowers), timeout=DNS_PAIR_WAIT,
                                       return_when=asyncio.FIRST_COMPLETED)
                if (session.closed or not session.dns_reopen
                        or can_reopen is not None and not can_reopen()
                        or not session.dns_reopen()):
                    raise
                if borrow:
                    _check_chain(session)
                    tls = _dns_take(session)
        if tls is None:
            # A burst slot can borrow a verified stream but may never dial.
            # Return it to the regular queue if the idle stream went away.
            if idle_only:
                return None
            reader, writer = await _tunnel(session, resolver, 443)
            tls = InnerTLS(reader, writer, RESOLVER_NAME)
            head = await _dns_head(tls, req)
        status, headers = _parse_headers(head)
        if not re.fullmatch(rb"HTTP/1\.[01] 200(?: .*)?", status):
            raise Denied("加密 DNS 不可用")
        answer = json.loads(await tls.body(headers, b"application/dns-json", DNS_LIMIT),
                            object_pairs_hook=_dns_fields)
        if (not isinstance(answer, dict) or type(answer.get("Status")) is not int
                or answer["Status"] != 0 or answer.get("TC") is not False):
            raise Denied("加密 DNS 未返回完整的成功响应")
        typ = 1 if qtype == "A" else 28
        question = answer.get("Question", [])
        if (not isinstance(question, list) or len(question) != 1 or not isinstance(question[0], dict)
                or type(question[0].get("type")) is not int or question[0]["type"] != typ
                or not isinstance(question[0].get("name"), str)
                or _hostname(question[0].get("name"), session.config.regional) != host):
            raise Denied("加密 DNS 问题与目标不匹配")
        blocked = None
        try:
            addresses = _dns_addresses(session, host, typ, answer.get("Answer", []))
        except BlockedRegion as exc:
            if not _transport_dns(session):
                raise
            # The authenticated resolver answered correctly. Only its clean
            # connection can be used again, never the target or the denial.
            blocked = exc.country
        # Only authenticated, fully framed responses can return to this session.
        # Never cache an answer or downgrade the resolver transport.
        if (persistent and status.startswith(b"HTTP/1.1 ") and
                all(v.lower() == b"keep-alive" for v in headers.get(b"connection", []))
                and _dns_return(session, tls)):
            writer = None
        if blocked is not None:
            raise BlockedRegion(blocked)
        return addresses
    finally:
        if borrower is not None:
            session.dns_borrowers.discard(borrower)
        if writer is not None:
            session.drop(writer)


async def _query_both(session, target):
    # A transported switch queues each family separately. Never wake every
    # waiting name for the same set of HTTP/1 streams.
    slot = session.dns_slot
    queued = _transport_dns(session)
    if not queued and session.dns_borrowers and len(session.dns_idle or ()) < 2:
        await asyncio.wait(tuple(session.dns_borrowers), timeout=DNS_PAIR_WAIT)
        if session.closed:
            raise Denied("网关已锁定")

    refused = False

    async def lookup(typ):
        nonlocal refused
        if slot is None:
            return await _dns(session, target, typ)
        for allow_burst in (True, False):
            async with slot(queued, allow_burst=allow_burst) as idle_only:
                if refused:
                    raise Denied("同一目标的解析已被拒绝")
                try:
                    answer = await _dns(session, target, typ, can_reopen=lambda: not refused,
                                        idle_only=idle_only, fresh=not allow_burst)
                    if answer is not None:
                        return answer
                except BlockedRegion:
                    # Mark refusal before a waiting sibling can acquire a slot.
                    refused = True
                    raise
        raise Denied("解析连接不可用")

    # Both families must succeed for admission. Cancel outstanding requests on failure.
    tasks = [asyncio.create_task(lookup(typ)) for typ in ("A", "AAAA")]
    try:
        v4, v6 = await asyncio.gather(*tasks)
    except BlockedRegion:
        # Only drain a sibling already reading an authenticated DoH stream.
        # Its read deadline still applies. Bound even a stalled body, inside
        # the original caller deadline. Never use the result for admission.
        if queued and (active := session.dns_borrowers.intersection(tasks)):
            await asyncio.wait(active, timeout=DNS_REUSE_TIMEOUT)
        raise
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    addresses = tuple(dict.fromkeys(v4 + v6))
    if not addresses:
        raise Denied("目标没有可用公网地址")
    return addresses


async def _resolve(session, name):
    if session.closed:
        raise Denied("网关已锁定")
    target = _hostname(name, session.config.regional)
    try:
        ipaddress.ip_address(target)
    except ValueError:
        pass
    else:
        return [_public_ip(target, session.countries)]

    # One event loop owns the session. Share work only while it is in flight,
    # never a completed answer, a failure or a connection's policy decision.
    query = session.pending_dns.get(target)
    if query is None or query.task.done():
        query = _PendingDNS(asyncio.create_task(_query_both(session, target)))
        session.pending_dns[target] = query
    query.waiters += 1
    try:
        addresses = await asyncio.shield(query.task)
    finally:
        query.waiters -= 1
        if not query.waiters:
            if session.pending_dns.get(target) is query:
                del session.pending_dns[target]
            if not query.task.done():
                if not session.closed:
                    query.task.cancel()
                await asyncio.gather(query.task, return_exceptions=True)
            elif not query.task.cancelled():
                # A cancelled waiter can miss a simultaneous upstream failure
                # before shield forwards it. Observe it without hiding cancellation.
                query.task.exception()
    if session.closed:
        raise Denied("网关已锁定")
    return [_public_ip(addr, session.countries) for addr in addresses]


def _trace_country(body, countries, session=None):
    fields = {}
    for line in body.splitlines():
        key, sep, value = line.partition(b"=")
        if key in (b"loc", b"ip"):
            if not sep or key in fields or not value.isascii():
                raise Denied("境外出口核验响应格式错误")
            fields[key] = value.decode("ascii")
    loc = fields.get(b"loc", "")
    if loc in BLOCKED_COUNTRIES:
        raise PolicyDenied("探测到已封锁地区的出口 " + loc)
    if countries is None or loc not in countries.country_codes or loc in UNKNOWN_COUNTRIES:
        raise PolicyDenied("出口地区无法确认，已阻断")
    address = _public_ip(fields.get(b"ip", ""), countries)
    if session is not None:
        # Only compare within this process. The observed IP never enters the panel or disk.
        session.exit_marker = hashlib.blake2s(ipaddress.ip_address(address).packed, key=_MARKER_KEY).digest()
    return loc


async def _exit_response(session, tls):
    await tls.request((f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {TRACE_NAME}\r\n"
                       "Accept: text/plain\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n").encode("ascii"))
    status, headers = _parse_headers(await tls.until(b"\r\n\r\n", HEADER_LIMIT))
    if not re.fullmatch(rb"HTTP/1\.[01] 200(?: .*)?", status):
        raise Denied("境外出口核验端点不可用")
    return _trace_country(await tls.body(headers, b"text/plain", 8192), session.countries, session)


async def _verify_exit(session, tunnel_ready=None):
    addr = _public_ip(RESOLVER_IP, session.countries)
    # The cold tunnel of a user-initiated speed test gates both DNS requests.
    # Bound a silent entry without shortening activation or heartbeat budgets.
    writer = None
    try:
        if tunnel_ready is not None and session.speed_test:
            observe = getattr(session.config.local_core, "observe_transport", None)
            monitor = asyncio.create_task(observe()) if callable(observe) else None
            try:
                async with asyncio.timeout(SPEED_FIRST_TUNNEL_TIMEOUT):
                    reader, writer = await _tunnel(session, addr, 443)
            finally:
                if monitor is not None:
                    monitor.cancel()
                    await asyncio.gather(monitor, return_exceptions=True)
        else:
            reader, writer = await _tunnel(session, addr, 443)
        if tunnel_ready is not None:
            tunnel_ready.set()
        return await _exit_response(session, InnerTLS(reader, writer, TRACE_NAME))
    finally:
        # Cancellation may arrive during observer shutdown, after CONNECT.
        if writer is not None:
            session.drop(writer)


def _probe_reason(exc):
    if isinstance(exc, KernelLost):
        return str(exc)
    if isinstance(exc, RelayDenied):
        return strict_upstream.RelayHandshakeError.MESSAGES[exc.code]
    if not isinstance(exc, Denied):
        return _message(exc)
    if isinstance(exc, ProxyAuthDenied):
        hop = "第二跳" if getattr(exc, "gateway_stage", "") == "secondHop" else "第一跳"
        return hop + "代理认证未通过，请检查凭据"
    # Never forward arbitrary text from a nested check into a probe summary.
    detail = str(exc)
    if "拒绝 CONNECT" in detail:
        return "代理拒绝 CONNECT，请检查代理及凭据"
    if "认证" in detail or "用户名" in detail or "凭据" in detail:
        return "代理认证未通过，请检查凭据"
    if "地区" in detail:
        return "地区核验未通过，已阻断"
    if "没有可用公网地址" in detail:
        return "目标没有可用公网地址"
    if "SOCKS5" in detail:
        return "固定 SOCKS5 第二跳未能连接目标，已阻断"
    return "响应或策略核验未通过，已阻断"


async def _probe_target(session, target, addr):
    reader, writer = await _tunnel(session, addr, 443)
    try:
        tls = InnerTLS(reader, writer, target)
        await tls.request(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
        # Start the first control stream only after the authenticated target
        # request. Its hop clock must not include the preceding CONNECT and TLS.
        # The response and a separate exit check are still required for access.
        if session.pulse_prepare is not None:
            session.pulse_prepare.start()
        status, _ = _parse_headers(await tls.until(b"\r\n\r\n", HEADER_LIMIT))
        match = re.fullmatch(rb"HTTP/1\.[01] ([23][0-9]{2})(?: .*)?", status)
        if not match:
            raise Denied("外网 HTTPS 验证失败")
        return int(match[1])
    finally:
        session.drop(writer)


async def _probe(session):
    # A new Session owns each probe. The three operations include their tunnels,
    # so the separate hop totals must not be added to the wall-clock total.
    timer = session.probe_timings = _ProbeTimings()
    session.cancelled_probe_ms = None

    target = "example.com"

    # Mihomo acknowledges loopback CONNECT before dialing the remote node.
    # Admit parallel DoH only after the first real relay tunnel succeeds.
    # Reuse the exit tunnel itself, with no extra dial or timeout extension.
    ready = asyncio.Event() if session.config.local_core and session.config.second else None

    async def verify_exit():
        with timer.stage("exit"):
            if ready is not None:
                return await _verify_exit(session, ready)
            return await _verify_exit(session)

    async def lookup():
        if ready is not None:
            await ready.wait()
        with timer.stage("dns"):
            return (await _resolve(session, target))[0]

    async def check():
        exit_country = None
        if session.config.regional:
            # Both control operations use the already validated resolver IP and
            # configured hops. Never send a guest name or open the target early.
            tasks = [asyncio.create_task(verify_exit()), asyncio.create_task(lookup())]
            try:
                exit_country, addr = await asyncio.gather(*tasks)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        else:
            addr = await lookup()
        with timer.stage("targetTls"):
            status = await _probe_target(session, target, addr)
        if session.config.local_core:
            _check_chain(session)
        result = dict(ok=True, target=target, address=addr, status=status, timingsMs=timer.report())
        if exit_country:
            result["exitCountry"] = exit_country
        return result

    try:
        return await asyncio.wait_for(check(), SETUP_TIMEOUT)
    except asyncio.CancelledError:
        # Certificate rejection may interrupt a live probe. Keep only public
        # durations for the owner, never turn user cancellation into a result.
        session.cancelled_probe_ms = timer.report()
        raise
    except Exception as exc:
        stage = timer.failure_stages.get(id(exc)) or timer.interrupted or (
            "exit" if session.config.regional else "dns")
        if isinstance(exc, KernelLost):
            stage, code = "firstHop", "kernel"
        elif isinstance(exc, TimeoutError):
            stage = getattr(exc.__cause__, "gateway_stage", stage)
            code = "timeout"
        elif isinstance(exc, ProxyAuthDenied):
            code = "auth"
        elif isinstance(exc, RelayDenied):
            code = exc.code
        elif isinstance(exc, ssl.SSLError):
            code = "tls"
        elif isinstance(exc, PolicyDenied):
            code = "policy"
        elif isinstance(exc, (OSError, EOFError)):
            code = "network"
        else:
            code = "unverified"
        raise ProbeError(_probe_reason(exc), stage, timer.report(), failure_code=code) from None
    finally:
        session.probe_timings = None


def _destination(txt, default_port, connect=False):
    if not txt or any(c in txt for c in "/@?#\\") or txt.endswith(":"):
        raise Denied("目标地址格式无效")
    parts = urlsplit("//" + txt)
    if not parts.hostname or parts.username is not None or (connect and parts.port is None):
        raise Denied("请指定合法的目标主机和端口")
    port = parts.port if parts.port is not None else default_port
    return _hostname(parts.hostname), _port(port)


def _request(head, headers):
    words = head.split(b" ")
    if len(words) != 3 or words[2] not in (b"HTTP/1.1", b"HTTP/1.0"):
        raise Denied("只支持 HTTP/1.x 显式代理")
    if not words[1] or any(c <= 32 or c >= 127 for c in words[1]):
        raise Denied("HTTP 目标格式无效")
    method, uri = words[0].decode("ascii"), words[1].decode("ascii")
    if method == "CONNECT":
        host, port = _destination(uri, 443, connect=True)
        if port != 443:
            raise Denied("CONNECT 仅允许 HTTPS 的 443 端口")
        return method, host, port, b"", 0
    if method not in METHODS:
        raise Denied("不支持该 HTTP 方法")
    url = urlsplit(uri)
    if url.scheme != "http" or url.fragment or "\\" in uri:
        raise Denied("明文 HTTP 需要完整的 http:// 目标地址")
    host, port = _destination(url.netloc, 80)
    if port != 80:
        raise Denied("明文 HTTP 仅允许 80 端口")
    declared_hosts = headers.get(b"host", [])
    if len(declared_hosts) > 1 or (declared_hosts and _destination(declared_hosts[0].decode("ascii"), 80) != (host, port)):
        raise Denied("请求目标和 Host 头不一致")
    lengths = headers.get(b"content-length", [b"0"])
    if len(lengths) != 1 or not re.fullmatch(rb"[0-9]{1,9}", lengths[0]) or int(lengths[0]) > 64 * 1024 * 1024:
        raise Denied("HTTP 请求正文过大或长度无效")
    if any(k in headers for k in (b"transfer-encoding", b"upgrade", b"expect", b"trailer")):
        raise Denied("请使用 HTTPS 进行升级、流式或分块请求")
    strip = {b"host", b"connection", b"keep-alive", b"proxy-connection", b"proxy-authorization",
             b"proxy-authenticate", b"te", b"forwarded", b"via", b"x-forwarded-host", b"x-forwarded-for"}
    for value in headers.get(b"connection", []):
        for token in value.lower().split(b","):
            token = token.strip()
            if not TOKEN.fullmatch(token) or token in {b"content-length", b"host"}:
                raise Denied("Connection 头无效")
            strip.add(token)
    path = (url.path or "/") + (("?" + url.query) if url.query else "")
    host_header = "[" + host + "]" if ":" in host else host
    lines = [(method + " " + path + " HTTP/1.1").encode("ascii"), ("Host: " + host_header).encode("ascii")]
    lines.extend(k + b": " + val for k, vals in headers.items() if k not in strip for val in vals)
    lines.append(b"Connection: close")
    return method, host, port, b"\r\n".join(lines) + b"\r\n\r\n", int(lengths[0])


class _TunnelIdle(Exception):
    """Both directions of an established tunnel have gone quiet."""


@dataclass
class _TunnelActivity:
    last: float
    writing: int = 0
    expires_at: int | None = None


class ForwardingRevoked(Denied):
    def __init__(self):
        super().__init__("转发许可已失效")


def _require_permit(permitted):
    if permitted is not None and not permitted():
        raise ForwardingRevoked()


async def _copy(reader, writer, byte_count=None, *, activity=None, flow=None, direction="downloaded", permitted=None):
    remaining = byte_count
    while remaining is None or remaining:
        size = 32768 if remaining is None else min(32768, remaining)
        if activity is None:
            chunk = await asyncio.wait_for(reader.read(size), IDLE_TIMEOUT)
        else:
            # The relay owns one idle deadline for both tunnel readers.
            chunk = await reader.read(size)
        if not chunk:
            if remaining:
                raise Denied("请求正文不完整")
            return
        if activity is not None and activity.expires_at is not None:
            _grant_remaining(activity.expires_at)
        # A read can complete after revocation even if the bytes were buffered
        # while the peer was still eligible. Do not wait for watchdog cleanup.
        _require_permit(permitted)
        if flow is not None and direction == "downloaded" and flow.data["firstByteMs"] is None:
            flow.first_byte()
        writer.write(chunk)
        if activity is not None:
            activity.writing += 1
        await asyncio.wait_for(writer.drain(), IDLE_TIMEOUT)
        if flow is not None:
            flow.count(direction, len(chunk))
        if activity is not None:
            activity.last = asyncio.get_running_loop().time()
            activity.writing -= 1
        if remaining is not None:
            remaining -= len(chunk)


async def _relay(client_in, client_out, remote_in, remote_out, flow=None, *, expires_at=None, permitted=None):
    loop = asyncio.get_running_loop()
    activity = _TunnelActivity(loop.time(), expires_at=expires_at)
    upload = asyncio.create_task(_copy(client_in, remote_out, activity=activity, flow=flow,
                                       direction="uploaded", permitted=permitted))
    download = asyncio.create_task(_copy(remote_in, client_out, activity=activity, flow=flow, permitted=permitted))
    pending = {upload, download}
    try:
        while pending:
            # A blocked drain has its own hard timeout even while the other
            # direction is busy. Let it report a write failure, not idle.
            timeout = IDLE_TIMEOUT if activity.writing else activity.last + IDLE_TIMEOUT - loop.time()
            if expires_at is not None:
                # Recheck real time after sleep or a system clock correction, even if idle.
                timeout = min(timeout, _grant_remaining(expires_at), 1.0)
            if timeout <= 0:
                raise _TunnelIdle
            done, pending = await asyncio.wait(pending, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            if download in done:
                return
            if upload in done and remote_out.can_write_eof():
                _require_permit(permitted)
                remote_out.write_eof()
    finally:
        upload.cancel()
        download.cancel()
        await asyncio.gather(upload, download, return_exceptions=True)


class _TLSFields:
    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise Denied("TLS ClientHello 长度无效")
        value = self.data[self.pos:self.pos + n]
        self.pos += n
        return value

    def number(self, n):
        return int.from_bytes(self.take(n), "big")

    def vector(self, n):
        return self.take(self.number(n))

    def more(self):
        return self.pos < len(self.data)


def _check_ech_outer(payload):
    # RFC 9849 section 5. The first ClientHelloOuter includes the encapsulated key.
    outer = _TLSFields(payload)
    if outer.number(1) != 0:
        raise Denied("ECH 兼容仅接受 ClientHelloOuter")
    kdf, aead = outer.number(2), outer.number(2)
    outer.number(1)  # ECH configuration ID
    enc, ciphertext = outer.vector(2), outer.vector(2)
    if not kdf or aead in (0, 0xffff) or not enc or not ciphertext or outer.more():
        raise Denied("ECH 外层扩展格式错误")


def _server_name(body, region_filter=False, allow_ech=False):
    hello = _TLSFields(body)
    if hello.number(2) not in (0x0301, 0x0302, 0x0303):
        raise Denied("不支持该 TLS 握手版本")
    hello.take(32)
    hello.vector(1)
    ciphers = hello.vector(2)
    compression = hello.vector(1)
    if len(ciphers) < 2 or len(ciphers) % 2 or not compression:
        raise Denied("TLS 握手格式错误")
    if not hello.more():
        return None, False
    extensions = _TLSFields(hello.vector(2))
    if hello.more():
        raise Denied("TLS 扩展长度错误")
    seen = set()
    name = None
    while extensions.more():
        kind = extensions.number(2)
        payload = extensions.vector(2)
        if kind in seen:
            raise Denied("TLS 扩展重复")
        seen.add(kind)
        if region_filter and kind == 0xfe0d:
            if not allow_ech:
                raise ECHRequired("严格地区策略无法核对加密的 TLS 主机名（ECH），已阻断")
            _check_ech_outer(payload)
        if kind != 0:
            continue
        extension = _TLSFields(payload)
        names = _TLSFields(extension.vector(2))
        if extension.more():
            raise Denied("TLS 主机名长度错误")
        while names.more():
            typ = names.number(1)
            entry = bytes(names.vector(2))
            if typ == 0:
                if name is not None or not entry:
                    raise Denied("TLS 主机名无效")
                name = _hostname(entry.decode("ascii"))
    return name, 0xfe0d in seen


async def _read_hello(reader):
    encoded, handshake = bytearray(), bytearray()
    length = None
    while length is None or len(handshake) < length:
        header = await reader.readexactly(5)
        n = int.from_bytes(header[3:5], "big")
        if header[0] != 22 or header[1] != 3 or not 0 < n <= 16384 or len(encoded) + n + 5 > 65536:
            raise Denied("443 端口仅允许标准 TLS ClientHello")
        fragment = await reader.readexactly(n)
        encoded.extend(header + fragment)
        handshake.extend(fragment)
        if len(handshake) >= 4 and length is None:
            if handshake[0] != 1:
                raise Denied("首个 TLS 消息必须为 ClientHello")
            length = 4 + int.from_bytes(handshake[1:4], "big")
            if length > 65536:
                raise Denied("TLS 握手过大")
    if len(handshake) != length:
        raise Denied("TLS 握手包含未验证的附加消息")
    return encoded, handshake[4:]


async def _secure_hello(reader, session, host, addr):
    encoded, body = await _read_hello(reader)
    cfg = session.config
    rule = claude_rules.match_host(host, cfg.allowed_rule_ids, cfg.custom_domains,
                                   dict(cfg.custom_deadlines) if cfg.custom_deadlines else None) if cfg.regional else None
    sni, has_ech = _server_name(body, session.config.regional, rule is not None)
    if sni:
        sni = _hostname(sni, session.config.regional)
    if host != addr:
        if sni != host:
            raise Denied("TLS 主机名与 CONNECT 域名不一致")
    elif sni and sni != addr:
        if addr not in await _resolve(session, sni):
            raise Denied("TLS 主机名未指向申请的 IP")
    return encoded, rule if has_ech else None


def _failure(exc, phase):
    """Use the operation and exception type, never a substring in a translated message."""
    if isinstance(exc, ECHRequired):
        return "blocked", "ech"
    if isinstance(exc, GrantExpired):
        return "blocked", "ech"
    if isinstance(exc, PolicyDenied):
        return "blocked", "policy"
    hop = getattr(exc, "gateway_stage", None)
    # asyncio.wait_for wraps the cancelled operation in TimeoutError. Only
    # reuse the exact interrupted hop, never guess from a previous operation.
    if not hop and isinstance(exc, TimeoutError) and isinstance(exc.__cause__, asyncio.CancelledError):
        hop = getattr(exc.__cause__, "gateway_stage", None)
    if hop in ("firstHop", "secondHop"):
        return "error", hop
    if phase == "request" and isinstance(exc, Denied):
        return "blocked", "request"
    return "error", phase


def _message(exc):
    if isinstance(exc, Denied):
        return str(exc)
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "上游、解析或请求超时，已阻断"
    if isinstance(exc, ssl.SSLError):
        return "TLS 证书或握手验证失败，已阻断"
    return "网络连接或协议验证失败，已阻断"


class Engine:
    """Thread-safe coordinator for a dedicated asyncio transport loop."""
    def __init__(self, on_event=None, data_path=None):
        self._path = Path(data_path) if data_path else geodb.path_for(Path(__file__).parent)
        self._data = None
        self._stamp = None
        self._session = None
        self.admit_gate = None
        self.link_failure = None
        self.peer_gate = None
        self._probes = set()
        self._observer_key = None
        self._epoch = 0
        self._view = dict(running=False, active=0, listenIp="", listenPort=0, exitCountry=None)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, name="VMGate relay", daemon=True)
        self._thread.start()
        self._events = None
        if on_event:
            self._events = queue.Queue(maxsize=200)
            def deliver():
                while True:
                    item = self._events.get()
                    if item is None:
                        return
                    with contextlib.suppress(Exception):
                        on_event(item)
            threading.Thread(target=deliver, name="VMGate activity", daemon=True).start()

    def _run_loop(self):
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def _emit(self, kind, message, **fields):
        if self._events:
            with contextlib.suppress(queue.Full):
                self._events.put_nowait(dict(kind=kind, message=message, **fields))

    def _snapshot(self):
        # The control thread may read status between any two instructions.
        # Publish once, after all ingress-specific fields have been assembled.
        self._view = self._status_view(self._session)

    def _status_view(self, s):
        live = bool(s and not s.closed and s.server and s.server.is_serving())
        return dict(running=live, active=max(0, s.active - s.observers) if live else 0,
                    connectionSession=s.traffic.session if live else None,
                    listenIp=s.config.listen if live else "", listenPort=s.config.port if live else 0,
                    exitCountry=s.exit_country if live else None)

    def connections(self):
        session = self._session
        if not session or session.closed or not self._view["running"]:
            return None
        view = session.traffic.snapshot()
        return view if self._session is session and not session.closed else None

    def rule_activity(self):
        session = self._session
        if not session or session.closed or not self._view["running"]:
            return None
        view = session.traffic.rule_snapshot()
        return view if self._session is session and not session.closed else None

    def set_observer_key(self, key):
        async def update():
            self._observer_key = key
            if self._session:
                self._session.traffic.authorize(key)
        self._call(update())

    def status(self):
        return self._view.copy()

    def _call(self, coro):
        try:
            return asyncio.run_coroutine_threadsafe(coro, self._loop).result()
        except (ValueError, RuntimeError) as exc:
            if isinstance(exc, Denied):
                raise
            raise Denied(_message(exc)) from None
        except Exception as exc:
            raise Denied(_message(exc)) from None

    def _lock(self):
        self._epoch += 1
        if self._session:
            self._session.cancel()
        self._session = None
        for probe in tuple(self._probes):
            probe.cancel()
        self._snapshot()

    async def _stop(self):
        # Controller records the specific lock reason synchronously. A second
        # generic event queued here could arrive after that or even after a restart.
        self._lock()

    def stop(self):
        self._call(self._stop())

    async def _verify(self, session):
        if session.config.regional:
            try:
                await asyncio.to_thread(domain_policy.verify_policy)
                stat = self._path.stat()
            except domain_policy.DomainPolicyError as exc:
                raise Denied(str(exc)) from None
            except OSError:
                raise Denied("地区数据库缺失，拒绝出网") from None
            stamp = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
            if self._stamp != stamp:
                data = await asyncio.to_thread(Countries, self._path)
                self._data, self._stamp = data, stamp
            session.countries = self._data
        _check_chain(session)
        result = await _probe(session)
        session.exit_country = result.get("exitCountry")
        return result

    async def _probe_only(self, raw):
        session = Session(Config.read(raw))
        live = self._session
        self._probes.add(session)
        session.tasks.add(asyncio.current_task())
        try:
            result = await self._verify(session)
            if live and live is self._session and live.config == session.config:
                if session.config.regional and (not live.exit_marker or live.exit_marker != session.exit_marker
                                                or live.exit_country != session.exit_country):
                    raise ProbeError("实际出口已变化或无法核对，已锁网。请确认上游后手动开启。",
                                     "exit", result.get("timingsMs", {}))
                live.exit_country = session.exit_country
                live.countries = session.countries
                self._snapshot()
            return result
        except Exception:
            if session.config.regional and live and live is self._session and live.config == session.config:
                live.cancel()
                self._session = None
                self._snapshot()
                self._emit("state", "严格出口复核失败，已关闭监听并断开现有连接")
            raise
        finally:
            session.tasks.discard(asyncio.current_task())
            session.cancel()
            self._probes.discard(session)

    def probe(self, config):
        return self._call(self._probe_only(config))

    def _heartbeat_exit(self, session):
        return _verify_exit(session)

    async def _heartbeat(self, token, due=None):
        live = self._session
        if not live or live.closed or live.guard_token is not token or token is None:
            raise Denied("网关会话已结束")
        session = Session(live.config)
        session.countries = live.countries
        self._probes.add(session)
        session.tasks.add(asyncio.current_task())
        stage = "exit" if live.config.regional else "dns"
        try:
            _check_chain(session)
            # The deadline starts at the scheduled time even if the worker
            # wakes late. Use a private copy until the entire chain passes.
            now = monotonic_ns() / 1e9
            session.pulse_due = due if due is not None else now
            session.pulse_hops = dict(live.pulse_hops or {})
            deadline = session.pulse_due + link_guard.HEARTBEAT_TIMEOUT
            timeout = deadline - now
            if timeout <= 0:
                raise TimeoutError
            if live.config.regional:
                country = await asyncio.wait_for(self._heartbeat_exit(session), timeout)
                if not (live.exit_marker and session.exit_marker and country and live.exit_country):
                    raise HeartbeatError("unverified", stage)
                if live.exit_marker != session.exit_marker or country != live.exit_country:
                    raise HeartbeatError("changed", stage)
            elif not await asyncio.wait_for(_dns(session, "example.com", "A"), timeout):
                raise Denied("出口心跳未返回有效地址")
            verified = monotonic_ns() / 1e9
            if verified >= deadline:
                raise TimeoutError
            if self._session is not live or live.closed:
                raise Denied("网关会话已结束")
            if session.config.local_core:
                _check_chain(session)
            live.pulse_hops = session.pulse_hops
            return verified
        except Exception as exc:
            if self._session is live:
                # Revoke transport immediately, even if the controller thread is busy.
                live.cancel()
                self._snapshot()
            if isinstance(exc, HeartbeatError):
                raise
            stage = getattr(exc, "gateway_stage", getattr(exc.__cause__, "gateway_stage", stage))
            code = ("kernel" if isinstance(exc, KernelLost) else
                    "timeout" if isinstance(exc, TimeoutError) else
                    "auth" if isinstance(exc, ProxyAuthDenied) else
                    "tls" if isinstance(exc, ssl.SSLError) else
                    "network" if isinstance(exc, (OSError, EOFError)) else "unverified")
            raise HeartbeatError(code, stage) from None
        finally:
            session.tasks.discard(asyncio.current_task())
            session.cancel()
            self._probes.discard(session)

    def heartbeat(self, token, *, due=None):
        return self._call(self._heartbeat(token, due))

    def _lost_proxy(self, session, stage, reason=None):
        if self._session is not session or session.closed or not session.guard_token:
            return
        session.cancel()
        self._snapshot()
        # The controller will call stop() on this event loop. Never wait on it here.
        threading.Thread(target=session.guard_token, args=(stage, reason), daemon=True,
                         name="VMGate upstream loss").start()

    async def _bind(self, session):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            if sys.platform.startswith("linux") and self.admit_gate is not None:
                from deploy.linux_host import LISTENER_MARK
                mark_option = getattr(socket, "SO_MARK", None)
                if mark_option is None:
                    raise Denied("Linux 宿主缺少受保护监听所需的 SO_MARK。")
                sock.setsockopt(socket.SOL_SOCKET, mark_option, LISTENER_MARK)
                if sock.getsockopt(socket.SOL_SOCKET, mark_option) != LISTENER_MARK:
                    raise Denied("Linux 网关监听标记未生效。")
            sock.bind((session.config.listen, session.config.port))
            sock.setblocking(False)
            server = await asyncio.start_server(lambda r, w: self._accept(session, r, w),
                sock=sock, limit=HEADER_LIMIT, backlog=32, start_serving=False)
        except BaseException:
            sock.close()
            raise
        return server

    async def _start(self, raw):
        self._lock()
        epoch = self._epoch
        session = Session(Config.read(raw))
        self._session = session
        session.traffic.authorize(self._observer_key)
        session.tasks.add(asyncio.current_task())
        try:
            result = await self._verify(session)
            if self._epoch != epoch or session.closed:
                raise Denied("启动已取消")
            server = await self._bind(session)
            session.server = server
            if self._epoch != epoch or session.closed:
                server.close()
                raise Denied("启动已取消")
            session.guard_token = self.link_failure
            session.link_failure = self._lost_proxy
            await server.start_serving()
            if self._epoch != epoch or session.closed:
                raise Denied("启动已取消")
            self._snapshot()
            self._emit("state", "链路验证通过，正在复核来宾和宿主状态。")
            return result
        except BaseException:
            session.tasks.discard(asyncio.current_task())
            session.cancel()
            if self._session is session:
                self._session = None
                self._snapshot()
            raise
        finally:
            session.tasks.discard(asyncio.current_task())

    def start(self, config):
        return self._call(self._start(config))

    def _reserve_control_slot(self, session, writer):
        return False

    def _accept(self, session, reader, writer):
        peer = writer.get_extra_info("peername")
        if (session is not self._session or session.closed or (self.admit_gate and not self.admit_gate())
                or not peer or peer[0] != session.config.guest
                or (session.active - session.observers >= MAX_CLIENTS and
                    not self._reserve_control_slot(session, writer))
                or (getattr(self, "peer_gate", None) and not self.peer_gate())):
            _abort(writer)
            return
        session.keep(writer)
        session.active += 1
        self._snapshot()
        task = asyncio.create_task(self._client(session, reader, writer))
        session.tasks.add(task)
        def finished(t):
            session.tasks.discard(t)
            session.drop(writer)
            session.active -= 1
            self._snapshot()
        task.add_done_callback(finished)

    def _http_errors(self, session, writer):
        return True

    async def _incoming(self, session, reader, writer):
        head, headers = await asyncio.wait_for(_headers(reader), 8)
        if head == HELLO:
            if session.observers >= 2:
                return
            session.observers += 1
            self._snapshot()
            try:
                # The observer is a local protocol. Its input never reaches
                # the proxy request parser, event log or upstream sockets.
                with contextlib.suppress(ValueError, OSError, asyncio.TimeoutError, EOFError):
                    await session.traffic.observe(reader, writer, headers)
            finally:
                session.observers -= 1
            return
        return _request(head, headers)

    async def _web_tunnel(self, session, addr, port):
        return await _tunnel(session, addr, port)

    def _web_request(self, session, port):
        return contextlib.nullcontext(self._web_tunnel)

    def _can_forward(self, session, peer):
        # Check the live, in-memory deadlines. Neighbor-table reads belong to
        # admission and the identity guard, not the per-chunk data path.
        gate = getattr(self, "admit_gate", None)
        return not session.closed and (gate is None or gate())

    async def _client(self, session, reader, writer):
        upstream = None
        host = None
        committed = False
        flow, outcome, reason, suggest = None, "closed", "", False
        phase, failed_stage = "request", None
        try:
            incoming = await self._incoming(session, reader, writer)
            if incoming is None:
                return
            method, host, port, request, count = incoming
            peer = writer.get_extra_info("peername")
            def permitted():
                return self._can_forward(session, peer)

            _require_permit(permitted)
            source = peer[1] if isinstance(peer, tuple) and len(peer) >= 2 else None
            flow = session.traffic.begin(source, host, port)
            if session.config.regional:
                _hostname(host, True)
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    pass
                else:
                    raise PolicyDenied("严格地区策略要求使用域名，已阻断 IP 字面量请求")

            async def client_hello(address):
                nonlocal committed
                # Once the 200 is queued, a failed drain must not append a 403.
                _require_permit(permitted)
                writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                committed = True
                await writer.drain()
                return await _secure_hello(reader, session, host, address)

            async def connect():
                nonlocal upstream, phase
                rule = None
                initial = request
                if method == "CONNECT" and session.config.regional:
                    initial, rule = await client_hello(None)
                expiry = rule.expires_at if rule else None
                if expiry is not None:
                    # The deadline only applies when this ClientHello actually
                    # used ECH. Normal TLS for the same host is unaffected.
                    grant_timer.reschedule(asyncio.get_running_loop().time() + _grant_remaining(expiry))
                phase = "dns"
                _require_permit(permitted)
                async with self._web_request(session, port) as dial:
                    addresses = await _resolve(session, host)
                    _require_permit(permitted)
                    if expiry is not None:
                        _grant_remaining(expiry)
                    if rule and rule.ip_policy == "anthropic":
                        for address in addresses:
                            ip = ipaddress.ip_address(address)
                            if not any(ip in prefix for prefix in ANTHROPIC_INGRESS):
                                raise PolicyDenied("Claude ECH 目标不属于 Anthropic 入站网段，已阻断")
                    addr = addresses[0]
                    # Measure the remaining tunnel wait from the DNS decision.
                    phase = "connect"
                    start = session.traffic.clock()
                    remote, upstream = await dial(session, addr, port)
                _require_permit(permitted)
                if expiry is not None:
                    _grant_remaining(expiry)
                flow.connected(addr, elapsed(start, session.traffic.clock()), rule.id if rule else None)
                if method == "CONNECT" and not session.config.regional:
                    phase = "request"
                    initial, _ = await client_hello(addr)
                phase = "transfer"
                _require_permit(permitted)
                upstream.write(initial)
                await upstream.drain()
                _require_permit(permitted)
                if expiry is not None:
                    _grant_remaining(expiry)
                flow.transferring(len(initial))
                if rule:
                    session.traffic.rule_hit(rule.id)
                return addr, remote, rule

            # One setup budget includes CONNECT acknowledgement, ClientHello,
            # resolution, tunnel setup and the first upstream write.
            try:
                async with asyncio.timeout(None) as grant_timer:
                    addr, remote, rule = await asyncio.wait_for(connect(), SETUP_TIMEOUT)
            except TimeoutError:
                if grant_timer.expired():
                    raise GrantExpired() from None
                raise
            message = "经上游代理连接"
            if rule:
                check = "已核验地区和 Anthropic 入站 IP" if rule.ip_policy == "anthropic" else "已核验地区"
                source = "自定义" if rule.id in session.config.custom_domains else "Claude"
                message = f"{source} ECH 规则 {rule.id}，{check}"
            self._emit("allow", message, host=host, address=addr)
            # TLS_STREAM is internal to the web adapter. It is never accepted
            # as a request method by the explicit proxy parser.
            if method in ("CONNECT", "TLS_STREAM"):
                await _relay(reader, writer, remote, upstream, flow=flow,
                             expires_at=rule.expires_at if rule else None, permitted=permitted)
            else:
                await _copy(reader, upstream, count, flow=flow, direction="uploaded", permitted=permitted)
                committed = True
                await _copy(remote, writer, flow=flow, permitted=permitted)
        except _TunnelIdle:
            reason = f"HTTPS 隧道双向空闲 {IDLE_TIMEOUT} 秒，已关闭连接"
            self._emit("idle", reason, host=host)
        except asyncio.CancelledError:
            reason = "会话已停止"
            raise
        except Exception as exc:
            outcome, failed_stage = _failure(exc, phase)
            suggest = isinstance(exc, ECHRequired)
            reason = _message(exc)
            if suggest and flow is not None and not session.closed:
                session.traffic.ech_denied(host)
            if isinstance(exc, (GrantExpired, ForwardingRevoked)):
                committed = True
                _abort(writer)
                if upstream:
                    session.drop(upstream)
                    upstream = None
            self._emit("deny" if outcome == "blocked" else "error", reason, host=host, stage=failed_stage)
            if (flow is not None and outcome == "blocked" and not isinstance(exc, (GrantExpired, ForwardingRevoked))
                    and not session.closed and not reader.at_eof()):
                await session.traffic.identify_denial(flow)
            if not committed and not session.closed and self._http_errors(session, writer):
                with contextlib.suppress(OSError, RuntimeError, asyncio.TimeoutError):
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await asyncio.wait_for(writer.drain(), 1)
        finally:
            if flow is not None:
                session.traffic.finish(flow, outcome, reason, suggest, failed_stage)
            if upstream:
                session.drop(upstream)
            # Gracefully flush already-authorized buffered response bytes. Emergency stop
            # always aborts the same writer directly through the session registry.
            if not session.closed:
                writer.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(writer.wait_closed(), 1)

    def close(self):
        """Release the relay thread on process shutdown (stop alone permits restart)."""
        if self._loop.is_closed():
            return
        self.stop()
        async def drain():
            pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        self._call(drain())
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=3)
        self._loop.close()
        if self._events:
            with contextlib.suppress(queue.Empty):
                self._events.get_nowait()
            self._events.put_nowait(None)
