"""A pipe-only front end to G7's DNS-directed Web policy, for one switch."""
import asyncio
import contextlib
import struct
import subprocess
import time

import core
import strict_upstream
from experimental import web_gateway as web
from . import pulse
from .flows import SwitchTraffic

HEADER = struct.Struct("!cII")
PORTS = {"dns": 53, "http": 80, "tls": 443}
FRAME_LIMIT = 32768
MAX_QUEUE = 1 << 20
ACK_WINDOW = 1.5
REFRESH_MARGIN = 4.0
REFRESH_INTERVAL = core.DNS_IDLE_SECONDS - REFRESH_MARGIN
CABLE_WAIT = 7  # No permit during this phase. The adapter exits independently at 10 s.
WEB_START_WINDOW = 16.0
WEB_READY_TTL = 5.0
WEB_START_LIMIT = 8


async def read_frame(reader):
    op, number, length = HEADER.unpack(await reader.readexactly(HEADER.size))
    if length > FRAME_LIMIT:
        raise core.Denied("交换机返回了异常的消息长度")
    return op, number, await reader.readexactly(length)


class _GuestWriter:
    """Small StreamWriter contract consumed by core.Engine, no host TCP peer."""
    def __init__(self, ingress, number, source, port):
        self.ingress, self.number = ingress, number
        self.reader = asyncio.StreamReader(limit=core.HEADER_LIMIT)
        self.reader.set_transport(self)
        self.transport = self
        cfg = ingress.session.config
        self.addrs = {"peername": (cfg.guest, source), "sockname": (cfg.listen, port)}
        self.closed = False

    def get_extra_info(self, key, default=None):
        return self.addrs.get(key, default)

    def write(self, data):
        if self.closed or not self.ingress.valid(self.addrs["peername"]):
            raise ConnectionAbortedError
        for offset in range(0, len(data), FRAME_LIMIT):
            self.ingress.send(b"D", self.number, data[offset:offset+FRAME_LIMIT])

    async def drain(self):
        if self.closed:
            raise ConnectionAbortedError
        await self.ingress.process.stdin.drain()

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.ingress.streams.pop(self.number, None)
        self.reader.feed_eof()
        if self.ingress.ready:
            self.ingress.send(b"X", self.number)

    abort = close

    async def wait_closed(self):
        if self.ingress.process:
            await self.ingress.process.stdin.drain()

    def pause_reading(self):
        # Never let a stalled guest consume unbounded memory on the shared IPC.
        self.reader.set_exception(ConnectionAbortedError("receive queue full"))
        self.close()

    def resume_reading(self):
        pass


class PipeIngress(web.Ingress):
    answer_ttl = 1

    def __init__(self, engine, session):
        super().__init__(engine, session)
        self.streams = {}
        self.process = self.reader = None
        self.priming = None
        self.web_until = 0
        self.web_started = 0
        self.web_slots = {}
        self.negotiating = False
        self.refresh_at = 0
        self.dns_metrics = dict(warmups=0, warmFailures=0, reopens=0, servfail=0, answers=0, lastMs=None)
        session.dns_reopen = self._reopen_dns
        self.dns_slots = asyncio.Semaphore(2)
        self.dns_burst = asyncio.Semaphore(2)
        session.dns_slot = self._dns_slot
        self.counter = self.ack = self.lease = 0
        self.dhcp_stage = "waiting"
        self.dhcp_start = self.dhcp_ms = None
        self.counters = (0, 0, 0, 0)
        self.tcp = {name: None for name in ("dns", "http", "tls")}

    def port(self, name):
        return PORTS[name]

    async def bind(self, ports):
        link = self.engine.binding
        try:
            self.process = await asyncio.create_subprocess_exec(
                str(self.engine.binary), "-vmnet", str(link.number), "-mac",
                ":".join(link.mac[i:i+2] for i in range(0, 12, 2)),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW,
                limit=FRAME_LIMIT * 2)
            async with asyncio.timeout(6):
                if await read_frame(self.process.stdout) != (b"R", 0, b""):
                    raise core.Denied("网卡组件握手失败")
            return self
        except BaseException:
            self.close()
            raise

    def send(self, op, number, payload=b""):
        if not self.ready or len(payload) > FRAME_LIMIT:
            raise ConnectionAbortedError
        writer = self.process.stdin
        if writer.transport.get_write_buffer_size() > MAX_QUEUE:
            self.fail("queue")
            raise ConnectionAbortedError
        writer.write(HEADER.pack(op, number, len(payload)) + payload)

    async def start_serving(self):
        self.ready = True
        self.bound_at = self.ack = time.monotonic()
        self.first_deadline = self.bound_at + (CABLE_WAIT if self.engine.cable_pending else 1)
        self.reader = asyncio.create_task(self._pump())
        self.watchdog()

    def watchdog(self):
        if not self.ready:
            return
        try:
            now = time.monotonic()
            if self.lease and now >= self.lease:
                return self.fail("lease")
            if not self.lease and now - self.bound_at > 90:
                return self.fail("address" if self.dhcp_stage == "waiting" else self.dhcp_stage)
            if not self.is_serving():
                return self.fail("control")
            if self.engine.cable_pending:
                if self.counter or now >= self.first_deadline:
                    return self.fail()
            elif self.engine.admit_gate():
                if not self.counter:
                    self.ack = now
                    self.dhcp_start = now
                self.active_once = True
                self.counter += 1
                self.send(b"H", self.counter)
                self._maintain_dns(now)
            elif self.active_once or now - self.bound_at > 1:
                return self.fail()
        except Exception:
            return self.fail()
        self.timer = asyncio.get_running_loop().call_later(.20, self.watchdog)

    def is_serving(self):
        return (self.ready and self.process.returncode is None and not self.reader.done()
                and time.monotonic() < (self.ack + ACK_WINDOW if self.counter else self.first_deadline))

    def valid(self, peer):
        return self.is_serving() and time.monotonic() < self.lease and super().valid(peer)

    def fail(self, reason="adapter"):
        self.engine._lost_proxy(self.session, "switch", reason)

    def sendto(self, response, peer):
        self.send(b"Q", peer[1], response)

    def _can_prepare(self):
        peer = (self.session.config.guest, 53)
        if self.lease:
            return self.valid(peer)
        # While waiting for DHCP only the fixed control name can be warmed.
        # Normal requests still need valid(), including an unexpired lease.
        return bool(self.counter and self.is_serving() and super().valid(peer))

    @contextlib.asynccontextmanager
    async def _dns_slot(self, queued, *, allow_burst=True):
        # Bound both cold dials and reuse without caching a DNS answer. Waiting
        # consumes the original request deadline and confers no right to send.
        extra = bool(queued and allow_burst and self.dns_slots.locked() and self.session.dns_idle
                     and len(self.session.dns_borrowers) >= 2
                     and time.monotonic() < self.web_until and not self.dns_burst.locked())
        slots = self.dns_burst if extra else self.dns_slots
        async with slots if queued else contextlib.nullcontext():
            if not self._can_prepare():
                raise core.Denied("加密 DNS 连接许可已失效")
            yield extra

    def _reopen_dns(self):
        if not self._can_prepare():
            return False
        self.dns_metrics["reopens"] += 1
        return True

    def _maintain_dns(self, now):
        # Reuse the adapter watchdog. No per-request timers, disk cache or
        # second resolver. Avoid competing with live A/AAAA or a previous warmup.
        if (self.session.closed or now < self.refresh_at or self.session.pending_dns
                or self.priming is not None and not self.priming.done()):
            return
        loop_time = asyncio.get_running_loop().time()
        remaining = sorted((expiry.when() - loop_time
                            for _, expiry in (self.session.dns_idle or {}).values()), reverse=True)
        if len(remaining) >= 2 and remaining[1] > REFRESH_MARGIN:
            self.refresh_at = now + remaining[1] - REFRESH_MARGIN
            return
        if not self._can_prepare():
            return
        self.refresh_at = now + REFRESH_INTERVAL
        self.priming = asyncio.create_task(self._prime_resolver())
        self.session.tasks.add(self.priming)
        self.priming.add_done_callback(self.session.tasks.discard)

    async def _prime_resolver(self, fresh_type=None):
        if not self._can_prepare():
            return
        self.dns_metrics["warmups"] += 1
        try:
            async with asyncio.timeout(web.DNS_BUDGET):
                if fresh_type is None:
                    await core._resolve(self.session, core.RESOLVER_NAME)
                else:
                    await core._dns(self.session, core.RESOLVER_NAME, fresh_type, fresh=True)
        except (ValueError, OSError, EOFError, TimeoutError):
            # Proxy loss still revokes the session in _tunnel. A failed
            # optimization never allows a direct lookup or an unchecked name.
            self.dns_metrics["warmFailures"] += 1
            self.engine._emit("state", "加密 DNS 连接未就绪，首次解析仍需完成全部检查。")
        except Exception:
            self.fail("dns")

    async def answer(self, data, peer, *, deadline=None):
        # Both address families share the caller's original time budget.
        started = time.monotonic()
        response = await super().answer(data, peer, deadline=deadline)
        if response:
            if response[3] & 15 == 2:
                self.dns_metrics["servfail"] += 1
            elif response[7]:
                self.dns_metrics["answers"] += 1
                self.dns_metrics["lastMs"] = round((time.monotonic() - started) * 1000)
                self._prepare_web(1)
        return response

    def _lease_ack(self, now):
        first = not self.lease
        self.lease = now + 60
        if first:
            self.dhcp_stage = "leased"
            if self.dhcp_start is not None:
                self.dhcp_ms = round((now - self.dhcp_start) * 1000)
            self.engine._emit("state", "已确认本次独立 DHCP 租约。")
            self.engine._snapshot()
            self._maintain_dns(now)
            # Only the first lease can start this short burst. No renewal,
            # probe or DNS refresh can keep a standby connection alive.
            second = self.session.config.second
            if second and second.scheme == "socks5" and self.session.guard_token:
                self.web_until = now + WEB_START_WINDOW
                self._prepare_web(1)
                # DHCP can arrive while the watchdog is still replacing the
                # preflight pair. Never start speculative dials alongside that
                # repair or a real query. A skipped burst is not rescheduled.
                prepared = self.session.pulse_prepare
                if (prepared and prepared.last_greeting >= pulse.GREETING_WAIT
                        and (self.priming is None or self.priming.done())
                        and len(self.session.dns_idle or ()) == 2
                        and not self.session.pending_dns and not self.session.dns_borrowers
                        and core._transport_dns(self.session) and self._can_prepare()):
                    for family in ("A", "AAAA"):
                        task = asyncio.create_task(self._prime_resolver(family))
                        self.session.tasks.add(task)
                        task.add_done_callback(self.session.tasks.discard)

    def _prepare_web(self, limit):
        # On a transported link keep the first SOCKS handshake, then let
        # actual requests drive negotiation. Refilling two spare sockets at
        # CONNECT time competes with the first page and its exit check.
        if self.session.pulse_prepare is not None and (self.web_started or self.negotiating):
            return
        if (len(self.web_slots) >= limit or time.monotonic() >= self.web_until or self.web_started >= WEB_START_LIMIT
                or not self.valid((self.session.config.guest, 443))):
            return
        while len(self.web_slots) < limit and self.web_started < WEB_START_LIMIT:
            self.web_started += 1
            task = asyncio.create_task(self._authenticate_web())
            self.web_slots[task] = None
            self.session.tasks.add(task)
            task.add_done_callback(self.session.tasks.discard)

    async def _authenticate_web(self):
        task = asyncio.current_task()
        if not self.valid((self.session.config.guest, 443)):
            self.web_slots.pop(task, None)
            return None
        try:
            async with asyncio.timeout(WEB_READY_TTL):
                reader, writer = await core._open_chain(self.session, None)
        except (OSError, EOFError, core.Denied):
            # Auth refusal and lost first hops already revoke the session in
            # _open_chain. Do not retry a failed speculative negotiation.
            self.web_slots.pop(task, None)
            self.web_until = 0
            return None
        except Exception:
            self.web_slots.pop(task, None)
            self.fail("control")
            return None
        if task in self.web_slots:
            self.web_slots[task] = asyncio.get_running_loop().call_later(
                WEB_READY_TTL, self._expire_web, task, writer)
        return reader, writer, time.monotonic() + WEB_READY_TTL

    def _expire_web(self, task, writer):
        if self.web_slots.pop(task, None) is not None:
            self.session.drop(writer)

    @contextlib.asynccontextmanager
    async def requested_tunnel(self, port):
        """Overlap one requested SOCKS method exchange with fresh DNS.

        The guest has already supplied an authorized HTTP Host or TLS SNI.
        This is a single-use dial, never a standby or a retry.
        """
        session, peer = self.session, (self.session.config.guest, port)
        if not self.valid(peer):
            raise core.Denied("来宾出网许可已失效")
        approved = asyncio.Event()
        claimed = False

        async def before_auth():
            await approved.wait()
            if not self.valid(peer):
                raise core.Denied("来宾出网许可已失效")
            core._check_chain(session)

        async def finish(owner, address, target_port):
            nonlocal claimed
            if owner is not session or port != target_port or claimed or not self.valid(peer):
                raise core.Denied("来宾出网许可已失效")
            addr = core._public_ip(address, session.countries)
            approved.set()
            reader, writer = await pending
            claimed = True
            return await self._finish_web(reader, writer, addr, port)

        pending = asyncio.create_task(core._open_chain(session, None, on_greeting=before_auth))
        session.tasks.add(pending)
        self.negotiating = True
        try:
            yield finish
        finally:
            self.negotiating = False
            session.tasks.discard(pending)
            if not claimed and not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            if not claimed and not pending.cancelled() and pending.exception() is None:
                session.drop(pending.result()[1])

    async def _finish_web(self, reader, writer, address, port):
        session = self.session
        peer = (session.config.guest, port)
        try:
            if not self.valid(peer):
                raise core.Denied("来宾出网许可已失效")
            if (writer.is_closing() or reader.at_eof() or reader.exception()
                    or getattr(reader, "_buffer", None)):
                raise core.Denied("固定代理在收到目标前返回了异常数据")
            core._check_chain(session)
            addr = core._public_ip(address, session.countries)
            self._prepare_web(2)
            await strict_upstream.socks5_finish(reader, writer, addr, port)
            if not self.valid(peer):
                raise core.Denied("来宾出网许可已失效")
            return reader, writer
        except BaseException as exc:
            session.drop(writer)
            if isinstance(exc, strict_upstream.FixedRelayError):
                raise core.Denied(str(exc)) from None
            raise

    async def web_tunnel(self, address, port):
        session = self.session
        peer = (session.config.guest, port)
        if not self.valid(peer):
            raise core.Denied("来宾出网许可已失效")
        # The caller already checked this request's HTTP Host / TLS SNI and
        # resolved both address families. Never store a name or an answer here.
        while self.web_slots:
            task = min(self.web_slots, key=lambda t: not t.done())
            expiry = self.web_slots.pop(task)
            if expiry:
                expiry.cancel()
            try:
                slot = await task
            except asyncio.CancelledError:
                # The caller can be cancelled after the stream was returned
                # but before this task resumed to take ownership of it.
                if task.done() and not task.cancelled() and task.result() is not None:
                    session.drop(task.result()[1])
                raise
            if slot is None:
                raise core.Denied("固定代理握手未完成")
            reader, writer, deadline = slot
            if time.monotonic() >= deadline or writer.is_closing() or reader.at_eof():
                session.drop(writer)
                continue
            return await self._finish_web(reader, writer, address, port)
        if not self.valid(peer):
            raise core.Denied("来宾出网许可已失效")
        return await core._tunnel(session, address, port)

    async def _pump(self):
        try:
            previous_ack = 0
            while self.ready:
                op, number, body = await read_frame(self.process.stdout)
                now = time.monotonic()
                if self.lease and now >= self.lease:
                    return self.fail("lease")
                if not self.counter or now - self.ack >= ACK_WINDOW:
                    return self.fail("control")
                if op == b"K" and previous_ack < number <= self.counter and len(body) == 16:
                    previous_ack = number
                    self.ack = now
                    self.counters = struct.unpack("!4I", body)
                elif op == b"B" and number in (2, 6) and not body and not self.lease:
                    # Offers and NAKs are diagnostic only. They never renew a
                    # control, address or heartbeat deadline.
                    self.dhcp_stage = "offered" if number == 2 else "nak"
                    self.engine._snapshot()
                elif op == b"L" and not number and not body:
                    self._lease_ack(now)
                elif op == b"Q" and 0 < number <= 65535 and 12 <= len(body) <= 1232:
                    self.udp = self
                    self.submit((self.session.config.guest, number), body)
                elif op == b"O" and len(body) == 4 and number and number not in self.streams:
                    src, dst = struct.unpack("!HH", body)
                    if not src or dst not in PORTS.values():
                        raise ValueError
                    item = _GuestWriter(self, number, src, dst)
                    self.streams[number] = item
                    self.accept(item.reader, item)
                elif op in (b"D", b"F", b"X") and number and bool(body) == (op == b"D"):
                    item = self.streams.get(number)
                    if not item:
                        continue
                    if op == b"D":
                        if not self.valid(item.get_extra_info("peername")):
                            raise ValueError
                        item.reader.feed_data(body)
                    elif op == b"F":
                        item.reader.feed_eof()
                    else:
                        item.reader.set_exception(ConnectionResetError())
                        item.close()
                else:
                    raise ValueError
        except Exception:
            if self.ready:
                self.fail()

    def close(self):
        self.ready = False
        self.web_until = 0
        for task, expiry in self.web_slots.items():
            if expiry:
                expiry.cancel()
                if task.done() and not task.cancelled():
                    self.session.drop(task.result()[1])
            task.cancel()
        self.web_slots.clear()
        self.session.dns_reopen = None
        self.session.dns_slot = None
        if self.priming and not self.priming.done():
            self.priming.cancel()
        if self.timer:
            self.timer.cancel()
        self.leases.clear()
        if self.reader and self.reader is not asyncio.current_task():
            self.reader.cancel()
        for item in tuple(self.streams.values()):
            item.abort()
        proc, self.process = self.process, None
        if proc:
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    proc.kill()
            proc.stdin.close()
            asyncio.create_task(proc.wait())


class SwitchEngine(web.WebEngine):
    ingress_type = PipeIngress
    cable_pending = False

    def __init__(self, binding, binary, on_event=None):
        self.binding = binding
        self.binary = binary
        self.verified_at = 0
        self.pulse_stats = dict(started=0, reserved=0, selected=0)
        super().__init__(on_event)

    def _check_listener(self, session):
        cfg = session.config
        if (cfg.listen != self.binding.service or cfg.guest != self.binding.guest or
                not cfg.regional or cfg.allowed_rule_ids or cfg.custom_domains or cfg.custom_deadlines):
            raise core.Denied("免安装入口要求匹配专用地址、严格地区检查及空例外表。")

    async def _verify(self, session):
        # Reuse only this session's clean, authenticated DoH connections from
        # preflight. There is no shared pool or cached result across starts.
        session.dns_idle = {}
        session.traffic = SwitchTraffic()
        if (getattr(session.config.local_core, "has_entry_transport", False) is True
                and session.config.second and session.config.second.scheme == "socks5" and self._session is session):
            session.pulse_prepare = pulse.Prepared(session, self.link_failure)
        result = await super()._verify(session)
        # Binding the adapter and returning to the owner can take time. These
        # are not additional proofs of the exit.
        self.verified_at = time.monotonic()
        return result

    def _heartbeat_exit(self, session):
        live = self._session
        if live is not None and live.pulse_prepare is not None:
            return live.pulse_prepare.verify(session, self.pulse_stats)
        return pulse.verify(session, self.pulse_stats)

    def _can_forward(self, session, peer):
        # DHCP and adapter control are separate from the host and exit leases.
        return not session.closed and session.server.valid(peer)

    async def _web_tunnel(self, session, addr, port):
        return await session.server.web_tunnel(addr, port)

    def _web_request(self, session, port):
        group = session.server
        if (session.pulse_prepare is not None and not group.web_slots and not group.negotiating
                and group.web_until > 0 and port in (80, 443)):
            return group.requested_tunnel(port)
        return super()._web_request(session, port)

    def disconnect(self, session, number):
        async def cancel():
            live = self._session
            if live and not live.closed and self.peer_gate():
                live.traffic.disconnect(session, number)
        self._call(cancel())

    def _status_view(self, s):
        view = super()._status_view(s)
        group = s.server if view["running"] else None
        view.update(mode="agentless", dhcp=bool(group and group.lease > time.monotonic()),
                    dhcpStage=group.dhcp_stage if group else None,
                    dhcpMs=group.dhcp_ms if group else None,
                    adapterPid=group.process.pid if group else None)
        return view

    def counters(self):
        state = self._session
        group = state.server if state and not state.closed else None
        return group.counters if group else (0, 0, 0, 0)

    def dns_health(self):
        state = self._session
        group = state.server if state and not state.closed else None
        return dict(group.dns_metrics, timeouts=group.dns_timeouts) if group else {}
