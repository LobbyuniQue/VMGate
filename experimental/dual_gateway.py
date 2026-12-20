"""G7's mutually exclusive web and explicit HTTP ingress on the same VMnet."""
import asyncio
from weakref import WeakSet

import core
from experimental.g7_control import MODES, ModeControl, START_TIMEOUT
from experimental.web_gateway import Ingress, WebEngine, origin_request


_MODE_REQUEST = b"POST /_vmgate/v1/mode HTTP/1.1"
_CONTROL_SLOTS = 2
_CONTROL_TIMEOUT = .55


class DualIngress(Ingress):
    # A pause discards every authorization. Do not let Windows keep the
    # synthetic address cached for the full server-side handshake window.
    answer_ttl = 1

    def __init__(self, engine, session):
        super().__init__(engine, session)
        session.control = ModeControl(engine.switch_key, engine.desired_mode)
        self.wake = asyncio.Event()
        self.paused = False
        self.draining = False
        self.drainer = None
        self.switching = False
        self.control_only = WeakSet()
        self.reserved = WeakSet()
        self.replies = set()

    def close(self):
        super().close()
        self.wake.set()
        if self.drainer and self.drainer is not asyncio.current_task():
            self.drainer.cancel()

    def fail_mode(self):
        self.engine._lost_proxy(self.session, "firstHop", "mode")

    def watchdog(self):
        try:
            if self.ready and self.session.control.failed():
                return self.fail_mode()
        except Exception:
            return self.fail_mode()
        super().watchdog()

    def mode_ready(self):
        # A traffic pause does not change or renew the negotiated mode.
        return self.ready and (not self.draining or self.paused) and self.session.control.ready()

    def allowed(self, mode=None):
        return not self.paused and self.mode_ready() and (mode is None or self.session.control.mode == mode)

    def accept(self, reader, writer):
        # Only port 80 can receive the mode handshake. A request accepted
        # while suspended cannot turn into an application request later.
        if not self.ready:
            return core._abort(writer)
        if writer.get_extra_info("sockname")[1] == self.port("http"):
            if not self.allowed():
                if self.session.control.key is None:
                    return core._abort(writer)
                self.control_only.add(writer)
        elif not self.allowed("transparent"):
            return core._abort(writer)
        super().accept(reader, writer)

    def submit(self, peer, data):
        if self.allowed("transparent"):
            super().submit(peer, data)

    async def answer(self, data, peer, *, deadline=None):
        if self.allowed("transparent"):
            answer = await super().answer(data, peer, deadline=deadline)
            if self.allowed("transparent"):
                return answer

    async def drain_previous(self):
        """Discard all prior guest work without renewing the live upstream checks."""
        self.draining = True
        s = self.session
        self.leases.clear()
        previous = s.tasks.difference(self.replies)
        previous.update(q.task for q in s.pending_dns.values())
        s.cancel_clients(self.replies)
        self.engine._snapshot()
        # Never wait on the new helper requests. Bounded cleanup prevents a
        # delayed DNS completion from re-authorizing an old target.
        if previous:
            self.drainer = asyncio.current_task()
            try:
                _, pending = await asyncio.wait(previous, timeout=1)
            finally:
                self.drainer = None
            if pending or s.pending_dns or s.dns_idle:
                self.fail_mode()
                raise core.Denied("原有连接未关闭，已锁网。")
        self.leases.clear()
        self.draining = False
        self.engine._snapshot()
        self.wake.set()

    async def reply(self, head, headers, writer):
        # Strictly reserved local request. Neither accepted nor rejected
        # control frames enter the upstream parsers, traffic records or logs.
        frame = headers.get(b"x-vmgate", ())
        if (head != _MODE_REQUEST or len(frame) != 1 or
                headers != {b"host": [self.session.config.listen.encode("ascii")],
                            b"x-vmgate": frame, b"content-length": [b"0"], b"connection": [b"close"]}):
            return
        control = self.session.control
        try:
            was_ready = control.ready()
            body = control.reply(frame[0])
            if control.failed():
                return self.fail_mode()
        except Exception:
            return self.fail_mode()
        if body is None:
            return
        task = asyncio.current_task()
        self.replies.update((task, writer))
        task.add_done_callback(lambda t: self.replies.difference_update((t, writer)))
        if was_ready and not control.ready() and not self.paused and not self.draining:
            try:
                await self.drain_previous()
            except (Exception, asyncio.CancelledError):
                self.fail_mode()
                raise
        if not self.valid(writer.get_extra_info("peername")):
            return
        self.engine._snapshot()
        self.wake.set()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode("ascii") +
                     b"\r\nConnection: close\r\n\r\n" + body)
        await writer.drain()


class DualEngine(WebEngine):
    """Control and data use the same caller identity and admission gates."""
    ingress_type = DualIngress
    desired_mode = "transparent"
    switch_key = None

    def _reserve_control_slot(self, session, writer):
        # Saturating the application limit must not evict the paired helper.
        # No other port or request type can borrow these short-lived slots.
        group = session.server
        if (session.control.key is None or len(group.reserved) >= _CONTROL_SLOTS
                or writer.get_extra_info("sockname")[1] != group.port("http")):
            return False
        group.reserved.add(writer)
        return True

    def _snapshot(self):
        super()._snapshot()
        s = self._session
        if self._view["running"] and getattr(s, "control", None) is not None:
            ready = s.server.mode_ready()
            self._view = dict(self._view, ingressMode=s.control.mode, modeReady=ready,
                              active=0 if s.server.paused else self._view["active"],
                              trafficPaused=s.server.paused,
                              helperActive=s.control.active(), switching=not ready)

    def status(self):
        view = super().status()
        view.setdefault("trafficPaused", False)
        return view

    async def _incoming(self, session, reader, writer):
        group = session.server
        if writer in group.reserved or writer in group.control_only:
            asyncio.current_task().add_done_callback(lambda _: group.reserved.discard(writer))
            try:
                async with asyncio.timeout(_CONTROL_TIMEOUT):
                    head, headers = await core._headers(reader)
                    if group.valid(writer.get_extra_info("peername")):
                        await group.reply(head, headers, writer)
            except (core.Denied, OSError, TimeoutError):
                core._abort(writer)
            return None
        if writer.get_extra_info("sockname")[1] != group.port("http"):
            if group.allowed("transparent"):
                return await super()._incoming(session, reader, writer)
            return None
        async with asyncio.timeout(8):
            head, headers = await core._headers(reader)
            if not group.valid(writer.get_extra_info("peername")):
                return None
            if b"x-vmgate" in headers or b"/_vmgate/v1/mode" in head.lower():
                return await group.reply(head, headers, writer)
            if not group.allowed():
                return None
            if session.control.mode == "proxy":
                return core._request(head, headers)
            result = origin_request(head, headers)
            group.authorized(result[1])
            return result

    async def _transition(self, mode):
        s = self._session
        if not s or s.closed or not s.server or not s.server.is_serving():
            raise core.Denied("网关已锁定，请重新开启。")
        group = s.server
        if group.paused:
            raise core.Denied("请先恢复出网，再切换接入模式。")
        if group.switching:
            raise core.Denied("正在确认来宾模式，请稍候。")
        group.switching = True
        try:
            async with asyncio.timeout(START_TIMEOUT + .5):
                if mode is not None and mode != s.control.mode:
                    try:
                        s.control.change(mode)
                    except ValueError as exc:
                        raise core.Denied("切换助手未确认，已锁网。") from exc
                    await group.drain_previous()
                while s is self._session and not s.closed and self.admit_gate() and not s.control.failed():
                    if group.allowed():
                        self._snapshot()
                        return
                    group.wake.clear()
                    await group.wake.wait()
                raise core.Denied("来宾模式未确认或网关已锁定。")
        except (Exception, asyncio.CancelledError):
            group.fail_mode()
            raise
        finally:
            group.switching = False

    def switch_mode(self, mode):
        if mode not in MODES:
            raise core.Denied("未知接入模式")
        self._call(self._transition(mode))

    def wait_mode(self):
        self._call(self._transition(None))

    async def _pause_traffic(self, s, paused):
        if not s or s is not self._session or s.closed or not s.server:
            raise core.Denied("原网关会话已结束，请重新开启。")
        group = s.server
        if group.switching or group.draining:
            raise core.Denied("网关状态正在变化，仍可立即锁网。")
        try:
            if paused != group.paused:
                # Close admission before the first await. On resume also retire
                # any half-read requests from the pause before rechecking trust.
                group.paused = True
                await group.drain_previous()
            if (s is not self._session or s.closed or not group.is_serving()
                    or not self.admit_gate() or (not paused and not self.peer_gate())):
                raise core.Denied("网关准入或来宾身份已失效，已锁网。")
            if not group.mode_ready():
                group.fail_mode()
                raise core.Denied("来宾模式未确认，已锁网。")
            group.paused = paused
            self._snapshot()
        except (Exception, asyncio.CancelledError):
            group.fail()
            raise

    def pause_traffic(self, paused: bool):
        if type(paused) is not bool:
            raise core.Denied("暂停状态无效。")
        # Bind the request to the session seen by its caller. An old resume
        # must never open traffic on a replacement gateway.
        self._call(self._pause_traffic(self._session, paused))
