"""One exit check. A slow SOCKS greeting may cost one extra control connection."""
import asyncio
import time

import core
import link_guard
import strict_upstream


# Leave time to complete both authenticated hops under the original deadlines.
GREETING_WAIT = 1.5
FIRST_CHECK_DELAY = 1.0
MIN_WAIT = 1.0
FIRST_MARGIN = .20
MIN_FIRST_MARGIN = .04
SECOND_MARGIN = 2.0
PREPARE_PAUSE = .25


def prepared_due(verified, previous_due):
    """Advance only the first check for the cable barrier.

    Keep at least one normal greeting interval in the next hop window,
    even when the previous trace took longer than usual. A new first-hop
    ack can occur just after the previous due time.
    The actual hop deadlines still use ack times, not this schedule.
    """
    if previous_due is None:
        return verified + FIRST_CHECK_DELAY
    return min(verified + link_guard.HEARTBEAT,
               previous_due + link_guard.HOP_SILENCE - GREETING_WAIT)


class Prepared:
    """A single, one-use SOCKS authentication for the next control check.

    Only for the explicitly transported TLS node. The first-hop clock runs
    independently of the exit check. No CONNECT, TLS or exit vote is staged.
    """
    def __init__(self, live, guard):
        self.live, self.guard = live, guard
        self.pending = self.timer = None
        self.first = None
        self.last_greeting = 0.0

    def reserve_after(self):
        # One healthy slow path should not generate an extra dial on every
        # pulse. This changes only the hedge, never a lease or a due time.
        if self.last_greeting <= GREETING_WAIT:
            return GREETING_WAIT
        return min(GREETING_WAIT + .30, self.last_greeting + .10)

    def close(self):
        if self.timer:
            self.timer.cancel()
        if self.pending and not self.pending.done():
            self.pending.cancel()

    def _fail(self, stage, code):
        if self.live.closed:
            return
        if self.live.link_failure:
            self.live.link_failure(self.live, stage, code)
        else:
            self.live.cancel()

    def _ack(self):
        stamp = time.monotonic()
        if self.live.closed:
            raise core.KernelLost()
        if self.first is not None and stamp >= self.first + link_guard.HOP_SILENCE:
            raise TimeoutError
        if self.timer:
            self.timer.cancel()
        self.first = stamp
        self.timer = asyncio.get_running_loop().call_later(
            link_guard.HOP_SILENCE, self._fail, "firstHop", "timeout")

    def start(self):
        if self.live.closed or self.pending is not None or not callable(self.guard):
            raise core.Denied("心跳准备状态已失效")
        self.pending = asyncio.create_task(self._authenticate())
        self.pending.add_done_callback(self._finished)

    def _finished(self, task):
        # Even a preparation failure during the previous exit check is terminal.
        if task.cancelled():
            self._fail("secondHop", "timeout")
        elif error := task.exception():
            code = ("auth" if isinstance(error, core.ProxyAuthDenied) else
                    "timeout" if isinstance(error, TimeoutError) else "network")
            self._fail(getattr(error, "gateway_stage", "secondHop"), code)

    async def _negotiate(self, leg):
        """Race only the method reply, never credentials or destinations."""
        attempts = []
        winner = None
        elapsed = 0.0

        def accept():
            nonlocal winner, elapsed
            if winner is not None or self.live.closed:
                raise asyncio.CancelledError
            # Called synchronously after method validation, before any auth write.
            winner = asyncio.current_task()
            if self.first is not None:
                elapsed = time.monotonic() - self.first
            for task in attempts:
                if task is not winner:
                    task.cancel()

        previous = self.first
        primary = asyncio.create_task(core._open_chain(leg, None, on_greeting=accept, on_first=self._ack))
        attempts.append(primary)
        try:
            # The cable barrier checks earlier than the later pulses. Do not
            # spend its shorter lead time waiting on a stalled method reply.
            delay = self.reserve_after()
            if previous is None:
                delay = min(delay, FIRST_CHECK_DELAY)
            await asyncio.wait(attempts, timeout=delay)
            if primary.done() or winner or self.first == previous or self.live.closed:
                stream = await primary
                self.last_greeting = elapsed
                return stream, None
            # The original first-hop clock remains authoritative. A second
            # local CONNECT cannot refresh it or rescue an observed failure.
            spare = asyncio.create_task(core._open_chain(leg, None, on_greeting=accept, on_first=None))
            attempts.append(spare)
            done, _ = await asyncio.wait(attempts, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                if not task.cancelled():
                    task.result()
            if winner is None:
                raise core.Denied("心跳协商已中止")
            stream = await winner
            self.last_greeting = elapsed if winner is primary else 0.0
            return stream, winner is spare
        finally:
            for task in attempts:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*attempts, return_exceptions=True)

    async def _authenticate(self):
        # The preparatory leg has no listener or traffic and cannot renew a
        # probe. Hand ownership to this exact live session before returning.
        leg = core.Session(self.live.config)
        leg.countries, leg.guard_token = self.live.countries, self.guard
        try:
            async with asyncio.timeout(link_guard.HOP_SILENCE):
                (reader, writer), reserve = await self._negotiate(leg)
            leg.writers.remove(writer)
            self.live.keep(writer)
            return reader, writer, self.first, reserve
        finally:
            leg.cancel()

    async def verify(self, probe, stats):
        if (self.live.closed or self.pending is None or self.live.config is not probe.config
                or self.live.countries is not probe.countries or probe.pulse_due is None):
            raise core.HeartbeatError("unverified", "firstHop")
        stats["started"] += 1
        address = core._public_ip(core.RESOLVER_IP, probe.countries)
        async with core._hop_window(probe, "secondHop"):
            reader, writer, first, reserve = await self.pending
            self.pending = None
            if reserve is not None:
                stats["reserved"] += 1
            self.live.writers.remove(writer)
            probe.keep(writer)
            previous = probe.pulse_hops.get("firstHop")
            if first is None or (previous is not None and not previous < first < previous + link_guard.HOP_SILENCE):
                raise core.HeartbeatError("timeout", "firstHop")
            probe.pulse_hops["firstHop"] = first
            while (delay := probe.pulse_due - time.monotonic()) > 0:
                await asyncio.sleep(delay)
            core._check_chain(probe)
            if not await asyncio.to_thread(probe.config.local_core.owns_port):
                raise core.KernelLost()
            now = time.monotonic()
            if self.live.closed or now >= first + link_guard.HOP_SILENCE:
                raise core.HeartbeatError("timeout", "firstHop")
            prior = probe.pulse_hops.get("secondHop")
            if (now >= probe.pulse_due + link_guard.HEARTBEAT_TIMEOUT
                    or prior is not None and now >= prior + link_guard.HOP_SILENCE):
                raise core.HeartbeatError("timeout", "secondHop")
            self.start()
            await strict_upstream.socks5_finish(reader, writer, address, 443)
        country = await core._exit_response(probe, core.InnerTLS(reader, writer, core.TRACE_NAME))
        if reserve:
            stats["selected"] += 1
        return country


def schedule(verified, previous_start):
    """Spend idle time before spending the next SOCKS greeting window.

    A fixed post-check pause drifts past the point at which a normal greeting
    can beat a speculative dial. Leave one greeting and scheduling headroom
    before the *previous* first-hop deadline. Never overlap two probes.
    """
    latest = previous_start + link_guard.HOP_SILENCE - GREETING_WAIT - 2 * MIN_FIRST_MARGIN
    start = max(verified, min(verified + PREPARE_PAUSE, latest))
    # Advance CONNECT and its timeout by precisely the idle time saved.
    due = start + (link_guard.HEARTBEAT - PREPARE_PAUSE)
    return start, due


def _delay(probe, now):
    old = probe.pulse_hops
    second = probe.config.second
    if not (second and second.scheme == "socks5" and probe.pulse_due and old
            and "firstHop" in old and "secondHop" in old):
        return 0
    return _wait_limit(old, now, FIRST_MARGIN)


def _wait_limit(old, now, first_margin):
    return min(GREETING_WAIT, old["firstHop"] + link_guard.HOP_SILENCE - now - first_margin,
               old["secondHop"] + link_guard.HOP_SILENCE - now - SECOND_MARGIN)


async def _open(leg, address, greeted):
    reader, writer = await core._tunnel(leg, address, 443, on_greeting=greeted)
    tls = core.InnerTLS(reader, writer, core.TRACE_NAME)
    await tls.handshake()
    return tls


def _superseded_timeout(task, greeted, previous, peer):
    """Only a missing method reply can be superseded by an already confirmed tunnel."""
    if peer.closed or greeted.is_set() or task.cancelled():
        return False
    error = task.exception()
    if not isinstance(error, TimeoutError) or getattr(error, "gateway_stage", None) != "secondHop":
        return False
    # _hop_window records an ack only after authentication and the complete
    # CONNECT reply, never on a greeting. Both hops must meet their old clocks.
    deadline = previous["secondHop"] + link_guard.HOP_SILENCE
    return (previous["secondHop"] < peer.pulse_hops["secondHop"] < deadline
            <= time.monotonic() < peer.pulse_due + link_guard.HEARTBEAT_TIMEOUT)


async def verify(probe, stats):
    """Only for SwitchEngine heartbeats. No guest requests ever race."""
    stats["started"] += 1
    now = time.monotonic()
    delay = _delay(probe, now)
    if delay < MIN_WAIT:
        return await core._verify_exit(probe)

    address = core._public_ip(core.RESOLVER_IP, probe.countries)
    previous = probe.pulse_hops.copy()
    greeted = asyncio.Event()
    first = asyncio.create_task(_open(probe, address, greeted.set))
    attempts = {first: probe}
    reserve = None
    try:
        # Never try another route or renew a timer. Only prepare a second
        # transport if the first hop replied but the SOCKS greeting is late.
        await asyncio.wait(attempts, timeout=delay)
        # Fast local CONNECT replies leave room for a normal SOCKS greeting.
        # Use this probe's measured cost only to postpone a speculative dial,
        # never to move the original deadlines or to send CONNECT earlier.
        first_cost = probe.pulse_hops["firstHop"] - now
        if first_cost > 0 and not first.done() and not greeted.is_set() and not probe.closed:
            margin = max(MIN_FIRST_MARGIN, 4 * first_cost)
            until = min(probe.pulse_due, now + _wait_limit(previous, now, margin))
            left = until - time.monotonic()
            if left > 0:
                await asyncio.wait(attempts, timeout=left)
        stamp = time.monotonic()
        if (not first.done() and not greeted.is_set() and not probe.closed
                and first_cost > 0
                and stamp + first_cost < previous["firstHop"] + link_guard.HOP_SILENCE
                and stamp < previous["secondHop"] + link_guard.HOP_SILENCE
                and stamp < probe.pulse_due):
            reserve = core.Session(probe.config)
            reserve.countries = probe.countries
            reserve.pulse_due = probe.pulse_due
            reserve.pulse_hops = previous.copy()
            reserve_greeted = asyncio.Event()
            second = asyncio.create_task(_open(reserve, address, reserve_greeted.set))
            attempts[second] = reserve
            stats["reserved"] += 1
        done, pending = await asyncio.wait(attempts, return_when=asyncio.FIRST_COMPLETED)
        if reserve is not None:
            # The silent leg timed out while the confirmed leg was doing TLS.
            # Keep only the timely leg, still under the original exit deadline.
            for task, reply, peer in ((first, greeted, reserve), (second, reserve_greeted, probe)):
                if task in done and _superseded_timeout(task, reply, previous, peer):
                    del attempts[task]
                    done, pending = await asyncio.wait(attempts)
                    break
        for task in pending:
            task.cancel()
        await asyncio.gather(*attempts, return_exceptions=True)
        for task in attempts:
            if task in done or not task.cancelled():
                task.result()  # Any observed error revokes the probe, including auth/TLS.
        winner = next(task for task in attempts if task in done)
        for task, leg in attempts.items():
            if task is not winner:
                for writer in tuple(leg.writers):
                    leg.drop(writer)
        if probe.closed:
            raise core.Denied("网关已关闭")
        # No exit request was sent until now. Never choose between two IPs.
        country = await core._exit_response(probe, winner.result())
        if attempts[winner] is reserve:
            stats["selected"] += 1
        probe.pulse_hops = attempts[winner].pulse_hops
        return country
    finally:
        for task in attempts:
            if not task.done():
                task.cancel()
        if reserve:
            reserve.cancel()
        await asyncio.gather(*attempts, return_exceptions=True)
