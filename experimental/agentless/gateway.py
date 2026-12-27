"""A disposable permission to use a private switch. No receipt or listener is created."""
from __future__ import annotations

import hashlib
import ipaddress
import threading
import time

import core
from deploy import identity
import geodb
import link_guard
import mihomo
from pathlib import Path
import settings

from . import changes, pulse
from .binding import IsolationError, private_net
from .ingress import SwitchEngine


def strict_config(binding, source):
    """Import just the authorized upstream settings, never G6 exceptions or guest state."""
    if source.get("blockRegions") is not True:
        raise IsolationError("来源档案未启用地区保护，拒绝使用。")
    cfg = settings.validate(dict(settings.DEFAULT, interfaceAlias=binding.device,
                                 listenIp=binding.service, guestIp=binding.guest,
                                 upstream=source["upstream"], secondHop=source.get("secondHop"),
                                 blockRegions=True, allowedRuleIds=[], claudeEch=False, customRules=[]),
                            proxy_listener=False)  # Pipe ingress has no classic host listener.
    if not cfg["upstream"]["port"]:
        raise IsolationError("档案还没有设置第一跳代理端口。")
    host = cfg["upstream"]["host"]
    if not cfg.get("secondHop") and (cfg["upstream"]["scheme"] != "https" or host == "localhost"):
        raise IsolationError("请使用带固定境外第二跳的链路，或固定境外 IP 的 HTTPS 单跳。")
    if host != "localhost":
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            raise IsolationError("请为第一跳使用固定 IP，避免在宿主直接解析域名。") from None
        if not cfg.get("secondHop") and (not ip.is_global or ip.is_multicast):
            raise IsolationError("固定 HTTPS 单跳需要境外公网 IP 和与该 IP 匹配的证书。")
        if getattr(ip, "ipv4_mapped", None) is not None or ip in private_net(binding.number):
            raise IsolationError("上游不可指向专用交换机。")
    return cfg


def verify_adapter(binary, expected):
    if not binary.is_file() or binary.is_symlink() or len(expected) != 64:
        raise IsolationError("网卡组件或校验值错误，请从同一构建恢复。")
    with binary.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if actual != expected.lower():
        raise IsolationError("网卡组件或校验值错误，请从同一构建恢复。")


class Gateway:
    """One instance, one epoch. An error cannot revive this instance."""
    def __init__(self, binding, config, binary, digest, on_event=None, *, entry_transport=None):
        self.target = binding
        self.config = strict_config(binding, config)
        if entry_transport is not None and not mihomo.enabled(self.config):
            raise IsolationError("前置传输仅可用于独立内核。")
        self.kernel = mihomo.FirstHop(entry_transport=entry_transport) if mihomo.enabled(self.config) else None
        self.binary, self.digest = binary, digest
        self.lock = threading.Lock()
        self.inventory_lock = threading.Lock()
        self.checked = 0
        self.timings = {}
        self.stopped = threading.Event()
        self.threads = []
        self._reason = ""
        self._reason_ready = threading.Event()
        self.started = self.active = False
        self.pulse_until = self.host_until = self.vm_until = 0
        self.probes = 0
        self.engine = SwitchEngine(binding, binary, on_event)
        self.engine.admit_gate = self.allowed
        self.engine.peer_gate = self.peer_allowed
        self.engine.link_failure = self.stop

    def allowed(self):
        with self.lock:
            return (self.active and not self.stopped.is_set() and (not self.kernel or self.kernel.alive())
                    and time.monotonic() < min(self.host_until, self.vm_until, self.pulse_until))

    def peer_allowed(self):
        return not self.engine.cable_pending and self.allowed()

    def start(self, *, connect=None):
        with self.lock:
            if self.started or self.stopped.is_set():
                raise IsolationError("本次会话已结束，请重新检查。")
            self.started = True
        try:
            begin = time.monotonic()
            verify_adapter(self.binary, self.digest)
            self.target.confirm(first=True)
            if self.kernel:
                try:
                    countries = core.Countries(geodb.path_for(Path(core.__file__).parent))
                    self.config = self.kernel.start(self.config, countries, lambda: self.stop("kernel"))
                except ValueError as exc:
                    raise IsolationError(str(exc)) from None
                if self.stopped.is_set():
                    raise IsolationError("已取消独立内核启动。")
                # Startup must not consume the live VM identity lease.
                begin = time.monotonic()
                self.target.confirm(first=True)
            link = link_guard.sample_private_switch(self.config)
            start = time.monotonic()
            self.timings["isolation"] = round((start - begin) * 1000)
            self.checked = start
            with self.lock:
                if self.stopped.is_set():
                    raise IsolationError("已取消开启。")
                if start >= begin + identity.LIVE_SECONDS:
                    raise IsolationError("隔离检查耗时过长，虚拟机状态已过期。请重新验证。")
                self.host_until = start + link_guard.LEASE
                self.vm_until = begin + identity.LIVE_SECONDS
            self.engine.cable_pending = connect is not None
            self._spawn(self._fast_checks, link)
            self._spawn(self._inventory)
            if self.stopped.is_set():
                raise IsolationError("开启已中止，请复核宿主和虚拟机。")
            preflight = self.engine.start(self.config)
            self.target.check_file()
            with self.lock:
                now = time.monotonic()
                self.timings["upstream"] = round((now - start) * 1000)
                if self.stopped.is_set() or now >= min(self.host_until, self.vm_until):
                    raise IsolationError("准入已撤销，请检查隔离状态。")
                verified = self.engine.verified_at
                if not start <= verified <= now or now >= verified + link_guard.HEARTBEAT_LEASE:
                    raise IsolationError("开启期间出口核验已过期，请重新验证。")
                self.pulse_until = verified + link_guard.HEARTBEAT_LEASE
                self.active = True
            self._spawn(self._pulses, verified)
            if connect is not None:
                # Check the live VMware inventory while a fresh heartbeat proves
                # that the verified exit survived startup. No H permit yet.
                self._renew_vm()
                while not self.probes and self.allowed():
                    self.stopped.wait(link_guard.INTERVAL)
                if not self.allowed():
                    raise IsolationError("首次心跳未通过，已取消接线。请检查代理链路。")
                plug = time.monotonic()
                self.timings["recheck"] = round((plug - now) * 1000)
                connect(self.target, self.allowed)
                if not self.allowed():
                    raise IsolationError("接线期间保护状态变化，已撤销本次开启。")
                self.target.check_file()
                if not self.allowed():
                    raise IsolationError("接线已过期，请重新验证网关。")
                self.timings["connect"] = round((time.monotonic() - plug) * 1000)
                self.engine.cable_pending = False
            self.timings["ready"] = round((time.monotonic() - begin) * 1000)
            return preflight
        except identity.AdapterError as exc:
            self.stop("vm", exc.reason)
            raise
        except BaseException:
            self.stop("startup")
            self.engine.stop()
            raise

    def _spawn(self, method, *args):
        def watch():
            try:
                method(*args)
            except identity.AdapterError as exc:
                self.stop("vm", exc.reason)
            except link_guard.Unavailable:
                self.stop("host", "link")
            except Exception:
                self.stop("guard", method.__name__)
        t = threading.Thread(target=watch, daemon=True, name="VMGate switch "+method.__name__)
        self.threads.append(t)
        t.start()

    def _fast_checks(self, first):
        wake = threading.Event()
        with (link_guard.route_notifications(wake),
              changes.directory_events(self.target.path.parent) as changed):
            monitor = changes.Monitor(self.target, changed)
            while not self.stopped.is_set():
                wake.clear()
                stamp = time.monotonic()
                monitor.check(stamp)
                if first != link_guard.sample_private_switch(self.config):
                    self.stop("host", "link")
                    return
                with self.lock:
                    now = time.monotonic()
                    expired = (now >= min(stamp + link_guard.LEASE, self.host_until, self.vm_until)
                               or self.active and now >= self.pulse_until)
                    if not expired:
                        self.host_until = stamp + link_guard.LEASE
                if expired:
                    self.stop("guard", "expired")
                    return
                wake.wait(link_guard.INTERVAL)

    def _renew_vm(self):
        # A check overlapping the pre-connect barrier can serve both callers.
        # Do not extend the lease from a cache hit, or after a late response.
        requested = time.monotonic()
        with self.inventory_lock:
            if self.stopped.is_set() or self.checked >= requested:
                return
            start = time.monotonic()
            self.target.confirm()
            with self.lock:
                now = time.monotonic()
                if not self.stopped.is_set() and now < min(self.vm_until, start + identity.LIVE_SECONDS):
                    self.checked = now
                    self.vm_until = start + identity.LIVE_SECONDS
                    return
            self.stop("vm", "inventory")

    def _inventory(self):
        while not self.stopped.is_set():
            deadline = self.vm_until
            due = deadline - identity.LIVE_SECONDS + identity.POLL_SECONDS
            if self.stopped.wait(max(0, due - time.monotonic())):
                return
            if deadline == self.vm_until:
                self._renew_vm()

    def _pulses(self, stamp):
        socks = (self.config.get("secondHop") or {}).get("scheme") == "socks5"
        prepared = socks and getattr(self.kernel, "has_entry_transport", False) is True
        previous_start = stamp
        previous_due = None
        while not self.stopped.is_set():
            if prepared:
                start = stamp
                due = pulse.prepared_due(stamp, previous_due)
                previous_due = due
            elif self.engine.cable_pending and not self.probes:
                start, due = stamp, stamp + 1
            elif socks:
                start, due = pulse.schedule(stamp, previous_start)
            else:
                start = due = stamp + link_guard.HEARTBEAT
            if self.stopped.wait(max(0, start-time.monotonic())):
                return
            previous_start = time.monotonic()
            try:
                verified = self.engine.heartbeat(self.engine.link_failure, due=due)
            except core.Denied as exc:
                # Preserve the fixed public reason, never an exception message.
                detail = "heartbeat"
                if isinstance(exc, core.HeartbeatError) and exc.code in core.HeartbeatError.REASONS:
                    detail += "." + exc.code
                self.stop(getattr(exc, "failed_stage", "exit"), detail)
                return
            with self.lock:
                delivered = time.monotonic()
                if self.stopped.is_set():
                    return
                if (not previous_start <= verified <= delivered
                        or delivered >= min(self.pulse_until, due + link_guard.HEARTBEAT_TIMEOUT)):
                    break
                stamp = verified
                self.probes += 1
                self.pulse_until = stamp + link_guard.HEARTBEAT_LEASE
        self.stop("exit", "expired")

    def status(self):
        state = self.engine.status()
        # A concurrent revocation can retire the session between these reads.
        # Never publish an online state with missing per-session counters.
        health = self.engine.dns_health() if state["running"] else {}
        online = bool(health and self.peer_allowed())
        # stop() can win just after the peer check. Project its reason, lock
        # and the disappearance of live counters from the same observation.
        with self.lock:
            locked, probes = self.stopped.is_set(), self.probes
            online = online and not locked
        cause = self.reason if locked else ""
        return dict(open=online and state.get("dhcp", False), waiting=online and not state.get("dhcp"),
                    locked=locked, cause=cause, probes=probes,
                    active=state["active"] if online else 0, country=state["exitCountry"] if online else None,
                    frames=self.engine.counters(), timings=dict(self.timings, dhcp=state.get("dhcpMs")),
                    dhcpStage=state.get("dhcpStage"),
                    dnsHealth=health if online else {},
                    pulseHealth=self.engine.pulse_stats.copy() if online else {})

    @property
    def reason(self):
        # The final notification may race socket teardown. Never wait inside
        # the permission lock or on the data path.
        if self.stopped.is_set():
            self._reason_ready.wait(.1)
        return self._reason

    def stop(self, stage="manual", detail=None):
        with self.lock:
            if self.stopped.is_set():
                return
            self.active = False
            self._reason = stage + ("."+detail if detail else "")
            check_exit = (self.kernel is not None and stage in ("firstHop", "secondHop", "exit")
                          and detail in (None, "network", "heartbeat.network"))
            if not check_exit:
                self._reason_ready.set()
            self.stopped.set()
        try:
            self.engine.stop()
        finally:
            try:
                if check_exit and not self.kernel.alive(exit_wait=.05):
                    self._reason = "kernel"
            except OSError:
                pass  # Keep the original failure if the process cannot be queried.
            finally:
                self._reason_ready.set()
                if self.kernel:
                    self.kernel.close()

    def close(self):
        self.stop()
        for thread in self.threads:
            if thread is not threading.current_thread():
                thread.join(timeout=.25)
        self.engine.close()
