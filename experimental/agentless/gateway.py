"""A disposable permission to use a private switch. No receipt or listener is created."""
from __future__ import annotations

import hashlib
import ipaddress
import threading
import time

import core
from deploy import identity
import link_guard
import settings

from .binding import Binding, IsolationError, private_net
from .ingress import SwitchEngine


def strict_config(binding, source):
    """Import just the authorized upstream settings, never G6 exceptions or guest state."""
    if source.get("blockRegions") is not True:
        raise IsolationError("来源档案未启用地区保护，拒绝使用。")
    cfg = settings.validate(dict(settings.DEFAULT, interfaceAlias=binding.device,
                                 listenIp=binding.service, guestIp=binding.guest,
                                 upstream=source["upstream"], secondHop=source.get("secondHop"),
                                 blockRegions=True, allowedRuleIds=[], claudeEch=False, customRules=[]))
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
    def __init__(self, binding, config, binary, digest, on_event=None):
        self.target = binding
        self.config = strict_config(binding, config)
        self.binary, self.digest = binary, digest
        self.lock = threading.Lock()
        self.stopped = threading.Event()
        self.threads = []
        self.reason = ""
        self.started = self.active = False
        self.pulse_until = self.host_until = self.vm_until = 0
        self.probes = 0
        self.engine = SwitchEngine(binding, binary, on_event)
        self.engine.admit_gate = self.allowed
        self.engine.peer_gate = self.peer_allowed
        self.engine.link_failure = self.stop

    def allowed(self):
        with self.lock:
            return self.active and not self.stopped.is_set() and time.monotonic() < min(
                self.host_until, self.vm_until, self.pulse_until)

    def peer_allowed(self):
        return not self.engine.cable_pending and self.allowed()

    def start(self, *, connect=None):
        with self.lock:
            if self.started or self.stopped.is_set():
                raise IsolationError("本次会话已结束，请重新检查。")
            self.started = True
        try:
            verify_adapter(self.binary, self.digest)
            self.target.confirm(first=True)
            link = link_guard.sample_private_switch(self.config)
            start = time.monotonic()
            with self.lock:
                if self.stopped.is_set():
                    raise IsolationError("已取消开启。")
                self.host_until = start + link_guard.LEASE
                self.vm_until = start + identity.LIVE_SECONDS
            self._spawn(self._fast_checks, link)
            self._spawn(self._inventory)
            if self.stopped.is_set():
                raise IsolationError("开启已中止，请复核宿主和虚拟机。")
            self.engine.cable_pending = connect is not None
            preflight = self.engine.start(self.config)
            with self.lock:
                now = time.monotonic()
                if self.stopped.is_set() or now >= min(self.host_until, self.vm_until):
                    raise IsolationError("准入已撤销，请检查隔离状态。")
                self.pulse_until = now + link_guard.HEARTBEAT_LEASE
                self.active = True
            self._spawn(self._pulses, now)
            if connect is not None:
                # Check the live VMware inventory while a fresh heartbeat proves
                # that the verified exit survived startup. No H permit yet.
                self.target.confirm()
                while not self.probes and self.allowed():
                    self.stopped.wait(link_guard.INTERVAL)
                if not self.allowed():
                    raise IsolationError("首次心跳未通过，已取消接线。请检查代理链路。")
                connect(self.target, self.allowed)
                if not self.allowed():
                    raise IsolationError("接线期间保护状态变化，已撤销本次开启。")
                self.engine.cable_pending = False
            return preflight
        except BaseException:
            self.stop("startup")
            self.engine.stop()
            raise

    def _spawn(self, method, *args):
        def watch():
            try:
                method(*args)
            except Exception:
                self.stop("guard", method.__name__)
        t = threading.Thread(target=watch, daemon=True, name="VMGate switch "+method.__name__)
        self.threads.append(t)
        t.start()

    def _fast_checks(self, first):
        next_vm = 0
        wake = threading.Event()
        with link_guard.route_notifications(wake):
            while not self.stopped.is_set():
                wake.clear()
                stamp = time.monotonic()
                if first != link_guard.sample_private_switch(self.config):
                    self.stop("host", "link")
                    return
                if stamp >= next_vm:
                    if Binding.inspect(self.target.path, self.target.number) != self.target:
                        self.stop("vm", "identity")
                        return
                    next_vm = stamp + .25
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

    def _inventory(self):
        while not self.stopped.is_set():
            start = time.monotonic()
            self.target.confirm()
            with self.lock:
                if time.monotonic() >= min(self.vm_until, start + identity.LIVE_SECONDS):
                    break
                self.vm_until = start + identity.LIVE_SECONDS
            self.stopped.wait(max(0, start + identity.POLL_SECONDS - time.monotonic()))
        self.stop("vm", "inventory")

    def _pulses(self, stamp):
        socks = (self.config.get("secondHop") or {}).get("scheme") == "socks5"
        lead = link_guard.HEARTBEAT - .25 if socks else 0
        while not self.stopped.is_set():
            due = stamp + link_guard.HEARTBEAT
            if self.stopped.wait(max(0, due-lead-time.monotonic())):
                return
            try:
                self.engine.heartbeat(self.engine.link_failure, due=due)
            except core.Denied as exc:
                self.stop(getattr(exc, "failed_stage", "exit"), "heartbeat")
                return
            with self.lock:
                stamp = time.monotonic()
                if stamp >= min(self.pulse_until, due + link_guard.HEARTBEAT_TIMEOUT):
                    break
                self.probes += 1
                self.pulse_until = stamp + link_guard.HEARTBEAT_LEASE
        self.stop("exit", "expired")

    def status(self):
        state = self.engine.status()
        online = bool(state["running"] and self.peer_allowed())
        return dict(open=online and state.get("dhcp", False), waiting=online and not state.get("dhcp"),
                    locked=self.stopped.is_set(), cause=self.reason, probes=self.probes,
                    active=state["active"], country=state["exitCountry"] if online else None,
                    frames=self.engine.counters())

    def stop(self, stage="manual", detail=None):
        with self.lock:
            if self.stopped.is_set():
                return
            self.reason = stage + ("."+detail if detail else "")
            self.active = False
            self.stopped.set()
        self.engine.stop()

    def close(self):
        self.stop()
        for thread in self.threads:
            if thread is not threading.current_thread():
                thread.join(timeout=.25)
        self.engine.close()
