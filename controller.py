"""Coordinate the listener, deployment checks and local control panel."""
from collections import deque
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import math
import os
import json
from pathlib import Path
import re
import secrets
import threading
import time

import changes
import claude_rules
import domain_policy
import settings
import geodb
import link_guard
import mihomo
from node_service import NodeService
from diagnostics import Measurements, CHECK_TTL, REGION_HOSTS, evaluate
from profiles import Profiles
from claude_rules import (catalog, MAX_CUSTOM_RULES, normalize_custom, normalize_ids,
                          permanent, TEMPORARY_MINUTES)
from core import ANTHROPIC_INGRESS, Countries, Engine, HeartbeatError, PROBE_STAGES, probe_fields
from deploy import identity, kit, observer
from deploy.history import DeploymentHistory


ROOT = Path(__file__).resolve().parent
CHECK_INTERVAL = 20
VALID_FOR = 75
RECEIPT_CLOCK_TOLERANCE = timedelta(minutes=5)
HEALTH_NAMES = {"host": "宿主隔离", "upstream": "上游出口"}
VERSIONED_ACTIONS = {"recheck-data", "removal-kit", "preview", "rule-history", "clear-rule-history", "save", "save-rules", "region", "harden", "undo-host", "start",
                     "identify", "bind", "create-profile", "select-profile", "checkup", "check-kit", "guest-test",
                     "observer-kit", "revoke-observer"}
PROFILE_ACTIONS = {"kit", "guest", "audit", "probe"}


def _probe_details(exc):
    stage = getattr(exc, "failed_stage", None)
    timings = getattr(exc, "timings_ms", {})
    if stage not in PROBE_STAGES or not isinstance(timings, dict):
        return {}
    return probe_fields(timings, stage, getattr(exc, "failure_code", None))


class RevisionConflict(ValueError):
    """A write was based on a different version of the configuration."""


def _instant(value):
    if value is None:
        return None
    try:
        if isinstance(value, str) and len(value) <= 48:
            dt = datetime.fromisoformat(value)
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        pass
    raise ValueError("回执时间格式无效，请使用来宾工具重新检查。")


def _format_time(value):
    return value.astimezone().strftime("%Y-%m-%d %H:%M:%S") if value else "未记录"


def _guest_clock_ahead(checked, imported):
    return checked is not None and imported is not None and checked - imported > RECEIPT_CLOCK_TOLERANCE


def check(ok=False, message="尚未检查", **extra):
    return dict(ok=bool(ok), message=message, **extra)


def verified_link(result):
    country = (result or {}).get("exitCountry")
    message = f"整条链路的 HTTPS 验证通过，本次实测出口为 {country}。" if country else "已通过上游完成 HTTPS 验证。"
    return check(True, message, result=result or {})


class Controller:
    def __init__(self, directory=None, deployment=kit, engine_type=Engine, background=True,
                 *, clock=time.monotonic):
        self.profiles = Profiles(directory or settings.local_directory())
        self.directory = self.profiles.location(self.profiles.current)
        self.config_path = self.directory / "config.json"
        self.receipt_path = self.directory / "receipt.json"
        self.history = DeploymentHistory(self.directory / "deployments.json")
        self.history_error = ""
        self.deploy = deployment
        self.mutex = threading.RLock()
        self.operation = threading.Lock()
        self.reviewing_link = False
        self.engine_shutdown = threading.Lock()
        self.kernel = None  # Live or probing. Never persisted or exported to a Guest.
        self.disposed = False
        self.done = threading.Event()
        self.clock = clock
        self.link_snapshot = getattr(deployment, "link_snapshot", link_guard.sample)
        self.link_mark = None
        self.link_until = self.pulse_until = self.pulse_due = 0
        self.link_wake = threading.Event()
        self.pulse_wake = threading.Event()
        self.link_thread = None
        self.metrics = Measurements(clock)
        self.checkup = None
        self.guest_test = None
        self._check_id = None
        self._check_until = 0
        self._denied = set()
        self.vm_candidate = self.vm_sample = None
        self.vm_error = ""
        self.vm_until = 0
        self.vm_peer = False
        self.profile_error = self.profiles.error
        self.deadlines = {}
        self.last_check = {}
        self.stopping = 0
        self.revision = secrets.token_hex(16)
        self._review_key = secrets.token_bytes(32)
        self.rule_history, self.history_invalid = [], False
        self.events = deque(maxlen=100)
        self.last_lock = None
        self.epoch = 0
        self.online = False
        self.interfaces = []
        self.verification = {k: check() for k in ("host", "upstream", "guest")}
        db = geodb.path_for(ROOT)
        self.db_path = db
        self.nodes = NodeService(self.profiles.root, db)
        self.db_stamp = None
        self.country = dict(ready=False, version="2026-12", records=geodb.V4_COUNT + geodb.V6_COUNT)
        self.verify_country()
        self.engine = engine_type(on_event=self.engine_event, data_path=db)
        self.engine.admit_gate = self._admit
        self.engine.peer_gate = self._peer_gate
        try:
            existing = self.profiles.path.exists() or self.receipt_path.exists() or self._vm_path.exists()
            self.config, self.pairing, records = settings.load(
                self.config_path, with_history=True, require_existing=existing)
            self.profiles.ensure_available(self.config)
            self.rule_history, self.history_invalid = changes.load_history(records)
        except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
            # A display placeholder is never a candidate for saving or pairing.
            self.config, self.pairing = deepcopy(settings.DEFAULT), secrets.token_urlsafe(24)
            if isinstance(exc, domain_policy.DomainPolicyError) and not self.domain_info["ready"]:
                self.profile_error = "地区域名库无法校验，原档案已保护。请恢复同版本的域名库后重新加载。"
            elif isinstance(exc, domain_policy.DomainPolicyError):
                self.profile_error = "原档案中的域名未通过当前策略校验。请核对原档案与数据版本。"
            else:
                self.profile_error = "无法读取原档案，已禁止覆盖。请恢复原配置文件后重新加载。"
            self.log("error", self.profile_error)
        try:
            self.accept_receipt(json.loads(self.receipt_path.read_text("utf-8")), persist=False)
        except (ValueError, OSError, TypeError, KeyError):
            pass
        self.log("info", "程序启动，网关已锁定，来宾监听端口关闭。", "lock")
        if background:
            threading.Thread(target=self.refresh_interfaces, daemon=True).start()
            threading.Thread(target=self.watchdog, daemon=True).start()
            threading.Thread(target=self.expiry_guard, daemon=True, name="VMGate expiry").start()
            threading.Thread(target=self._vm_guard, daemon=True, name="VMGate identity").start()
            self.link_thread = threading.Thread(target=self._link_guard, daemon=True, name="VMGate local link")
            self.link_thread.start()
            threading.Thread(target=self._heartbeat, daemon=True, name="VMGate exit heartbeat").start()

    def _admit(self):
        # The relay checks the deadline itself, even between expiry worker ticks.
        with self.mutex:
            now = self.clock()
            return (self.online and (self.kernel.alive() if self.kernel else not mihomo.enabled(self.config))
                    and (self.link_mark is None or now < self.link_until)
                    and (not self.pulse_until or now < self.pulse_until)
                    and (self.vm_sample is None or now < self.vm_until)
                    and all(now < self.deadlines.get(k, 0) for k in HEALTH_NAMES))

    @property
    def _vm_path(self):
        return self.directory / "vmware-binding.json"

    def _profile(self, action, cfg, payload):
        if self.online or self.engine.status().get("running"):
            raise ValueError("请先锁网，再更换或创建虚拟机档案。")
        self.lock_gateway()
        if action == "create-profile":
            self.profiles.create(cfg, self.pairing, payload.get("name"), payload.get("guestIp"))
            with self.mutex:
                self.revision = secrets.token_hex(16)
            return "新档案已创建，当前档案保持不变。请切换后单独配置并部署。"
        with self.mutex:
            key = self.profiles.current if action == "recheck-data" else payload.get("id")
            directory, cfg, pairing, records = self.profiles.select(key, with_history=True)
            self.rule_history, self.history_invalid = changes.load_history(records)
            self.directory = directory
            self.config_path, self.receipt_path = directory / "config.json", directory / "receipt.json"
            self.config, self.pairing = cfg, pairing
            self.history = DeploymentHistory(directory / "deployments.json")
            self.history_error = self.profile_error = self.vm_error = ""
            self.revision = secrets.token_hex(16)
            self.deadlines.clear()
            self.last_check.clear()
            self.metrics = Measurements(self.clock)
            self.events.clear()
            self.last_lock = None
            self.verification = {k: check() for k in ("host","upstream","guest")}
            try:
                self.accept_receipt(json.loads(self.receipt_path.read_text("utf-8")), persist=False)
            except (ValueError, OSError, TypeError, KeyError):
                pass
            self.log("info", "已切换档案，网关保持锁定。", "lock")
        return "已载入所选档案，请核对来宾、回执和链路。"

    def _adapter(self):
        adapter = self.verification["host"].get("adapterIdentity") or {}
        if self.deploy is kit and os.name == "nt" and adapter.get("platform") not in ("VMware","Hyper-V","VirtualBox"):
            raise identity.IdentityError("无法核对宿主隔离网卡类型。")
        return adapter if adapter.get("platform") == "VMware" else None

    def _vm_info(self):
        error = self.vm_error or self.profile_error
        try:
            saved = identity.load(self._vm_path)
        except identity.IdentityError as exc:
            saved, error = None, str(exc)
        host = self.verification["host"].get("adapterIdentity") or {}
        selected = next((i for i in self.interfaces if i.get("alias") == self.config["interfaceAlias"]
                         and i.get("ip") == self.config["listenIp"]), {})
        required = (host or selected).get("platform") == "VMware" or bool(saved)
        preview = None
        if self.vm_candidate and self.vm_candidate["until"] > self.clock():
            preview = {k:self.vm_candidate[k] for k in ("token", "name", "device", "replacement")}
        return dict(required=required, name=saved["name"] if saved else "", preview=preview,
                    error=error, live=bool(self.vm_sample and self._admit()),
                    peer=bool(self.vm_peer and self._admit()))

    def _bind(self, action, cfg, payload, epoch):
        if self.online or self.engine.status().get("running"):
            raise ValueError("请先锁网，再确认来宾身份。")
        with self.mutex:
            expected, self.vm_candidate = self.vm_candidate, None
        if not self.audit(cfg).get("ok"):
            raise ValueError("请先完成宿主隔离检查。")
        adapter = self._adapter()
        if not adapter:
            raise ValueError("此方式仅适用于 Windows 宿主上的 VMware Workstation。")
        sample = identity.observe(adapter, cfg, self.pairing)
        try:
            previous = identity.load(self._vm_path)
            replacement = bool(previous and previous["binding"] != sample["binding"])
        except identity.IdentityError:
            replacement = True
        with self.mutex:
            if self.epoch != epoch:
                raise ValueError("识别已取消，请重新检查。")
            if action == "identify":
                self.vm_candidate = dict(**sample, replacement=replacement, until=self.clock()+120,
                                         token=secrets.token_hex(16))
                self.vm_error = ""
                return "已识别唯一运行的虚拟机，请核对名称和隔离网络后绑定。"
            if (not expected or expected["until"] <= self.clock() or expected["token"] != payload.get("candidate")
                    or expected["replacement"] != replacement
                    or any(expected[k] != sample[k] for k in sample)):
                raise ValueError("候选身份已变化或过期，请重新识别。")
            self._clear_diagnostics()
            if replacement:
                pairing = secrets.token_urlsafe(24)
                sample = identity.replace_pairing(sample, adapter, cfg, pairing)
                settings.save(self.config_path, cfg, pairing)
                self.config["customRules"] = permanent(self.config["customRules"])
                self.rule_history, self.history_invalid = [], False
                self.pairing = pairing
                self.verification["guest"] = check(False, "已更换来宾身份，请使用新部署包并重新导入回执。")
                self.revision = secrets.token_hex(16)
            elif not self.config_path.exists():
                settings.save(self.config_path, cfg, self.pairing, rule_history=self.rule_history)
            identity.save(self._vm_path, sample)
            self.vm_error = ""
            self.revision = secrets.token_hex(16)
        return ("已更换绑定。请使用新来宾部署包，重新部署并导入回执。" if replacement
                else "已保存本机身份绑定。网关保持锁定。")

    def _confirm_vm(self, cfg, epoch):
        try:
            adapter = self._adapter()
            saved = identity.load(self._vm_path)
            if not adapter and not saved:
                return None
            if not adapter or not saved:
                raise identity.IdentityError("请在锁网状态下识别并绑定当前 VMware 来宾。")
            sample = identity.observe(adapter, cfg, self.pairing)
            if sample["binding"] != saved["binding"]:
                raise identity.IdentityError("当前来宾与绑定档案不匹配。请切回对应的虚拟机。")
            with self.mutex:
                if self.epoch != epoch:
                    raise identity.IdentityError("身份检查已取消。")
                self.vm_error = ""
            return sample
        except identity.IdentityError as exc:
            with self.mutex:
                if self.epoch == epoch:
                    self.vm_error = str(exc)
            raise

    def _peer_gate(self):
        # Called from the relay thread. Invalidate admission synchronously,
        # then close the relay from a separate thread to avoid a self-join.
        with self.mutex:
            sampled = self.vm_sample
            if not self._admit():
                return False
            if sampled is None:
                return True
        try:
            ok = identity.neighbor(sampled["index"], sampled["ip"]) == sampled["mac"]
        except Exception:
            ok = False
        with self.mutex:
            if self.vm_sample is not sampled or not self._admit():
                return False
            if ok:
                self.vm_peer = True
                return True
            self._revoke()
            self.vm_error = "来宾地址与已绑定网卡不符或无法核对，已锁网。"
            self.log("error", self.vm_error, "lock")
        threading.Thread(target=self._stop_engine, daemon=True).start()
        return False

    def _renew_vm(self):
        with self.mutex:
            if not self.vm_sample or not self.online:
                return
            epoch, cfg, prior = self.epoch, self.config, self.vm_sample
        try:
            live = self._confirm_vm(cfg, epoch)
            if live != prior:
                raise identity.IdentityError("虚拟机或宿主接口已变化。")
            mac = identity.neighbor(prior["index"], prior["ip"])
            if mac != prior["mac"] and (mac is not None or self.vm_peer):
                raise identity.IdentityError("已绑定的邻居地址无法确认。")
            with self.mutex:
                if epoch == self.epoch and self.clock() < self.vm_until:
                    self.vm_until = self.clock() + identity.LIVE_SECONDS
                    return
        except Exception:
            pass
        with self.mutex:
            if epoch != self.epoch:
                return
            self._revoke()
            self.vm_error = "无法确认仍为已绑定的虚拟机，已锁网。"
            self.log("error", self.vm_error, "lock")
        self._stop_engine()

    def _vm_guard(self):
        while not self.done.wait(identity.POLL_SECONDS):
            self._renew_vm()

    def _sample_link(self, cfg):
        if self.link_snapshot is None:
            return None
        try:
            mark = self.link_snapshot(cfg)
        except link_guard.Unavailable:
            raise
        except Exception:
            raise link_guard.Unavailable("无法复核路由和本机代理，网关已锁定。") from None
        if not mark:
            raise link_guard.Unavailable("未取得有效的链路状态，网关已锁定。")
        return mark

    def _link_failed(self, epoch, message, stage="firstHop", **details):
        with self.mutex:
            if not self.online or epoch != self.epoch:
                return
            self.verification["upstream"] = check(False, message, failedStage=stage, **details)
            self.deadlines.pop("upstream", None)
            self._revoke()
            self.log("error", message, "lock", failedStage=stage, **details)
        self._stop_engine()

    def _renew_link(self):
        with self.mutex:
            if not self.online or self.link_mark is None:
                return
            cfg = self.kernel.config if self.kernel else self.config
            epoch, previous = self.epoch, self.link_mark
            started = self.clock()
        try:
            current = self._sample_link(cfg)
        except link_guard.Unavailable as exc:
            self._link_failed(epoch, str(exc))
            return
        with self.mutex:
            if epoch != self.epoch or not self.online:
                return
            now = self.clock()
            if current != previous:
                reason = "宿主路由、网卡或本机代理发生变化，已锁网。请核对后重新开启。"
            elif now >= min(self.link_until, started + link_guard.LEASE):
                reason = "本机链路复核超时，已锁网。"
            else:
                self.link_until = started + link_guard.LEASE
                return
        self._link_failed(epoch, reason)

    def _link_guard(self):
        # No control-plane operation lock, DNS, subprocess or external probe.
        while not self.done.is_set():
            self.link_wake.wait()
            self.link_wake.clear()
            with self.mutex:
                if not self.online or self.link_mark is None:
                    continue
                epoch = self.epoch
            try:
                with link_guard.route_notifications(self.link_wake):
                    while not self.done.is_set():
                        self.link_wake.clear()
                        with self.mutex:
                            if epoch != self.epoch:
                                # A new session may have started before the old worker woke up.
                                if self.online:
                                    self.link_wake.set()
                                break
                        self._renew_link()
                        self.link_wake.wait(link_guard.INTERVAL)
            except Exception:
                self._link_failed(epoch, "链路监测异常，已锁网。")

    def _heartbeat_lead(self):
        if (self.config.get("secondHop") or {}).get("scheme") == "socks5":
            # Only negotiate the proxy before the due time. Leave an idle gap
            # after the last check and use one probe for the entire chain.
            return max(0, link_guard.HEARTBEAT - 0.25)
        return 0

    def _heartbeat(self):
        # A silent upstream outage may leave both the listener and the routes intact.
        # Only a successful, fresh check through the configured chain extends this lease.
        while not self.done.is_set():
            self.pulse_wake.clear()
            with self.mutex:
                epoch = self.epoch
                due = self.pulse_due
                lead = self._heartbeat_lead() if self.online and self.pulse_until else 0
                delay = max(0, due - lead - self.clock()) if self.online and self.pulse_until else None
            if self.done.is_set() or self.pulse_wake.wait(delay):
                continue
            with self.mutex:
                if not self.online or epoch != self.epoch:
                    continue
                token = self.engine.link_failure
            try:
                self.engine.heartbeat(token, due=due)
            except Exception as exc:
                stage = getattr(exc, "failed_stage", "exit")
                code = exc.code if isinstance(exc, HeartbeatError) else "unverified"
                self._link_failed(epoch, HeartbeatError.REASONS[code],
                                  stage if stage in PROBE_STAGES else "exit", heartbeatFailure=code)
                continue
            with self.mutex:
                if epoch != self.epoch or not self.online:
                    continue
                now = self.clock()
                if now < min(self.pulse_until, due + link_guard.HEARTBEAT_TIMEOUT):
                    self.pulse_until = now + link_guard.HEARTBEAT_LEASE
                    self.pulse_due = now + link_guard.HEARTBEAT
                    continue
            self._link_failed(epoch, HeartbeatError.REASONS["timeout"], "exit", heartbeatFailure="timeout")

    def _record_check(self, key, result, epoch):
        with self.mutex:
            if epoch != self.epoch:
                raise ValueError("该次复核已取消。")
            now = self.clock()
            if self.online and any(now >= self.deadlines[k] for k in HEALTH_NAMES):
                # Never let a late answer extend an already expired lease.
                raise ValueError("复核已过期，结果已丢弃。")
            self.verification[key] = result
            if result.get("ok"):
                self.last_check[key] = datetime.now().astimezone().isoformat(timespec="seconds")
                self.deadlines[key] = now + VALID_FOR
            else:
                self.deadlines.pop(key, None)

    def _failed_check(self, key, exc, epoch):
        with self.mutex:
            if epoch == self.epoch:
                details = _probe_details(exc)
                if key == "upstream":
                    self.metrics.record(False, details)
                message = self._redact(exc)[:300]
                self.verification[key] = check(False, message, **details)
                self.deadlines.pop(key, None)
                self._revoke()
                self.log("error", HEALTH_NAMES[key] + "检查失败，已锁定。" + message, "lock", **details)
            else:
                return
        self._stop_engine()

    def _health(self):
        now = self.clock()
        return dict(interval=CHECK_INTERVAL, validFor=VALID_FOR,
                    linkIntervalMs=round(link_guard.INTERVAL * 1000), linkActive=bool(self.link_mark),
                    heartbeat=link_guard.HEARTBEAT, heartbeatActive=bool(self.pulse_until),
                    heartbeatValidFor=link_guard.HEARTBEAT_LEASE, **{
            key: dict(lastSuccessAt=self.last_check.get(key),
                      remaining=max(0, math.ceil(self.deadlines[key] - now))
                      if key in self.deadlines else None)
            for key in HEALTH_NAMES})

    def expire_if_due(self):
        with self.mutex:
            if not self.online:
                return False
            now = self.clock()
            due = [k for k in HEALTH_NAMES if now >= self.deadlines.get(k, 0)]
            vm_expired = self.vm_sample is not None and now >= self.vm_until
            link_expired = self.link_mark is not None and now >= self.link_until
            pulse_expired = self.pulse_until and now >= self.pulse_until
            if not (due or vm_expired or link_expired or pulse_expired):
                return False
            for key in due:
                self.verification[key] = check(False, HEALTH_NAMES[key] + "复核已过期，请重新检查。")
            self._revoke()
            if vm_expired:
                self.vm_error = "虚拟机身份复核已过期。"
            if link_expired or pulse_expired:
                reason = ("本机链路" if link_expired else "出口心跳") + "复核过期，网关已锁定。"
                stage = "firstHop" if link_expired else "exit"
                details = dict(failedStage=stage)
                if not link_expired:
                    details["heartbeatFailure"] = "timeout"
                self.verification["upstream"] = check(False, reason, **details)
                self.deadlines.pop("upstream", None)
                self.log("error", reason, "lock", **details)
            else:
                label = "来宾身份" if vm_expired else "、".join(HEALTH_NAMES[k] for k in due)
                self.log("error", label + "复核过期，网关已锁定。", "lock")
        self._stop_engine()
        return True

    def expiry_guard(self):
        # Independent of slow host inventory, control requests and network probes.
        while not self.done.wait(link_guard.INTERVAL):
            self.expire_if_due()

    def _redact(self, message):
        text = re.sub(r"(?i)\b[a-z][a-z0-9+.-]*://\S+", "[链接已隐藏]", str(message))
        text = re.sub(r"(?i)\b(?:proxy-authorization|authorization|cookie|set-cookie)\s*:.*",
                      "[认证信息已隐藏]", text)
        text = re.sub(r"(?i)\b(?:password|passwd|key|token|secret|ticket)\s*[:=]\s*\S+",
                      "[已隐藏]", text)
        for field in ("upstream", "secondHop"):
            proxy = (getattr(self, "config", {}).get(field) or {})
            node = proxy.get("node", {})
            for secret in (proxy.get("password"), node.get("password"), node.get("uuid"), node.get("username")):
                if secret:
                    text = text.replace(secret, "[已隐藏]")
        return " ".join(text.split())[:420]

    def public_error(self, error):
        return self._redact(error)[:360]

    def log(self, level, message, action="system", **details):
        with self.mutex:
            event = dict(time=datetime.now().astimezone().isoformat(timespec="seconds"),
                         level=level, action=action, message=self._redact(message), **details)
            self.events.appendleft(event)
            # A delayed engine notification must never replace the actual lock reason.
            if action == "lock":
                self.last_lock = event

    def engine_event(self, event):
        detail = event.get("host", "")
        label = event.get("message", "连接状态变更")
        kind = event.get("kind")
        if kind == "deny" and label.startswith(("目标域名属于已封锁地区", "目标域名命中地区封锁规则")):
            with self.mutex:
                if self._check_id and self._check_until > self.clock():
                    self._denied.update(k for k,v in REGION_HOSTS.items() if detail == v)
        level = {"deny":"warning","error":"error","allow":"success"}.get(kind, "info")
        stage = event.get("stage")
        fields = {}
        if kind in ("error", "deny") and stage in (*PROBE_STAGES, "connect", "request", "policy", "ech", "transfer"):
            fields["stage"] = stage
        self.log(level, (label + " · " + detail) if detail else label,
                 kind if kind in ("allow", "deny", "error", "idle") else "system", **fields)

    def verify_country(self):
        try:
            self.domain_info = domain_policy.verify_policy()
        except domain_policy.DomainPolicyError:
            self.domain_info = dict(ready=False, version=domain_policy.VERSION, ruleCount=0)
        try:
            info = self.db_path.stat()
            stamp = (info.st_ino, info.st_size, info.st_mtime_ns)
            if self.db_stamp != stamp:
                self.country["ready"] = geodb.verified(self.db_path)
                self.db_stamp = stamp
        except OSError:
            self.db_stamp = None
            self.country["ready"] = False
        return self.country["ready"] and self.domain_info["ready"]

    def _require_region_data(self):
        if not self.verify_country():
            failed = [name for name, data in (("IP 地区库", self.country), ("地区域名库", self.domain_info))
                      if not data["ready"]]
            raise ValueError("、".join(failed) + "未通过完整性校验，网关保持锁定。请恢复同版本数据后重新检查。")

    def refresh_interfaces(self):
        try:
            result = self.deploy.host_inventory()
            with self.mutex:
                self.interfaces = result.get("interfaces", [])
                if not result.get("ok"):
                    self.log("warning", result.get("message", "未能枚举宿主网卡。"))
        except Exception as exc:
            self.log("warning", "网卡枚举失败：" + str(exc)[:160])

    def connections(self):
        with self.mutex:
            view = self.engine.connections() if self._admit() else None
            return dict(revision=self.revision, online=bool(view), traffic=view)

    def _observer_action(self, action, cfg):
        path = self.directory / observer.FILE
        if action == "observer-kit":
            if not self.verification["guest"]["ok"] or self._hold_path.exists() or self._receipt_review_path.exists():
                raise ValueError("请先完成来宾保护并核对当前档案的部署回执。")
            data, key, marker = observer.issue(cfg, self.pairing)
            settings.atomic_write(path, marker)
        else:
            path.unlink(missing_ok=True)
            key = None
        # Never wait for the relay loop while holding the controller mutex.
        self.engine.set_observer_key(key)
        with self.mutex:
            self.revision = secrets.token_hex(16)
        if key:
            self.log("info", "已生成应用识别包，之前的识别包已失效。")
            return data
        return "已撤销应用识别，代理策略保持不变。"

    def state(self):
        with self.mutex:
            eng = self.engine.status()
            kernel_running = bool(self.kernel and self.kernel.alive())
            online = self._admit() and eng.get("running", False)
            activity = self.engine.rule_activity() if online and hasattr(self.engine, "rule_activity") else None
            expired = [r["domain"] for r in self.config["customRules"]
                       if "expiresAt" in r and r["expiresAt"] <= claude_rules.grant_now()]
            return deepcopy(dict(config=settings.display(self.config), ruleCatalog=catalog(),
                                 kernel=dict(available=mihomo.installed(), version=mihomo.VERSION,
                                             running=kernel_running), guestBuild=kit.GUEST_BUILD, interfaces=self.interfaces,
                                 ruleActivity=activity, expiredRules=expired, temporaryMinutes=list(TEMPORARY_MINUTES),
                                 ruleSources=dict(domains=self.domain_info, ingressCount=len(ANTHROPIC_INGRESS),
                                                  domainSha256=domain_policy.SHA256, countryCsvSha256=geodb.CSV_SHA),
                                 ruleHistory=dict(count=len(self.rule_history), limit=changes.HISTORY_LIMIT,
                                                  invalid=self.history_invalid),
                                 customLimit=MAX_CUSTOM_RULES, observerIssued=bool(observer.load(self.directory, self.pairing)),
                                 profiles=self.profiles.info(), profileError=self.profiles.error or self.profile_error,
                                 identity=self._vm_info(), metrics=self.metrics.snapshot(),
                                 checkup=self._check_state(), guestTest=self.guest_test,
                                 diagnosticHold=self._hold_path.exists(), receiptReview=self._receipt_review_path.exists(),
                                 revision=self.revision, startRevision=self._start_revision(), health=self._health(),
                                 status={**eng, "online":online, "busy":self.operation.locked(),
                                         "reviewingLink":self.reviewing_link},
                                 verification=self.verification, country=self.country, events=list(self.events),
                                 lastLock=self.last_lock, migration=self.history.plan(self.config, self.interfaces),
                                 historyError=self.history_error))

    def _record_deployment(self, cfg, result, *, expect_removal=False):
        if expect_removal and (not result.get("deployment") or result.get("operation") != "undo-host"):
            self.history_error = "未收到完整的撤销核验结果。请保持锁网并重新检查原网卡。"
            raise ValueError(self.history_error)
        if not result.get("deployment"):
            return
        try:
            self.history.observe(cfg, result)
            self.history_error = ""
        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError):
            self.history_error = "本次网卡和规则归属未能记录。请保留旧部署包并检查本地记录。"
            if expect_removal:
                raise ValueError(self.history_error) from None

    def _maintain(self, action, cfg):
        self.lock_gateway("正在维护宿主隔离，网关已锁定。")
        windows = self.deploy is kit and os.name == "nt"
        if windows:
            try:
                guid = self.history.begin(cfg, action, self.interfaces)
                if guid:
                    cfg = {**cfg, "expectedAdapterGuid":guid}
            except (OSError, ValueError) as exc:
                detail = self.public_error(exc) if isinstance(exc, ValueError) else "无法写入部署记录。"
                self.history_error = "未改动宿主规则。" + detail + "请核对原部署和记录目录后重试。"
                raise ValueError(self.history_error) from None
        with self.mutex:
            self.verification["host"] = check()
            self.deadlines.pop("host", None)
            self.last_check.pop("host", None)
        method = self.deploy.harden_host if action == "harden" else self.deploy.undo_host
        result = method(cfg)
        if not result.get("ok"):
            with self.mutex:
                self.verification["host"] = result
            raise ValueError(result.get("message", "宿主操作失败，请重新核对原网卡。"))
        self._record_deployment(cfg, result, expect_removal=windows and action=="undo-host")

    def _clear_diagnostics(self):
        self.checkup = self.guest_test = self._check_id = None
        self._check_until = 0
        self._denied.clear()

    def _revoke(self):
        # Caller holds mutex. Do not wait for the async engine under this lock.
        self.epoch += 1
        self.nodes.cancel()
        self.online = False
        self.link_mark = None
        self.link_until = self.pulse_until = self.pulse_due = 0
        self.link_wake.set()
        self.pulse_wake.set()
        self.vm_sample = None
        self.vm_peer = False
        self.vm_until = 0
        self.vm_candidate = None
        self._clear_diagnostics()
        self.stopping += 1

    def _stop_engine(self):
        try:
            with self.engine_shutdown:
                try:
                    if not self.disposed:
                        self.engine.stop()
                finally:
                    self._close_kernel()
        finally:
            with self.mutex:
                self.stopping -= 1

    def lock_gateway(self, reason=None, *, level="info"):
        with self.mutex:
            self._revoke()
            if reason:
                self.log(level, reason, "lock")
        self._stop_engine()

    def accept_receipt(self, receipt, persist=True):
        with self.mutex:
            if self._hold_path.exists() or (not persist and self._receipt_review_path.exists()):
                self.verification["guest"] = check(False, "需完成锁网体检并重新导入来宾回执。")
                if persist:
                    raise ValueError("请先在锁网状态下通过体检，再重新导入来宾回执。")
                return
            if not isinstance(receipt, dict) or receipt.get("schema") != 1 or receipt.get("installed") is not True:
                raise ValueError("请选择由来宾部署工具成功生成的 VMGate-Receipt.json。")
            if not isinstance(receipt.get("pairingId"), str) or not secrets.compare_digest(receipt["pairingId"], self.pairing):
                raise ValueError("回执与当前部署不匹配。请用当前网关生成的部署包。")
            if (receipt.get("platform") not in ("Windows","Linux") or
                    any(receipt.get(k) != self.config[k] for k in ("guestIp","listenIp","listenPort"))):
                raise ValueError("回执中的系统或网络参数与当前配置不匹配。")
            build = receipt.get("guestBuild", 0)
            if type(build) is not int or not 0 <= build <= 2**31 - 1:
                raise ValueError("无法识别来宾回执的版本，请重新导出。")
            checked = _instant(receipt.get("checkedAt"))
            # Only the host can timestamp an import. On startup use its saved timestamp.
            imported = datetime.now(timezone.utc) if persist else _instant(receipt.get("importedAt"))
            guest = self.verification["guest"]
            # A held check clears the in-memory success. The last receipt on
            # disk still pins its build across restarts until a real re-pair.
            floor = guest.get("guestBuild", 0)
            if persist and not floor and self.receipt_path.is_file():
                try:
                    stored = json.loads(self.receipt_path.read_bytes())
                except (ValueError, UnicodeError):
                    stored = None
                if (isinstance(stored, dict) and stored.get("installed") is True
                        and stored.get("pairingId") == self.pairing and type(stored.get("guestBuild")) is int
                        and 0 <= stored["guestBuild"] <= 2**31 - 1):
                    floor = stored["guestBuild"]
            if floor > build:
                raise ValueError("旧版回执不能覆盖较新的来宾部署记录。请导入当前版本的回执。")
            previous = _instant(guest.get("checkedAt"))
            if previous and (not checked or checked < previous):
                prior_import = _instant(guest.get("importedAt"))
                # After a guest clock correction, bound the replacement by both host imports.
                corrected = (persist and checked is not None and _guest_clock_ahead(previous, prior_import)
                             and prior_import - checked <= RECEIPT_CLOCK_TOLERANCE
                             and not _guest_clock_ahead(checked, imported))
                if not corrected:
                    raise ValueError("当前已匹配更新的回执，请在来宾重新检查后导出。")
            times = {"checkedAt": checked.isoformat() if checked else None,
                     "importedAt": imported.isoformat() if imported else None}
            message = (f'{receipt["platform"]} 部署回执已匹配，仅反映自检时的状态。'
                       f'来宾自检 {_format_time(checked)}，宿主导入 {_format_time(imported)}。')
            skew = _guest_clock_ahead(checked, imported)
            if skew:
                message += "来宾自检时间晚于宿主导入时间超过 5 分钟，请校准来宾时钟后重新自检并导入。"
        if persist:
            clean = {k:receipt[k] for k in ("schema","installed","pairingId","guestIp","listenIp","listenPort","platform")}
            if build:
                clean["guestBuild"] = build
            settings.atomic_write(self.receipt_path, json.dumps({**clean, **times}).encode())
            self._receipt_review_path.unlink(missing_ok=True)
        with self.mutex:
            self._clear_diagnostics()
            self.verification["guest"] = check(True, message, snapshot=True, clockSkew=skew, guestBuild=build, platform=receipt['platform'], **times)

    def audit(self, cfg):
        epoch = self.epoch
        try:
            result = self.deploy.audit_host(cfg)
            self._record_check("host", result, epoch)
        except Exception as exc:
            self._failed_check("host", exc, epoch)
            raise
        if not result.get("ok"):
            self.lock_gateway("宿主隔离未通过，已锁定。请检查部署页的失败项。", level="error")
        self._record_deployment(cfg, result)
        return result

    def _close_kernel(self, expected=None):
        with self.mutex:
            if not self.kernel or (expected and self.kernel is not expected):
                return
            kernel, self.kernel = self.kernel, None
        kernel.close()

    def _runtime_route(self, cfg, epoch):
        if not mihomo.enabled(cfg):
            return cfg
        with self.mutex:
            if self.stopping or self.done.is_set() or epoch != self.epoch:
                raise ValueError("独立内核启动已取消。")
            if self.online:
                if not self.kernel or not self.kernel.alive() or cfg != self.config:
                    raise ValueError("内核会话不匹配，保持锁定。")
                return self.kernel.config
            if self.kernel:
                raise ValueError("独立内核仍在关闭，请稍后重试。")
            kernel = self.kernel = mihomo.FirstHop()
        try:
            runtime = kernel.start(cfg, Countries(self.db_path),
                                   lambda: self._link_failed(epoch, HeartbeatError.REASONS["kernel"],
                                                             heartbeatFailure="kernel"))
            with self.mutex:
                if epoch != self.epoch or self.kernel is not kernel or not kernel.alive():
                    raise ValueError("独立内核已停止，保持锁定。")
            return runtime
        except BaseException:
            self._close_kernel(kernel)
            raise

    def _probe_route(self, cfg, epoch, *, sample=False):
        # An online recheck must reuse the exact live credentials and process
        # so Engine._probe_only can compare the live exit with the new probe.
        with self.mutex:
            temporary = not self.online
        runtime = self._runtime_route(cfg, epoch)
        kernel = runtime.get("_local_core")
        try:
            mark = self._sample_link(runtime) if sample else None
            result = self.engine.probe(runtime)
            if (sample and self._sample_link(runtime) != mark) or (kernel and not kernel.owns_port()):
                raise ValueError("验证期间代理监听发生变化。")
            return result
        finally:
            if temporary and kernel:
                self._close_kernel(kernel)

    def probe(self, cfg):
        epoch = self.epoch
        try:
            if cfg["blockRegions"]:
                self._require_region_data()
            result = self._probe_route(cfg, epoch)
            if not result.get("ok"):
                raise ValueError("上游代理未通过 HTTPS 探测。")
            self._record_check("upstream", verified_link(result), epoch)
            with self.mutex:
                if epoch == self.epoch:
                    self.metrics.record(True, result)
        except Exception as exc:
            self._failed_check("upstream", exc, epoch)
            raise
        return result

    def activate(self, cfg, epoch):
        with self.mutex:
            if self.stopping or self.done.is_set() or epoch != self.epoch:
                raise ValueError("网关正在锁定，请稍后重试。")
            self._clear_diagnostics()
            self.vm_candidate = None
        if not self.verification["guest"]["ok"]:
            raise ValueError("请先在来宾应用隔离，并导入匹配的回执。")
        if self._receipt_review_path.exists():
            raise ValueError("锁网体检后请先重新导入匹配的来宾回执。")
        if self._hold_path.exists():
            raise ValueError("上一次来宾保护检查异常，请保持锁网并重新体检，导入通过的报告。")
        if not self.audit(cfg).get("ok"):
            raise ValueError("宿主隔离未通过，查看检查详情。")
        self._confirm_vm(cfg, epoch)
        try:
            if cfg["blockRegions"]:
                self._require_region_data()
            with self.mutex:
                if self.epoch != epoch:
                    raise ValueError("启动已取消。")
            if hasattr(self.engine, "set_observer_key"):
                self.engine.set_observer_key(observer.load(self.directory, self.pairing))
            cfg = self._runtime_route(cfg, epoch)
            first = self._sample_link(cfg)
            def on_proxy_loss(stage, reason=None):
                if reason == "kernel":
                    self._link_failed(epoch, HeartbeatError.REASONS["kernel"], stage, heartbeatFailure="kernel")
                elif reason == "tls":
                    hop = "第二跳" if stage == "secondHop" else "第一跳"
                    self._link_failed(epoch, f"{hop}代理 TLS 握手失败，已锁网。请核对代理和证书。",
                                      stage, heartbeatFailure="tls")
                elif reason == "auth":
                    hop = "第二跳" if stage == "secondHop" else "第一跳"
                    self._link_failed(epoch, f"{hop}代理认证未通过，已锁网。请核对凭据。",
                                      stage, heartbeatFailure="auth")
                elif reason == "mode":
                    self._link_failed(epoch, "来宾切换助手未确认或已失联，已锁网。请检查 G7Switch。", "guest")
                elif reason == "ingress":
                    self._link_failed(epoch, "G7 本地监听中断，已锁网。请重新检查宿主隔离和监听端口。", "ingress")
                else:
                    self._link_failed(epoch, "上游代理连接中断，已锁网。请确认代理服务及地址。", stage)
            self.engine.link_failure = on_proxy_loss
            result = self.engine.start(cfg) or {}
            verified_at = self.clock()
        except Exception as exc:
            self._failed_check("upstream", exc, epoch)
            raise
        # A guest can be powered off or replaced during the upstream probe.
        # The listener cannot admit traffic until both observations match.
        try:
            sample = self._confirm_vm(cfg, epoch)
        except Exception:
            self.lock_gateway("启动期间来宾身份未通过，网关已锁定。", level="error")
            raise
        try:
            sampled_at = self.clock()
            if self._sample_link(cfg) != first:
                raise link_guard.Unavailable("启动期间网卡、路由或本机代理发生变化，网关已锁定。")
            if first is not None and (self.clock() >= sampled_at + link_guard.LEASE or
                                      self.clock() >= verified_at + link_guard.HEARTBEAT_LEASE):
                raise link_guard.Unavailable("启动期间链路复核超时，网关已锁定。")
        except link_guard.Unavailable as exc:
            self._failed_check("upstream", exc, epoch)
            raise
        with self.mutex:
            cancelled = (self.epoch != epoch or self.clock() >= self.deadlines["host"]
                         or self.kernel is not None and not self.kernel.alive())
            if not cancelled:
                self._record_check("upstream", verified_link(result), epoch)
                self.metrics.record(True, result)
                self.vm_sample = sample
                self.vm_until = self.clock() + identity.LIVE_SECONDS if sample else 0
                self.link_mark = first
                if first is not None:
                    self.link_until = sampled_at + link_guard.LEASE
                    if hasattr(self.engine, "heartbeat"):
                        self.pulse_until = verified_at + link_guard.HEARTBEAT_LEASE
                        self.pulse_due = verified_at + link_guard.HEARTBEAT
                self.online = True
                self.link_wake.set()
                self.pulse_wake.set()
        if cancelled:
            self.engine.stop()
            self._close_kernel()
            raise ValueError("启动已取消或宿主复核已过期。")

    @property
    def _hold_path(self):
        return self.directory / "diagnostic-hold.json"

    @property
    def _receipt_review_path(self):
        return self.directory / "receipt-recheck.json"

    def _check_state(self):
        if not self.checkup:
            return None
        return {**self.checkup, "seconds":max(0, math.ceil(self._check_until-self.clock())),
                "pending":bool(self._check_id and self.clock() < self._check_until)}

    def _diagnose(self, action, cfg, payload, epoch):
        if action == "checkup":
            with self.mutex:
                self._clear_diagnostics()
            if not self.audit(cfg).get("ok"):
                raise ValueError("宿主检查未通过，无法继续体检。")
            try:
                sample = self._confirm_vm(cfg, epoch)
                if self.online and sample != self.vm_sample:
                    raise identity.IdentityError("活动网卡与本次核验不符。")
            except identity.IdentityError:
                if self.online:
                    self.lock_gateway("来宾身份复核失败，已锁定。", level="error")
                raise
            with self.mutex:
                if epoch != self.epoch:
                    raise ValueError("体检已取消。")
            self.probe(cfg)
            with self.mutex:
                if epoch != self.epoch or self.online != self._admit():
                    raise ValueError("网关状态已变化，请重新体检。")
                self._check_id = secrets.token_hex(16)
                self._check_until = self.clock() + CHECK_TTL
                self.checkup = dict(time=datetime.now(timezone.utc).isoformat(), online=self.online,
                                    vmChecked=bool(sample), regional=cfg["blockRegions"])
            return "宿主和链路检查通过，未更改开关状态。来宾项目需导入本轮检查结果。"
        # The online guard does not run while locked. Re-check the VM for both
        # exporting and accepting results, without blocking the emergency lock.
        with self.mutex:
            if not self._check_id or self.clock() >= self._check_until or epoch != self.epoch:
                raise ValueError("体检已过期或状态发生变化，请重新运行体检。")
            check_id = self._check_id
        try:
            sample = self._confirm_vm(cfg, epoch)
            if self.online and sample != self.vm_sample:
                raise identity.IdentityError("活动网卡与本次核验不符。")
        except identity.IdentityError:
            self.lock_gateway("体检期间来宾身份已变化，已锁网。", level="error")
            raise
        with self.mutex:
            if (self._check_id != check_id or self.clock() >= self._check_until or epoch != self.epoch
                    or self.checkup["online"] != self._admit() or self.online != self._admit()):
                raise ValueError("体检已过期或状态发生变化，请重新运行体检。")
            if action == "check-kit":
                return kit.check_kit(cfg, self._check_id, self.online)
            result = evaluate(payload.get("report"), self._check_id, self.online, cfg["blockRegions"],
                              datetime.fromisoformat(self.checkup["time"]), self._denied)
            self._check_id = None
            if result["passed"]:
                if not self.online and self._hold_path.exists():
                    self._hold_path.replace(self._receipt_review_path)
                    self.guest_test = result
                    return "锁网体检通过。请重新导入来宾部署回执，网关仍保持锁定。"
                self.guest_test = result
                return "本轮来宾测试通过。请核对时钟偏差。" if result["clockSkew"] else "本轮来宾测试通过。"
        # No report grants access. A failed or incomplete check revokes access first.
        self.lock_gateway("来宾体检未全部通过，已锁网。", level="error")
        with self.mutex:
            self.guest_test = result
            if (not result["policy"] or not result["online"] or
                    (result["regional"] and result["checks"]["gateway"] and
                     not all(result["checks"][k] for k in REGION_HOSTS))):
                self.verification["guest"] = check(False, "请核实来宾保护，重新检查并导入来宾部署回执。")
                settings.atomic_write(self._hold_path, b'{"schema":1,"reason":"guest-check"}')
        return "来宾体检异常，已锁定。请核实网络和保护规则后复查。"

    def _candidate(self, target, cfg, payload):
        """One normalisation path for a read-only preview and the actual write."""
        if target == "save-rules":
            # Retain every non-rule field, including the saved prefix and hidden credentials.
            if set(payload) != {"revision", "allowedRuleIds", "customRules"} or not isinstance(payload["allowedRuleIds"], list):
                raise ValueError("单独保存白名单时只接受完整的两张规则表和配置版本。")
            ids = normalize_ids(payload)
            new = dict(cfg, allowedRuleIds=ids, customRules=normalize_custom(payload["customRules"]),
                       claudeEch=settings.LEGACY_CLAUDE_RULES.issubset(ids))
        elif target == "save":
            for nic in self.interfaces:
                if nic.get("alias") == payload.get("interfaceAlias") and nic.get("ip") == payload.get("listenIp"):
                    payload = {**payload, "prefixLength": nic["prefixLength"]}
                    break
            if isinstance(payload.get("upstream"), dict):
                payload = dict(payload, upstream=self.nodes.library.expand(payload["upstream"]))
            new = settings.validate(payload, cfg)
            self.profiles.ensure_available(new)
            if mihomo.enabled(new):
                self._require_region_data()
                mihomo.validate_candidate(new, Countries(self.db_path))
            if changes.rebind(cfg, new):
                # A once-only exception cannot follow a change in guest identity.
                if any("expiresAt" in row and row not in cfg["customRules"] for row in new["customRules"]):
                    raise ValueError("改绑时不能新增临时规则。请先完成改绑，再为新来宾添加。")
                new["customRules"] = permanent(new["customRules"])
        else:
            raise ValueError("请选择出网链路或白名单。")
        for row in new["customRules"]:
            if "expiresAt" in row and row["expiresAt"] <= claude_rules.grant_now() and row not in cfg["customRules"]:
                raise ValueError("临时白名单已到期，请移除该条草稿后重新添加。")
        return new

    def _preview(self, cfg, payload):
        if set(payload) != {"revision", "target", "draft"} or not isinstance(payload["draft"], dict):
            raise ValueError("请提交一份待核对的配置草稿。")
        target, submitted = payload["target"], payload["draft"]
        if "revision" in submitted or target not in ("save", "save-rules"):
            raise ValueError("配置草稿的版本或类型不正确。")
        body = dict(submitted, revision=self.revision)
        new = self._candidate(target, cfg, body)
        plan = changes.describe(target, cfg, new, submitted)
        plan.update(revision=self.revision,
                    proof=changes.issue(self._review_key, target, self.revision, body, new))
        return plan

    def _rule_versions(self, action, payload):
        if set(payload) != {"revision"}:
            raise ValueError("请重新获取当前档案的规则历史。")
        if action == "rule-history":
            items = [dict(**record, rows=list(changes.rule_diff(self.config, record)))
                     for record in self.rule_history]
            return dict(revision=self.revision, items=deepcopy(items),
                        invalid=self.history_invalid, limit=changes.HISTORY_LIMIT)
        if self.online or self.engine.status().get("running"):
            raise ValueError("请先锁定网关，再清空本档案的白名单历史。")
        if not self.rule_history and not self.history_invalid:
            raise ValueError("当前没有可清空的版本。")
        settings.save(self.config_path, self.config, self.pairing)
        with self.mutex:
            self.rule_history, self.history_invalid = [], False
            self.revision = secrets.token_hex(16)
        return "本档案的白名单历史已清空。当前规则未改变。"

    def _persist_candidate(self, new, pairing):
        records = [] if pairing != self.pairing else changes.remember(self.rule_history, self.config, new)
        settings.save(self.config_path, new, pairing, rule_history=records)
        return records

    def _save_rules(self, cfg):
        self.lock_gateway("正在保存域名白名单，网关已锁定。")
        records = self._persist_candidate(cfg, self.pairing)
        with self.mutex:
            self.config = cfg
            self.rule_history, self.history_invalid = records, False
            self.revision = secrets.token_hex(16)
            self.deadlines.clear()
            self.last_check.clear()
            for key in ("host", "upstream"):
                self.verification[key] = check()
            message = "已单独保存白名单，网关已锁定。请复核后再开启。"
            self.log("info", message)
            return dict(message=message, savedRevision=self.revision)

    def _start_revision(self):
        # A Stop can arrive before an older Start. Invalidate only the start
        # token so an emergency lock never invalidates an unsaved draft.
        return f"{self.revision}.{self.epoch}"

    def perform(self, action, payload, *, review=None):
        if action == "nodes" and payload.get("op") == "progress":
            # A running batch holds the operation lock. Progress has its own
            # scoped read and must never queue behind the batch or a stop.
            return self.nodes.progress(payload)
        if action == "nodes" and payload.get("op") == "cancel":
            self.nodes.cancel()
            return {"ok": True}
        if action == "stop":
            self.lock_gateway("已手动断网，活动连接已关闭。")
            return "已断网"
        if not self.operation.acquire(blocking=False):
            raise ValueError("另一项检查正在进行。紧急断网随时可用。")
        try:
            with self.mutex:
                epoch = self.epoch
                if self.done.is_set():
                    raise ValueError("网关服务已退出。")
                # Older single-profile tools may omit a revision for read-only checks or
                # a paired receipt. Once there is a choice of profile, pin those too.
                scoped = action in PROFILE_ACTIONS and ("revision" in payload or len(self.profiles.names) > 1)
                required = self._start_revision() if action == "start" else self.revision
                if (action in VERSIONED_ACTIONS or scoped) and payload.get("revision") != required:
                    if action == "start":
                        raise RevisionConflict("网关状态已变化，已取消旧的开启请求。请核对状态后再开启。")
                    raise RevisionConflict("配置版本已变化，请核对最新配置后重新提交。")
                cfg = deepcopy(self.config)
            if self.profiles.error or (self.profile_error and action not in ("recheck-data","select-profile","refresh")):
                raise ValueError(self.profiles.error or self.profile_error)
            if action == "nodes":
                with self.mutex:
                    if self.stopping or epoch != self.epoch or self.done.is_set():
                        raise RevisionConflict("网关状态变化，请重新打开节点库。")
                    scope = f"{self.revision}.{epoch}"
                    online = self.online
                return self.nodes.command(payload, cfg, scope, online or self.engine.status().get("running"))
            if action == "recheck-data":
                if set(payload) != {"revision"} or self.online or self.engine.status().get("running"):
                    raise ValueError("请先锁定网关，再检查数据和原档案。")
                self._require_region_data()
                if self.profile_error:
                    try:
                        self._profile(action, cfg, payload)
                    except (ValueError, OSError, KeyError, TypeError, AttributeError):
                        raise ValueError("原档案仍无法读取，已保持锁定。请核对配置文件、白名单和本机账户。") from None
                    return "已重新加载原档案。请复核后手动启用网关。"
                return "IP 地区库和地区域名库校验通过，网关保持锁定。"
            if action == "preview":
                return self._preview(cfg, payload)
            if action in ("rule-history", "clear-rule-history"):
                message = self._rule_versions(action, payload)
                if action == "rule-history":
                    return message
            elif action in ("checkup","check-kit","guest-test"):
                message = self._diagnose(action, cfg, payload, epoch)
                if isinstance(message, bytes):
                    return message
            elif action in ("observer-kit", "revoke-observer"):
                message = self._observer_action(action, cfg)
                if isinstance(message, bytes):
                    return message
            elif action in ("identify", "bind"):
                message = self._bind(action, cfg, payload, epoch)
            elif action in ("create-profile", "select-profile"):
                message = self._profile(action, cfg, payload)
            elif action in ("save", "save-rules"):
                new = self._candidate(action, cfg, payload)
                if review is None:
                    # An older console can drop the deadline field on round trip.
                    # Never silently promote an expiring grant into a permanent one.
                    before = {r["domain"]: r.get("expiresAt") for r in cfg["customRules"]}
                    if any(r.get("expiresAt") != before.get(r["domain"]) for r in new["customRules"]):
                        raise ValueError("临时规则或有效期已变化，请在新版控制台核对并确认。")
                if review is not None and not changes.matches(review, self._review_key, action, self.revision, payload, new):
                    raise ValueError("草稿或实际网卡参数已变化，请重新核对后保存。")
                if action == "save-rules":
                    return self._save_rules(new)
                changed = changes.rebind(cfg, new)
                pairing = secrets.token_urlsafe(24) if changed else self.pairing
                self.lock_gateway("正在更新链路配置，网关已锁定。")
                records = self._persist_candidate(new, pairing)
                with self.mutex:
                    self.config, self.pairing = new, pairing
                    self.rule_history, self.history_invalid = records, False
                    self.profile_error = ""
                    self.metrics = Measurements(self.clock)
                    self.vm_error = ""
                    self.revision = secrets.token_hex(16)
                    self.deadlines.clear()
                    self.last_check.clear()
                    if changed:
                        self.verification["guest"] = check(False, "接口或地址已变，请重新部署来宾。")
                    for k in ("host","upstream"):
                        self.verification[k] = check()
                if changed:
                    self.receipt_path.unlink(missing_ok=True)
                    self._vm_path.unlink(missing_ok=True)
                message = "配置已保存，网关已锁定。"
            elif action == "removal-kit":
                if self.online or self.engine.status().get("running"):
                    raise ValueError("请先锁定网关，再下载来宾卸载包。")
                last = self.verification["guest"]
                if last.get("ok") and last.get("guestBuild") != kit.GUEST_BUILD:
                    raise ValueError("回执与当前卸载包版本不符，请使用原部署包随附的卸载包。")
                safe = {k:cfg[k] for k in ("listenIp","listenPort","guestIp","prefixLength")}
                return self.deploy.removal_kit({**safe, "pairingId": self.pairing})
            elif action == "kit":
                last = self.verification["guest"]
                if last.get("ok") and last.get("guestBuild", 0) > kit.GUEST_BUILD:
                    raise ValueError("来宾版本较新。请使用更新的宿主程序，或先断线并用匹配的卸载包移除来宾。")
                if not self.audit(cfg).get("ok"):
                    raise ValueError("请先在宿主完成隔离并通过检查，再导出来宾部署包。")
                settings.save(self.config_path, cfg, self.pairing, rule_history=self.rule_history)
                safe = {k:cfg[k] for k in ("interfaceAlias","listenIp","listenPort","guestIp","prefixLength")}
                return self.deploy.build_kit({**safe, "pairingId":self.pairing})
            elif action == "guest":
                self.accept_receipt(payload.get("receipt"))
                guest = self.verification["guest"]
                message = guest["message"] if guest["clockSkew"] else "部署回执已核对。"
            elif action in ("audit","harden","undo-host"):
                if action != "audit":
                    self._maintain(action, cfg)
                if action != "undo-host":
                    result = self.audit(cfg)
                    if not result.get("ok"):
                        raise ValueError(result.get("message", "宿主隔离检查未通过。"))
                message = "宿主隔离检查已通过。" if action != "undo-host" else "宿主专属防火墙规则已撤销，网关已锁定。"
            elif action == "probe":
                self.probe(cfg)
                message = "上游 HTTPS 测试通过。"
            elif action == "region":
                enabled = payload.get("enabled")
                if enabled is False and mihomo.enabled(cfg):
                    raise ValueError("独立内核强制开启地区封锁。如需修改请先切换到外部代理。")
                if type(enabled) is not bool:
                    raise ValueError("请选择地区策略。")
                with self.mutex:
                    if epoch != self.epoch:
                        raise ValueError("操作已取消。")
                    resume = self._admit()
                    self._revoke()
                    self.log("info", "切换地区策略，网关已锁定。", "lock")
                    epoch = self.epoch
                self._stop_engine()
                cfg["blockRegions"] = enabled
                settings.save(self.config_path, cfg, self.pairing, rule_history=self.rule_history)
                with self.mutex:
                    self.config = cfg
                    self.metrics = Measurements(self.clock)
                    self.revision = secrets.token_hex(16)
                    self.deadlines.pop("upstream", None)
                    self.last_check.pop("upstream", None)
                    self.verification["upstream"] = check()
                if resume:
                    self.activate(cfg, epoch)
                message = ("已启用" if enabled else "已关闭") + "中国大陆、香港、澳门目标封锁。" + ("网关已重新验证并恢复。" if resume else "网关保持锁定。")
            elif action == "start":
                if self.expire_if_due():
                    raise ValueError("复核已过期，请重新检查后再开启。")
                if self.online:
                    if not self.engine.status().get("running"):
                        raise ValueError("网关监听已关闭，请检查上游后重新开启。")
                    return "网关已在线。"
                self.activate(cfg, epoch)
                message = "网关已启用。"
            elif action == "refresh":
                self.refresh_interfaces()
                message = "网卡列表已刷新。"
            else:
                raise ValueError("未知操作。")
            self.log("info", message)
            return message
        except RevisionConflict:
            raise
        except Exception as exc:
            if action in ("start", "probe", "audit", "harden") and epoch == self.epoch:
                self.lock_gateway("检查或启动失败，已锁定。" + str(exc), level="error")
            if action not in ("preview", "rule-history"):
                self.log("error", str(exc)[:300])
            raise
        finally:
            self.operation.release()

    def watchdog(self):
        delay = CHECK_INTERVAL
        while not self.done.wait(delay):
            if not self.operation.acquire(blocking=False):
                delay = 1
                continue
            delay = CHECK_INTERVAL
            try:
                with self.mutex:
                    if not self.online:
                        continue
                    self.reviewing_link = True
                    generation = self.epoch
                    cfg = deepcopy(self.config)
                if not self.audit(cfg).get("ok"):
                    self.log("error", "宿主隔离发生变化，网关已自动断网。")
                    continue
                with self.mutex:
                    if self.epoch != generation:
                        continue
                self.probe(cfg)
            except Exception as exc:
                # A cancelled review must not obscure the actual lock reason.
                if generation == self.epoch:
                    self.lock_gateway("在线复核未完成，已锁定。" + str(exc), level="error")
            finally:
                self.reviewing_link = False
                self.operation.release()

    def close(self):
        with self.mutex:
            if self.done.is_set():
                return
            self.done.set()
        self.lock_gateway()
        if self.link_thread is not None:
            self.link_thread.join(timeout=2)
        # Cancel live traffic before waiting for in-flight maintenance. A late
        # HTTP request may still try to stop the relay after shutdown.
        with self.operation, self.engine_shutdown:
            self.disposed = True
            close = getattr(self.engine, "close", None)
            if close is not None:
                close()
