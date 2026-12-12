"""Coordinate the listener, deployment checks and local control panel."""
from collections import deque
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import math
import os
import hashlib
import json
from pathlib import Path
import re
import secrets
import threading
import time

import settings
from claude_rules import catalog
from strict_upstream import load_sakuracat_hop
from core import Engine
from deploy import kit
from deploy.history import DeploymentHistory


ROOT = Path(__file__).resolve().parent
COUNTRY_SHA = "e6737dffa9fa0b5586ae25ccfebfd8fcc3d81bcc85e842735d414495a1c50fa0"
CHECK_INTERVAL = 20
VALID_FOR = 75
RECEIPT_CLOCK_TOLERANCE = timedelta(minutes=5)
HEALTH_NAMES = {"host": "宿主隔离", "upstream": "上游出口"}
PROBE_STAGES = ("firstHop", "secondHop", "exit", "dns", "targetTls")
VERSIONED_ACTIONS = {"save", "import-hop", "region", "harden", "undo-host", "start"}


def _probe_details(exc):
    stage = getattr(exc, "failed_stage", None)
    timings = getattr(exc, "timings_ms", {})
    if stage not in PROBE_STAGES or not isinstance(timings, dict):
        return {}
    return dict(failedStage=stage, timingsMs={
        key: timings[key] for key in (*PROBE_STAGES, "total")
        if type(timings.get(key)) is int and timings[key] >= 0
    })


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
        self.directory = Path(directory or settings.local_directory())
        self.config_path = self.directory / "config.json"
        self.receipt_path = self.directory / "receipt.json"
        self.history = DeploymentHistory(self.directory / "deployments.json")
        self.history_error = ""
        self.deploy = deployment
        self.mutex = threading.RLock()
        self.operation = threading.Lock()
        self.engine_shutdown = threading.Lock()
        self.disposed = False
        self.done = threading.Event()
        self.clock = clock
        self.deadlines = {}
        self.last_check = {}
        self.stopping = 0
        self.revision = secrets.token_hex(16)
        self.events = deque(maxlen=100)
        self.last_lock = None
        self.epoch = 0
        self.online = False
        self.interfaces = []
        self.verification = {k: check() for k in ("host", "upstream", "guest")}
        db = ROOT / "data" / "country.csv"
        self.db_path = db
        self.db_stamp = None
        self.country = dict(ready=False, version="2026-12", records=711243)
        self.verify_country()
        self.engine = engine_type(on_event=self.engine_event, data_path=db)
        self.engine.admit_gate = self._admit
        try:
            self.config, self.pairing = settings.load(self.config_path)
        except (ValueError, OSError, KeyError, TypeError):
            self.config, self.pairing = deepcopy(settings.DEFAULT), secrets.token_urlsafe(24)
            self.log("error", "保存的配置无法读取。请重新核对并保存配置。")
        try:
            self.accept_receipt(json.loads(self.receipt_path.read_text("utf-8")), persist=False)
        except (ValueError, OSError, TypeError, KeyError):
            pass
        self.log("info", "程序启动，网关已锁定，来宾监听端口关闭。", "lock")
        if background:
            threading.Thread(target=self.refresh_interfaces, daemon=True).start()
            threading.Thread(target=self.watchdog, daemon=True).start()
            threading.Thread(target=self.expiry_guard, daemon=True, name="VMGate expiry").start()

    def _admit(self):
        # The relay checks the deadline itself, even between expiry worker ticks.
        with self.mutex:
            now = self.clock()
            return self.online and all(now < self.deadlines.get(k, 0) for k in HEALTH_NAMES)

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
        return dict(interval=CHECK_INTERVAL, validFor=VALID_FOR, **{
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
            if not due:
                return False
            for key in due:
                self.verification[key] = check(False, HEALTH_NAMES[key] + "复核已过期，请重新检查。")
            self._revoke()
            self.log("error", "、".join(HEALTH_NAMES[k] for k in due) + "复核过期，网关已锁定。", "lock")
        self._stop_engine()
        return True

    def expiry_guard(self):
        # Independent of slow host inventory, control requests and network probes.
        while not self.done.wait(0.25):
            self.expire_if_due()

    def _redact(self, message):
        text = re.sub(r"(?i)\b[a-z][a-z0-9+.-]*://\S+", "[链接已隐藏]", str(message))
        text = re.sub(r"(?i)\b(?:proxy-authorization|authorization|cookie|set-cookie)\s*:.*",
                      "[认证信息已隐藏]", text)
        text = re.sub(r"(?i)\b(?:password|passwd|key|token|secret|ticket)\s*[:=]\s*\S+",
                      "[已隐藏]", text)
        for field in ("upstream", "secondHop"):
            proxy = (getattr(self, "config", {}).get(field) or {})
            secret = proxy.get("password")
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
        level = {"deny":"warning","error":"error","allow":"success"}.get(kind, "info")
        self.log(level, (label + " · " + detail) if detail else label,
                 kind if kind in ("allow", "deny", "idle") else "system")

    def verify_country(self):
        try:
            info = self.db_path.stat()
            stamp = (info.st_ino, info.st_size, info.st_mtime_ns)
            if self.db_stamp != stamp:
                with self.db_path.open("rb") as stream:
                    self.country["ready"] = hashlib.file_digest(stream, "sha256").hexdigest() == COUNTRY_SHA
                self.db_stamp = stamp
        except OSError:
            self.db_stamp = None
            self.country["ready"] = False
        return self.country["ready"]

    def refresh_interfaces(self):
        try:
            result = self.deploy.host_inventory()
            with self.mutex:
                self.interfaces = result.get("interfaces", [])
                if not result.get("ok"):
                    self.log("warning", result.get("message", "未能枚举宿主网卡。"))
        except Exception as exc:
            self.log("warning", "网卡枚举失败：" + str(exc)[:160])

    def state(self):
        with self.mutex:
            eng = self.engine.status()
            return deepcopy(dict(config=settings.display(self.config), ruleCatalog=catalog(), interfaces=self.interfaces,
                                 revision=self.revision, health=self._health(),
                                 status={**eng, "online":self._admit() and eng.get("running", False),
                                         "busy":self.operation.locked()},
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

    def _revoke(self):
        # Caller holds mutex. Do not wait for the async engine under this lock.
        self.epoch += 1
        self.online = False
        self.stopping += 1

    def _stop_engine(self):
        try:
            with self.engine_shutdown:
                if not self.disposed:
                    self.engine.stop()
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
            if not isinstance(receipt, dict) or receipt.get("schema") != 1 or receipt.get("installed") is not True:
                raise ValueError("请选择由来宾部署工具成功生成的 VMGate-Receipt.json。")
            if not isinstance(receipt.get("pairingId"), str) or not secrets.compare_digest(receipt["pairingId"], self.pairing):
                raise ValueError("回执与当前部署不匹配。请用当前网关生成的部署包。")
            if (receipt.get("platform") not in ("Windows","Linux") or
                    any(receipt.get(k) != self.config[k] for k in ("guestIp","listenIp","listenPort"))):
                raise ValueError("回执中的系统或网络参数与当前配置不匹配。")
            checked = _instant(receipt.get("checkedAt"))
            # Only the host can timestamp an import. On startup use its saved timestamp.
            imported = datetime.now(timezone.utc) if persist else _instant(receipt.get("importedAt"))
            guest = self.verification["guest"]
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
            settings.atomic_write(self.receipt_path, json.dumps({**clean, **times}).encode())
        with self.mutex:
            self.verification["guest"] = check(True, message, snapshot=True, clockSkew=skew, **times)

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

    def probe(self, cfg):
        epoch = self.epoch
        try:
            if cfg["blockRegions"] and not self.verify_country():
                raise ValueError("地区库未通过完整性校验，监听端口保持关闭。")
            result = self.engine.probe(cfg)
            if not result.get("ok"):
                raise ValueError("上游代理未通过 HTTPS 探测。")
            self._record_check("upstream", verified_link(result), epoch)
        except Exception as exc:
            self._failed_check("upstream", exc, epoch)
            raise
        return result

    def activate(self, cfg, epoch):
        with self.mutex:
            if self.stopping or self.done.is_set() or epoch != self.epoch:
                raise ValueError("网关正在锁定，请稍后重试。")
        if not self.verification["guest"]["ok"]:
            raise ValueError("请先在来宾应用隔离，并导入匹配的回执。")
        if not self.audit(cfg).get("ok"):
            raise ValueError("宿主隔离未通过，查看检查详情。")
        try:
            if cfg["blockRegions"] and not self.verify_country():
                raise ValueError("地区库未通过完整性校验。")
            with self.mutex:
                if self.epoch != epoch:
                    raise ValueError("启动已取消。")
            result = self.engine.start(cfg)
        except Exception as exc:
            self._failed_check("upstream", exc, epoch)
            raise
        with self.mutex:
            cancelled = self.epoch != epoch or self.clock() >= self.deadlines["host"]
            if not cancelled:
                self._record_check("upstream", verified_link(result), epoch)
                self.online = True
        if cancelled:
            self.engine.stop()
            raise ValueError("启动已取消或宿主复核已过期。")

    def perform(self, action, payload):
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
                if action in VERSIONED_ACTIONS and payload.get("revision") != self.revision:
                    raise RevisionConflict("配置版本已变化，请核对最新配置后重新提交。")
                cfg = deepcopy(self.config)
            if action in ("save", "import-hop"):
                if action == "import-hop":
                    payload = {**cfg, "secondHop": load_sakuracat_hop()}
                for nic in self.interfaces:
                    if nic.get("alias") == payload.get("interfaceAlias") and nic.get("ip") == payload.get("listenIp"):
                        payload = {**payload, "prefixLength":nic["prefixLength"]}
                        break
                new = settings.validate(payload, cfg)
                changed = any(cfg[k] != new[k] for k in ("interfaceAlias","guestIp","listenIp","listenPort","prefixLength"))
                pairing = secrets.token_urlsafe(24) if changed else self.pairing
                self.lock_gateway("正在更新链路配置，网关已锁定。")
                settings.save(self.config_path, new, pairing)
                with self.mutex:
                    self.config, self.pairing = new, pairing
                    self.revision = secrets.token_hex(16)
                    self.deadlines.clear()
                    self.last_check.clear()
                    if changed:
                        self.verification["guest"] = check(False, "接口或地址已变，请重新部署来宾。")
                    for k in ("host","upstream"):
                        self.verification[k] = check()
                if changed:
                    self.receipt_path.unlink(missing_ok=True)
                message = ("已导入固定第二跳，网关已锁定。请验证出网链路。"
                           if action == "import-hop" else "配置已保存，网关已锁定。")
            elif action == "kit":
                if not self.audit(cfg).get("ok"):
                    raise ValueError("请先在宿主完成隔离并通过检查，再导出来宾部署包。")
                settings.save(self.config_path, cfg, self.pairing)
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
                settings.save(self.config_path, cfg, self.pairing)
                with self.mutex:
                    self.config = cfg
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
                if self.online and self.engine.status().get("running"):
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
                if generation == self.epoch:
                    self.lock_gateway("在线复核未完成，已锁定。" + str(exc), level="error")
                self.log("error", "在线复核未完成，网关已锁定。" + str(exc)[:200])
            finally:
                self.operation.release()

    def close(self):
        with self.mutex:
            if self.done.is_set():
                return
            self.done.set()
        self.lock_gateway()
        # Cancel live traffic before waiting for in-flight maintenance. A late
        # HTTP request may still try to stop the relay after shutdown.
        with self.operation, self.engine_shutdown:
            self.disposed = True
            close = getattr(self.engine, "close", None)
            if close is not None:
                close()
