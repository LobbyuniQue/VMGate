"""Paired Windows G7 console. Never uses the classic profile directory."""
import json
import os
from pathlib import Path
import time
from datetime import datetime, timezone

from controller import Controller, check
from deploy import identity, kit
from experimental import g7
from experimental.web_gateway import WebEngine
import link_guard
import settings


def enroll(directory, target, config):
    """Provision once while the dedicated guest is disconnected."""
    g7._validate_target(target)
    root = Path(directory)
    if root.exists() and any(root.iterdir()):
        raise ValueError("请使用新的 G7 档案目录。")
    # Keep the classic port as profile metadata. WebEngine only binds 53/80/443.
    cfg = settings.validate(dict(config, listenIp=target["gateway"], guestIp=target["guest"],
                                 prefixLength=target["prefix"], blockRegions=True,
                                 customRules=[], allowedRuleIds=[], claudeEch=False))
    inventory = kit.host_inventory()
    adapters = [a for a in inventory["interfaces"] if a["device"].lower() == "vmnet1"
                and a["alias"] == cfg["interfaceAlias"] and a["platform"] == "VMware"
                and a["hostOnly"] and a["up"] and a["ip"] == cfg["listenIp"]
                and a["prefix"] == cfg["prefixLength"]]
    if not inventory["ok"] or len(adapters) != 1:
        raise ValueError("需要唯一且已隔离的 VMnet1。")
    sample = identity.observe(adapters[0], cfg, target["pairingId"])
    if sample["mac"] != target["mac"]:
        raise ValueError("运行中的来宾与 G7 安装包不匹配。")
    settings.save(root/"config.json", cfg, target["pairingId"])
    identity.save(root/"vmware-binding.json", sample)
    settings.atomic_write(root/"g7.json", json.dumps(dict(
        target=target, guid=adapters[0]["guid"])).encode())


class Deployment:
    host_inventory = staticmethod(kit.host_inventory)

    def __init__(self, guid):
        self.guid = guid

    def call(self, mode, cfg):
        result = kit._call(mode, dict(cfg, expectedAdapterGuid=self.guid), web_guest=True)
        # Classic history only understands the three classic rules.
        result.pop("deployment", None)
        return result

    def audit_host(self, cfg):
        return self.call("Audit", cfg)

    def harden_host(self, cfg):
        return self.call("Harden", cfg)

    def undo_host(self, cfg):
        return self.call("Undo", cfg)


class PairedWebEngine(WebEngine):
    async def _bind(self, session):
        # Only this paired guest's live resolver may reuse idle HTTPS streams.
        session.dns_idle = {}
        session.pulses = session.pulse_ms = session.pulse_after_due_ms = 0
        return await super()._bind(session)

    async def _heartbeat(self, token, due=None):
        live = self._session
        started = time.monotonic()
        await super()._heartbeat(token, due)
        if live is self._session and not live.closed:
            live.pulses += 1
            finished = time.monotonic()
            live.pulse_ms = round(1000 * (finished - started))
            live.pulse_after_due_ms = round(1000 * (finished - (due if due is not None else started)))
            self._snapshot()

    def _snapshot(self):
        super()._snapshot()
        if self._view["running"]:
            s = self._session
            self._view = dict(self._view, pulses=s.pulses, pulseMs=s.pulse_ms,
                              pulseAfterDueMs=s.pulse_after_due_ms, dnsReused=s.dns_reused)

    def _check_listener(self, session):
        c = session.config
        if (not self.admission(c) or not c.regional or c.allowed_rule_ids
                or c.custom_domains or c.custom_deadlines):
            raise ValueError("缺少 G7 准入条件，已拒绝启动。")


class G7Controller(Controller):
    web_guest = True
    actions = frozenset({"audit", "guest", "harden", "probe", "start", "stop", "undo-host"})

    def __init__(self, directory, *, background=True):
        directory = Path(directory)
        pin = json.loads((directory/"g7.json").read_text("utf8"))
        self.target = pin["target"]
        g7._validate_target(self.target)
        if os.name != "nt" or not pin["guid"] or (directory/"profiles.json").exists():
            raise ValueError("G7 要求独立的 Windows 测试档案。")
        self.expires = 0
        self.last_receipt = None
        super().__init__(directory, Deployment(pin["guid"]), PairedWebEngine, background)
        self.engine.admission = self._ready
        self._require_config()

    def _heartbeat_lead(self):
        if (self.config.get("secondHop") or {}).get("scheme") != "socks5":
            return 0
        # One new probe per cycle. Leave a short idle gap after the previous one.
        return max(0, link_guard.HEARTBEAT - 0.25)

    def _require_config(self):
        cfg, t = self.config, self.target
        if (self.profile_error or not cfg["blockRegions"] or self.pairing != t["pairingId"]
                or cfg["listenIp"] != t["gateway"]
                or cfg["guestIp"] != t["guest"] or cfg["prefixLength"] != t["prefix"]
                or not identity.load(self._vm_path) or cfg["customRules"] or cfg["allowedRuleIds"]):
            raise ValueError("G7 配置或地区保护不匹配，保持锁网。")

    def _confirm_vm(self, cfg, epoch):
        sample = super()._confirm_vm(cfg, epoch)
        if not sample or sample["mac"] != self.target["mac"] or sample["device"].lower() != "vmnet1":
            raise identity.IdentityError("来宾身份与 G7 档案不符。")
        return sample

    def _ready(self, c):
        return (self._fresh() and self.verification["host"]["ok"] and self._adapter()
                and c.guest == self.target["guest"] and c.listen == self.target["gateway"])

    def _fresh(self):
        return self.clock() < self.expires and time.time() < self.wall_deadline

    def _admit(self):
        return bool(self._fresh() and super()._admit())

    def _expire_guest(self, epoch=None):
        # Admission can close the relay before the expiry worker gets its turn.
        with self.mutex:
            if not self.online or (epoch is not None and epoch != self.epoch) or self._fresh():
                return False
            self._revoke()
            self.log("warning", "G7 回执时效已到，已断网。请在来宾重新核验。", "lock")
        self._stop_engine()
        return True

    def _link_failed(self, epoch, message, stage="firstHop", **details):
        if not self._expire_guest(epoch):
            super()._link_failed(epoch, message, stage, **details)

    def expire_if_due(self):
        return self._expire_guest() or super().expire_if_due()

    def accept_receipt(self, receipt, persist=True):
        with self.mutex:
            if self.online or self._hold_path.exists() or self._receipt_review_path.exists():
                raise ValueError("请先断网并确认保护状态。")
            self._require_config()
            self.expires = 0
            self.verification["guest"] = check(False, "请重新导入 G7 回执。")
            g7.check_receipt(self.target, receipt)
            stamp = datetime.strptime(receipt["checkedAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if self.last_receipt and stamp < self.last_receipt:
                raise ValueError("不能使用更早的回执。")
            if persist:
                settings.atomic_write(self.receipt_path, json.dumps(receipt).encode())
            self.last_receipt = stamp
            self.wall_deadline = stamp.timestamp() + 900
            self.expires = self.clock() + min(900, self.wall_deadline-time.time())
            self.verification["guest"] = check(True, "G7 回执匹配", clockSkew=False,
                                               guestBuild=7, platform="Windows")

    def activate(self, cfg, epoch):
        self._require_config()
        if not self._fresh():
            raise ValueError("请导入 15 分钟内的 G7 回执。")
        super().activate(cfg, epoch)
        if not self._admit() or not self.engine.status()["running"]:
            self.lock_gateway()
            raise ValueError("未通过最终准入检查。")

    def perform(self, action, payload, *, review=None):
        if action not in self.actions:
            raise ValueError("G7 独立档案不支持这项操作。")
        if action != "stop":
            self._require_config()
            if action in ("start", "probe") and not self._fresh():
                raise ValueError("请在来宾重新核验并导入 G7 回执。")
            if action in ("harden", "undo-host"):
                if self.online or payload.get("disconnected") is not True:
                    raise ValueError("请先锁网，并确认虚拟网线已断开。")
                if action == "harden" and identity.running_machine("vmnet1")["mac"] != self.target["mac"]:
                    raise ValueError("运行中的虚拟机不匹配。")
        return super().perform(action, payload, review=review)

    def state(self):
        with self.mutex:
            s = super().state()
            cfg, v = s["config"], s["verification"]
            remaining = max(0, int(min(self.expires-self.clock(), getattr(self, "wall_deadline", 0)-time.time())))
            if not self._fresh():
                v["guest"] = check(False, "请导入 15 分钟内的 G7 回执。")
            return dict(mode="web-dns-v1", guestBuild=7, revision=s["revision"],
                        guest=cfg["guestIp"], gateway=cfg["listenIp"], second=bool(cfg["secondHop"]),
                        vm=identity.load(self._vm_path)["name"], remaining=remaining,
                        status=s["status"], health=s["health"], verification=v,
                        country=s["country"], events=s["events"][:24])
