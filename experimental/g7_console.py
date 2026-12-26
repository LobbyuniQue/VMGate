"""Paired Windows G7 console. Never uses the classic profile directory."""
import ipaddress
import json
import os
from pathlib import Path
import secrets
import threading
import time

from controller import Controller, RevisionConflict, check, verified_link
from diagnostics import Measurements
from deploy import identity, kit
from experimental import g7, g7_switch
from experimental.dual_gateway import DualEngine
from experimental.g7_control import MODES
import core
import mihomo
import node_import
import settings


def _receipt_left(received, first_tick, deadline, expires, now, tick):
    # Windows monotonic time is shared across processes. Reject a reset
    # counter or a backwards wall-clock correction past one second of jitter.
    if not (0 <= first_tick <= tick and received <= now and tick - first_tick <= now - received + 1):
        return 0
    return max(0, min(expires - tick, deadline - now))


def enroll(directory, target, config, *, expected=None):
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
    if (sample["mac"] != target["mac"] or expected is not None and
            expected != (sample["machine"], adapters[0]["guid"], sample["index"])):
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


class PairedWebEngine(DualEngine):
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

    def _status_view(self, s):
        view = super()._status_view(s)
        if view["running"]:
            view.update(pulses=s.pulses, pulseMs=s.pulse_ms, pulseAfterDueMs=s.pulse_after_due_ms,
                        dnsReused=s.dns_reused)
        return view

    def _check_listener(self, session):
        c = session.config
        if (not self.admission(c) or not c.regional or c.allowed_rule_ids
                or c.custom_domains or c.custom_deadlines):
            raise ValueError("缺少 G7 准入条件，已拒绝启动。")


def _proxy_view(hop):
    if hop is None:
        return None
    if hop["scheme"] == "mihomo":
        return dict(scheme="mihomo", host=hop["host"], port=hop["port"],
                    hasAuth=True, nodeType=hop["node"]["type"])
    return dict(scheme=hop["scheme"], host=hop["host"], port=hop["port"],
                hasAuth=bool(hop["username"] or hop["password"]))


def _edit_hop(value, previous, label):
    # Omitted fields never mean "forward the old password to the new proxy".
    if not isinstance(value, dict):
        raise ValueError(label + "代理不完整。")
    auth = value.get("auth")
    fields = {"scheme", "host", "port", "auth"}
    if auth == "replace":
        fields.update(("username", "password"))
    if set(value) != fields or auth not in ("keep", "none", "replace"):
        raise ValueError(label + "代理字段或认证方式无效。")
    host = settings.string(value["host"], label + "地址").strip().lower()
    port = settings.port(value["port"])
    scheme = value["scheme"]
    user = password = ""
    if auth == "keep":
        if not previous or (scheme, host, port) != (previous["scheme"], previous["host"], previous["port"]):
            raise ValueError(label + "代理已更改，请重新填写凭据或明确选择无需认证。")
        user, password = previous["username"], previous["password"]
    elif auth == "replace":
        user = settings.string(value["username"], label + "用户名")
        password = settings.string(value["password"], label + "密码", 1024)
        if not user or not password:
            raise ValueError(label + "请同时填写用户名和密码。")
    if scheme == "http-basic" and not (user and password):
        raise ValueError(label + " HTTP 账号登录需要用户名和密码。")
    return dict(scheme=scheme, host=host, port=port, username=user, password=password)


class G7Controller(Controller):
    web_guest = True
    actions = frozenset({"nodes", "audit", "guest", "harden", "probe", "start", "stop", "undo-host", "save",
                         "switch-kit", "switch-mode", "g7-kit", "pause-traffic"})

    def __init__(self, directory, *, background=True, clock=time.monotonic):
        directory = Path(directory)
        pin = json.loads((directory/"g7.json").read_text("utf8"))
        self.target = pin["target"]
        g7._validate_target(self.target)
        if os.name != "nt" or not pin["guid"] or (directory/"profiles.json").exists():
            raise ValueError("G7 要求独立的 Windows 来宾档案。")
        self.expires = self.wall_deadline = 0
        self._received = self._received_tick = 0
        self._pending_receipt = directory/".g7-receipt-pending"
        self._unconfirmed_stamp = None
        self.last_receipt = None
        self._panel_lock = threading.Lock()
        self._phase = ""
        key, mode = g7_switch.load(directory, self.target["pairingId"])
        super().__init__(directory, Deployment(pin["guid"]), PairedWebEngine, background, clock=clock)
        self.engine.admission = self._ready
        self.engine.switch_key = key
        self.engine.desired_mode = mode
        self._require_config()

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

    def _remaining(self):
        with self.mutex:
            if not self.expires:
                return 0
            left = _receipt_left(self._received, self._received_tick, self.wall_deadline,
                                 self.expires, time.time(), self.clock())
            if not left:
                self.expires = 0
            return left

    def _fresh(self):
        return self._remaining() > 0

    def _admit(self):
        return bool(self._fresh() and super()._admit())

    def _expire_guest(self, epoch=None):
        # Admission can close the relay before the expiry worker gets its turn.
        with self.mutex:
            if not self.online or (epoch is not None and epoch != self.epoch) or self._fresh():
                return False
            self._revoke()
            self.log("warning", "G7 回执时效已到，已断网。请在来宾重新核验。",
                     "lock", lockReason="receiptExpired")
        self._stop_engine()
        return True

    def _link_failed(self, epoch, message, stage="firstHop", **details):
        if not self._expire_guest(epoch):
            super()._link_failed(epoch, message, stage, **details)

    def expire_if_due(self):
        return self._expire_guest() or super().expire_if_due()

    def _save_receipt(self, receipt, received, tick):
        # An interrupted replacement must not authorize the previous receipt
        # on restart. Only a fresh, explicit import can clear the empty marker.
        marker = self._pending_receipt
        try:
            marker.mkdir(exist_ok=True)
            if marker.resolve() != marker.absolute() or any(marker.iterdir()):
                raise OSError
            data = dict(g7Receipt=receipt, receivedAt=received, receivedTick=tick)
            settings.atomic_write(self.receipt_path, json.dumps(data).encode())
            marker.rmdir()
        except (OSError, ValueError):
            self.expires = 0
            self.verification["guest"] = check(False, "回执保存未完成，请重新核验。")
            raise ValueError("回执保存未完成，网关保持锁定。请检查档案目录并重新核验。") from None

    def _saved_receipt(self, record, now, tick):
        wrapped = isinstance(record, dict) and "g7Receipt" in record
        receipt = record["g7Receipt"] if wrapped else record
        stamp = g7.receipt_stamp(self.target, receipt)
        # A damaged host record cannot be made fresh by importing its
        # original guest document again. Reject just that stamp until the
        # host timestamps have been checked.
        if self.last_receipt is None:
            self._unconfirmed_stamp = stamp
        if wrapped:
            if set(record) != {"g7Receipt", "receivedAt", "receivedTick"}:
                raise ValueError("本机回执记录不完整。")
            received, first_tick = record["receivedAt"], record["receivedTick"]
            if any(type(v) not in (int, float) or not 0 <= v < 1e12 for v in (received, first_tick)):
                raise ValueError("本机回执时间记录无效。")
        else:
            # Old G7 profiles wrote the unmodified guest receipt. Anchor
            # it once to the original file's host write time.
            received = self.receipt_path.stat().st_mtime
            first_tick = tick - (now - received)
        return receipt, stamp, received, first_tick, not wrapped

    def accept_receipt(self, receipt, persist=True):
        with self.mutex:
            if self.online or self._hold_path.exists() or self._receipt_review_path.exists():
                raise ValueError("请先断网并确认保护状态。")
            self._require_config()
            now, tick = time.time(), self.clock()
            migrate = False
            try:
                if persist:
                    # Import metadata is host-only. Never trust a time anchor
                    # submitted by the guest or browser.
                    stamp = g7.receipt_stamp(self.target, receipt)
                    received, first_tick = now, tick
                else:
                    receipt, stamp, received, first_tick, migrate = self._saved_receipt(receipt, now, tick)
                deadline = g7.receipt_deadline(stamp, received)
                if self.last_receipt and stamp < self.last_receipt:
                    raise ValueError("不能使用更早的回执。")
                if persist and stamp == self._unconfirmed_stamp:
                    raise ValueError("这份回执无法确认，请在来宾重新核验。")
                if stamp == self.last_receipt:
                    if self._fresh():
                        return
                    raise ValueError("这份回执已失效，请在来宾重新核验。")
                if not persist:
                    # Retain the timestamp floor even when the stored host
                    # deadline has elapsed before the guest's skewed deadline.
                    self.last_receipt = stamp
                    self._unconfirmed_stamp = None
                    if os.path.lexists(self._pending_receipt):
                        raise ValueError("上次回执写入未完成。")
                expires = first_tick + (deadline - received)
                if not _receipt_left(received, first_tick, deadline, expires, now, tick):
                    raise ValueError("回执已过期或时钟异常，请在来宾重新核验。")
            except ValueError as exc:
                if persist and self._fresh():
                    raise ValueError(f"{exc} 当前仍使用原有效回执，截止时间不变。") from None
                raise
            if persist or migrate:
                self._save_receipt(receipt, received, first_tick)
            self._unconfirmed_stamp = None
            self.last_receipt = stamp
            self._received, self._received_tick = received, first_tick
            self.wall_deadline, self.expires = deadline, expires
            if not self._fresh():
                self.verification["guest"] = check(False, "回执已失效。")
                raise ValueError("回执已失效，请在来宾重新核验。")
            self.verification["guest"] = check(True, "G7 回执匹配", clockSkew=False,
                                               guestBuild=7, platform="Windows")

    def _start_revision(self):
        # A stop can overtake an in-flight HTTP start before it reaches us.
        # Compare this value under the mutex that also captures the session epoch.
        # Keep proxy drafts usable when their own Stop button is pressed.
        stamp = int(self.last_receipt.timestamp()) if self.last_receipt else 0
        return f"{self.revision}.{self.epoch}.{stamp}"

    def activate(self, cfg, epoch):
        self._require_config()
        if not self._fresh():
            raise ValueError("请导入 15 分钟内的 G7 回执。")
        self._phase = "正在核验隔离、来宾身份和出口"
        try:
            super().activate(cfg, epoch)
            self._phase = "正在等待来宾确认接入模式"
            self.engine.wait_mode()
            view = self.engine.status()
            with self.mutex:
                if (epoch != self.epoch or not self._admit() or not view.get("running")
                        or not view.get("modeReady") or view.get("ingressMode") != self.engine.desired_mode):
                    raise ValueError("未通过最终准入检查。")
                # A control from an older session cannot resume a later pause.
                self.revision = secrets.token_hex(16)
        except Exception:
            if epoch == self.epoch:
                self.lock_gateway()
            raise
        finally:
            self._phase = ""

    def _pause_traffic(self, payload):
        if set(payload) != {"revision", "paused"} or type(payload["paused"]) is not bool:
            raise ValueError("请选择暂停或恢复出网。")
        want = payload["paused"]
        with self.mutex:
            if payload["revision"] != self.revision:
                raise RevisionConflict("网关状态已变化，请先检查当前状态。")
            epoch = self.epoch
            before = self.engine.status()
            if (self.stopping or self.done.is_set() or not self.online or not before.get("running")
                    or not before.get("modeReady") or bool(before.get("trafficPaused")) == want):
                raise ValueError("当前不能执行此操作，请核对网关状态。")
            self._phase = "正在关闭来宾连接" if want else "正在核验当前会话"
        try:
            # Full stop and expiry can revoke admission throughout the drain.
            self.engine.pause_traffic(want)
            with self.mutex:
                after = self.engine.status()
                if (self.epoch != epoch or not self._admit() or self.done.is_set()
                        or not after.get("running") or not after.get("modeReady")
                        or after.get("trafficPaused") is not want
                        or after.get("ingressMode") != self.engine.desired_mode):
                    raise ValueError("未能确认当前连接状态，网关保持锁定。")
                self.revision = secrets.token_hex(16)
                message = ("来宾已暂停，旧连接已关闭。出口仍在复核，回执到期自动锁网。"
                           if want else "已恢复来宾出网。请重新连接原来的应用。")
                self.log("info", message)
                return message
        except Exception:
            if self.epoch == epoch:
                self.lock_gateway("暂停或恢复未通过确认，已锁网。", level="error")
            raise
        finally:
            self._phase = ""

    def _switch_action(self, action, payload):
        download = action in ("switch-kit", "g7-kit")
        with self.mutex:
            if set(payload) != ({"revision"} if download else {"revision", "mode"}):
                raise ValueError("切换参数不完整。")
            if self.revision != payload["revision"]:
                raise RevisionConflict("设置已变化，请核对后再操作。")
            if self.done.is_set() or self.stopping:
                raise ValueError("正在关闭入口，请稍后再试。")
            key = self.engine.switch_key
            mode = self.engine.desired_mode
            view = self.engine.status()
            live, epoch = self.online, self.epoch
            if download:
                self._check_edit(epoch, False)
            else:
                wanted = payload["mode"]
                if wanted not in MODES:
                    raise ValueError("未知接入模式。")
                if wanted == mode:
                    return "已选择该模式。"
                if not key:
                    raise ValueError("请先下载并运行配对的切换助手。")
                if live:
                    if view.get("trafficPaused"):
                        raise ValueError("来宾已暂停，请先恢复出网，或锁网后选择模式。")
                    if not self._admit() or not view.get("modeReady") or not view.get("helperActive"):
                        raise ValueError("请先在配对来宾中打开 G7Switch，等待助手在线。")
                else:
                    self._check_edit(epoch, False)
            self._phase = ("正在核对来宾并生成部署包" if action == "g7-kit" else
                           "正在准备来宾切换助手" if download else
                           "已暂停出网，等待来宾确认新模式" if live else "正在保存接入模式")
        try:
            if action == "g7-kit":
                if not self.verification["host"]["ok"] or not self.audit(self.config).get("ok"):
                    raise ValueError("请先完成宿主隔离检查。")
                self._confirm_vm(self.config, epoch)
                kit_data = g7.bundle(self.target)
                with self.mutex:
                    self._check_edit(epoch, False)
                    self.log("info", "已生成配对的 G7 部署包和离线移除包。")
                return kit_data
            if download:
                issued = key or secrets.token_bytes(32)
                kit_data = g7_switch.bundle(self.target, issued)
                with self.mutex:
                    self._check_edit(epoch, False)
                    if not key:
                        g7_switch.save(self.directory, self.pairing, issued, mode)
                        self.engine.switch_key = issued
                        self.revision = secrets.token_hex(16)
                    self.log("info", "已生成来宾切换助手包。请只在配对来宾中使用。")
                return kit_data
            if live:
                # Do not hold the controller lock across a call to the relay loop.
                self.engine.switch_mode(wanted)
            with g7_switch.prepare(self.directory, self.pairing, key, wanted) as commit, self.mutex:
                if self.epoch != epoch or self.done.is_set():
                    raise ValueError("切换已取消，网关保持锁定。")
                if live:
                    current = self.engine.status()
                    if (not self._admit() or not current.get("running") or not current.get("modeReady")
                            or not current.get("helperActive") or current.get("ingressMode") != wanted):
                        raise ValueError("来宾未确认或链路已失效。")
                else:
                    self._check_edit(epoch, False)
                commit()
                self.engine.desired_mode = wanted
                self.revision = secrets.token_hex(16)
                label = "系统代理" if wanted == "proxy" else "透明网关"
                message = (f"已切换到{label}，旧连接已关闭。" if live else
                           f"已选择{label}。网关保持锁定，开启时生效。")
                self.log("info", message)
                return message
        except Exception:
            if live and self.epoch == epoch:
                self.lock_gateway("来宾未完成模式切换，已锁网。请检查切换助手。", level="error")
            raise
        finally:
            self._phase = ""

    def _proxy_candidate(self, cfg, proxy):
        # Never accept a classic config, NIC, rule, pairing or region from the browser.
        if not isinstance(proxy, dict) or set(proxy) != {"upstream", "secondHop"}:
            raise ValueError("G7 仅允许修改两跳代理设置。")
        up = proxy["upstream"]
        if isinstance(up, dict) and up.get("scheme") == "mihomo":
            first = node_import.upstream(self.nodes.library.expand(up), cfg["upstream"])
        else:
            first = _edit_hop(up, cfg["upstream"], "第一跳")
        second = proxy["secondHop"]
        if second is not None:
            second = _edit_hop(second, cfg["secondHop"], "第二跳")
            try:
                ipaddress.ip_address(second["host"])
            except ValueError:
                raise ValueError("第二跳请填写固定境外公网 IP，不能填写域名或链接。") from None
        elif first["scheme"] != "https":
            raise ValueError("单跳需要固定境外公网 IP 的 HTTPS 代理。使用本机 HTTP 代理时请开启双跳。")
        if first["host"] == cfg["listenIp"] and first["port"] in (53, 80, 443):
            raise ValueError("第一跳不能连接 G7 自己的监听端口。")
        new = settings.validate(dict(cfg, upstream=first, secondHop=second))
        self._require_region_data()
        # Same IP policy as the live relay, without opening a socket or granting admission.
        if mihomo.enabled(new):
            mihomo.validate_candidate(new, core.Countries(self.db_path))
            return new
        session = core.Session(core.Config.read(new))
        session.countries = core.Countries(self.db_path)
        core._check_chain(session)
        return new

    def _check_edit(self, epoch, test):
        if self.online or self.stopping or self.engine.status().get("running"):
            raise ValueError("请先断网，确认网关锁定后再保存代理。")
        if self.done.is_set() or self.epoch != epoch:
            raise ValueError("本次操作已取消，代理未更改。")
        if test and (not self._fresh() or not self.verification["guest"]["ok"]
                     or self._hold_path.exists() or self._receipt_review_path.exists()):
            raise ValueError("请先核验 G7 来宾并导入有效回执。当前代理保持不变。")

    def _save_proxy(self, payload):
        if (set(payload) - {"revision", "proxy", "testFirst"} or "proxy" not in payload
                or type(payload.get("testFirst", False)) is not bool):
            raise ValueError("G7 仅允许修改代理设置。")
        test = payload.get("testFirst", False)
        if not self.operation.acquire(blocking=False):
            raise ValueError("另一项检查正在进行，请稍后再保存。")
        try:
            with self.mutex:
                if payload.get("revision") != self.revision:
                    raise RevisionConflict("配置已变化，请重新打开代理设置。")
                epoch = self.epoch
                self._check_edit(epoch, test)
                self._require_config()
                cfg = self.config
            new = self._proxy_candidate(cfg, payload["proxy"])
            if test:
                # Probe a temporary session. Neither the listener nor the saved
                # settings can change while the candidate is still being checked.
                if not self.audit(cfg).get("ok"):
                    raise ValueError("宿主隔离未通过，代理未更改。")
                self._confirm_vm(cfg, epoch)
                with self.mutex:
                    self._check_edit(epoch, True)
                result = self._probe_route(new, epoch, sample=True)
                if not result.get("ok") or not result.get("exitCountry"):
                    raise ValueError("出口未通过验证或链路发生变化，代理未更改。")
            with self.mutex:
                self._check_edit(epoch, test)
                # No rebind, no renewal of the guest receipt, no automatic startup.
                self.rule_history = self._persist_candidate(new, self.pairing)
                self.config = new
                self.revision = secrets.token_hex(16)
                self.metrics = Measurements(self.clock)
                self._clear_diagnostics()
                if test:
                    self._record_check("upstream", verified_link(result), epoch)
                    self.metrics.record(True, result)
                    message = "链路测试通过，代理已保存。网关保持锁定。"
                else:
                    self.verification["upstream"] = check()
                    self.last_check.pop("upstream", None)
                    self.deadlines.pop("upstream", None)
                    message = "代理已保存，尚未验证。网关保持锁定。"
                self.log("info", message)
                return message
        finally:
            self.operation.release()

    def perform(self, action, payload, *, review=None):
        if action not in self.actions:
            raise ValueError("G7 独立档案不支持这项操作。")
        if action == "stop" or (action == "nodes" and payload.get("op") in ("cancel", "progress")):
            return super().perform(action, payload)
        # Background verification may overlap a live switch. Manual operations
        # are serialized; emergency stop never waits for either operation lock.
        if not self._panel_lock.acquire(blocking=False):
            raise ValueError("另一项操作正在进行，仍可立即断网。")
        try:
            self._require_config()
            if review is not None:
                raise ValueError("G7 不接受经典配置预览。")
            if action == "nodes" and "fixed" in payload:
                try:
                    relay = _edit_hop(payload["fixed"], self.config["secondHop"], "第二跳")
                except ValueError:
                    # The library is useful even with a half-filled draft.
                    # Pass an explicitly invalid hop so it can never silently
                    # inherit saved credentials or reuse that route's scores.
                    if (payload.get("op") in ("test", "test-batch")
                            or (payload.get("via") != "saved"
                                and (payload.get("op") in ("resolve", "resolve-preview", "update")
                                     or "url" in payload))):
                        raise
                    payload = dict(payload, fixed={})
                else:
                    payload = dict(payload, fixed=dict(relay, clearPassword=True))
            if action == "save":
                return self._save_proxy(payload)
            if action == "pause-traffic":
                return self._pause_traffic(payload)
            if action in ("switch-kit", "switch-mode", "g7-kit"):
                return self._switch_action(action, payload)
            if action in ("start", "probe") and not self._fresh():
                raise ValueError("请在来宾重新核验并导入 G7 回执。")
            if action == "guest":
                previous = self.last_receipt
                result = super().perform(action, payload)
                if previous == self.last_receipt:
                    return "仍在使用同一份 G7 回执，截止时间不变。"
                return result
            if action in ("harden", "undo-host"):
                if self.online or payload.get("disconnected") is not True:
                    raise ValueError("请先锁网，并确认虚拟网线已断开。")
                if action == "harden" and identity.running_machine("vmnet1")["mac"] != self.target["mac"]:
                    raise ValueError("运行中的虚拟机不匹配。")
            return super().perform(action, payload)
        finally:
            self._panel_lock.release()

    def state(self):
        with self.mutex:
            s = super().state()
            cfg, v = s["config"], s["verification"]
            left = self._remaining()
            remaining = int(left)
            if not left:
                v["guest"] = check(False, "请导入 15 分钟内的 G7 回执。")
            proxy = {key: _proxy_view(self.config[key]) for key in ("upstream", "secondHop")}
            status = s["status"]
            active = status.get("ingressMode") if status["online"] and status.get("modeReady") else None
            paired = self.engine.switch_key is not None
            helper = bool(active and status.get("helperActive"))
            available = not (self._panel_lock.locked() or self.stopping or self.done.is_set())
            paused = bool(status.get("running") and status.get("trafficPaused"))
            switch = dict(selected=self.engine.desired_mode, active=active, paired=paired,
                          helperActive=helper, busy=bool(self._phase), phase=self._phase,
                          paused=paused, canPause=bool(available and active and self._admit()),
                          canSwitch=available and not paused and paired and
                          (helper if self.online else not status.get("running")))
            return dict(mode="web-dns-v1", guestBuild=7, revision=s["revision"], startRevision=self._start_revision(),
                        proxy=proxy, kernel=s["kernel"], modeSwitch=switch,
                        guest=cfg["guestIp"], gateway=cfg["listenIp"], second=bool(cfg["secondHop"]),
                        vm=identity.load(self._vm_path)["name"], remaining=remaining,
                        status=s["status"], health=s["health"], verification=v,
                        country=s["country"], events=s["events"][:24], lastLock=s["lastLock"])
