"""Local first-run pairing. No listeners, credentials or firewall writes during setup."""
import ipaddress
import os
from pathlib import Path
import re
import secrets
import tempfile
import threading

from controller import RevisionConflict
from deploy import identity, kit
from experimental import g7
from experimental.g7_console import Deployment, G7Controller, enroll
import settings


_STAGE_PREFIX = ".g7-stage-"
_RANDOM = r"[a-z0-9_]{8}"


def _interrupted_stage(path):
    # Only ignore the exact staging tree of a marked G7 panel. Never load,
    # rename or delete remnants from an interrupted setup, including old
    # TemporaryDirectory names used before the dedicated prefix.
    if (not re.fullmatch(r"(?:tmp|" + re.escape(_STAGE_PREFIX) + ")" + _RANDOM, path.name)
            or not path.is_dir() or path.resolve() != path):
        return False
    children = list(path.iterdir())
    if not children:
        return True  # interrupted before the first write or after promotion
    staged = path/"paired"
    if children != [staged] or not staged.is_dir() or staged.resolve() != staged:
        return False
    names = {"config.json", "vmware-binding.json", "g7.json"}
    return all((item.name in names or re.fullmatch("tmp" + _RANDOM, item.name))
               and item.is_file() and item.resolve() == item for item in staged.iterdir())


def validate_directory(directory):
    root = Path(directory).resolve()
    if os.name != "nt":
        raise ValueError("G7 仅支持 Windows。")
    if root in {Path(os.environ["LOCALAPPDATA"], name).resolve() for name in ("VMGate", "VMGate-Preview")}:
        raise ValueError("请使用独立的 G7 目录。")
    if not root.exists():
        return
    marker = root/".g7-panel"
    marked = os.path.lexists(marker)
    if (root/"g7.json").is_file() and not marked:
        if not (root/"profiles.json").exists() and not (root/"paired").exists():
            return  # Previously enrolled, single-directory lab.
    allowed = {".g7-panel", "console.url.txt", "instance.lock"}
    if marked:
        if (not marker.is_file() or marker.resolve() != marker or marker.stat().st_size != 1
                or marker.read_bytes() != b"1"):
            raise ValueError("无法确认 G7 控制台目录，原档案未更改。")
        allowed.add("paired")
    if any(p.name not in allowed and not (marked and _interrupted_stage(p)) for p in root.iterdir()):
        raise ValueError("请使用独立的 G7 目录，原档案未更改。")
    paired = root/"paired"
    if os.path.lexists(paired) and (not (paired/"g7.json").is_file() or paired.resolve() != paired):
        raise ValueError("G7 配对档案无法确认，请恢复原档案。")


def open_panel(directory, *, background=True):
    root = Path(directory).resolve()
    validate_directory(root)
    if (root/"g7.json").is_file():
        return G7Controller(root, background=background)
    if (root/"paired").exists():
        return G7Controller(root/"paired", background=background)
    if not (root/".g7-panel").exists():
        settings.atomic_write(root/".g7-panel", b"1")
    return SetupController(root, background)


def detect():
    inventory = kit.host_inventory()
    matches = [a for a in inventory.get("interfaces", []) if a.get("platform") == "VMware"
               and a.get("device", "").lower() == "vmnet1" and a.get("hostOnly") and a.get("up")]
    if not inventory.get("ok") or len(matches) != 1:
        raise ValueError("未能确定唯一启用的仅主机网卡 VMnet1，请检查 VMware 虚拟网络编辑器。")
    nic = matches[0]
    net = ipaddress.IPv4Network((nic["ip"], nic["prefix"]), strict=False)
    if not 8 <= net.prefixlen <= 30 or not any(net.subnet_of(n) for n in settings.PRIVATE_NETS):
        raise ValueError("请将 VMnet1 设为可用的私有 IPv4 隔离子网。")
    vm = identity.running_machine("vmnet1")
    suggestion = next(str(net[n]) for n in (21, 22, 2, 1)
                      if n < net.num_addresses-1 and str(net[n]) != nic["ip"])
    return (vm["vm"], nic["guid"], int(nic["index"])), vm, nic, dict(
        name=vm["name"], gateway=nic["ip"], prefix=net.prefixlen, suggestedIp=suggestion)


class SetupController:
    web_guest = True

    def __init__(self, directory, background):
        self.root, self.background = directory, background
        self.actual = self.snapshot = None
        self.revision = secrets.token_hex(16)
        self.operation = threading.Lock()
        self.lifecycle = threading.Lock()
        self.closed = False

    @property
    def web_guest_setup(self):
        return self.actual is None

    def connections(self):
        return self.actual.connections() if self.actual else {"connections": []}

    def state(self):
        if self.actual:
            return self.actual.state()
        snapshot = self.snapshot
        return dict(mode="g7-setup", revision=self.revision, busy=self.operation.locked(),
                    detected=snapshot[3] if snapshot else None, message=(
                        "请确认目标虚拟机，选择 DHCP 地址池外未占用的地址。" if snapshot else
                        "先断开目标虚拟机的虚拟网线，再识别。"))

    def public_error(self, exc):
        if self.actual:
            return self.actual.public_error(exc)
        if isinstance(exc, (ValueError, RevisionConflict)):
            return str(exc)[:240]
        return "无法创建 G7 专用档案，请检查目录和 VMware 状态。"

    def perform(self, action, payload, *, review=None):
        if self.actual:
            return self.actual.perform(action, payload, review=review)
        if action not in ("detect-g7", "enroll-g7") or review is not None:
            raise ValueError("请先完成 G7 配对。")
        if not self.operation.acquire(False):
            raise ValueError("正在识别来宾，请稍候。")
        try:
            if self.closed or self.actual or payload.get("revision") != self.revision:
                raise RevisionConflict("配对信息已变化，请刷新后重新识别。")
            if action == "detect-g7" and set(payload) == {"revision"}:
                self.snapshot = None
                self.revision = secrets.token_hex(16)
                self.snapshot = detect()
                return "已识别来宾。"
            if (action != "enroll-g7" or not self.snapshot or set(payload) != {"revision", "guestIp"}
                    or not isinstance(payload["guestIp"], str)):
                raise ValueError("请先识别虚拟机并输入来宾 IPv4 地址。")
            current = detect()
            if current != self.snapshot:
                self.snapshot = None
                self.revision = secrets.token_hex(16)
                raise RevisionConflict("虚拟机或网卡已更换，请重新识别。")
            expected, vm, nic, _ = current
            cfg = settings.validate(dict(settings.DEFAULT, interfaceAlias=nic["alias"],
                                         listenIp=nic["ip"], prefixLength=nic["prefix"],
                                         guestIp=payload["guestIp"]))
            target = g7.spec(cfg, vm["mac"])
            checks = Deployment(nic["guid"]).audit_host(cfg).get("checks", [])
            lease = next((c for c in checks if c["id"] == "staticLease"), None)
            if not lease or not lease.get("ok"):
                raise ValueError((lease or {}).get("detail") or "无法核对 VMware DHCP，请检查宿主权限。")
            if identity.neighbor(int(nic["index"]), cfg["guestIp"]) not in (None, vm["mac"]):
                raise ValueError("此地址已有其他设备记录，请换用未占用的来宾地址。")
            # Publish a complete identity/config set in one rename. Never overwrite
            # a pre-existing pairing, even if another setup attempt has completed.
            paired = self.root/"paired"
            with tempfile.TemporaryDirectory(dir=self.root, prefix=_STAGE_PREFIX) as tmp:
                staged = Path(tmp)/"paired"
                enroll(staged, target, cfg, expected=expected)
                with self.lifecycle:
                    if self.closed or paired.exists():
                        raise ValueError("操作已取消，已有档案未更改。")
                    staged.rename(paired)
                    self.actual = G7Controller(paired, background=self.background)
            return "已创建 G7 档案，网关保持锁定。"
        finally:
            self.operation.release()

    def lock_gateway(self):
        with self.lifecycle:
            self.closed = True
            if self.actual:
                self.actual.lock_gateway()

    def close(self):
        with self.lifecycle:
            self.closed = True
            if self.actual:
                self.actual.close()
