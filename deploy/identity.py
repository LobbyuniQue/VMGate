"""Local Windows VMware Workstation evidence. Never log VMX paths or machine IDs."""
import ctypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
from uuid import UUID

from settings import atomic_write

POLL_SECONDS = 5
LIVE_SECONDS = 11


class IdentityError(ValueError):
    pass


class AdapterError(IdentityError):
    """Stable reason for the agentless UI. Never include a path or a raw VMX value."""
    messages = {
        "extra_adapter": "检测到多张网卡。其他网卡仍可能联网。请核对 VMware，恢复单网卡后手动开启。",
        "missing_adapter": "没有找到启用的网卡。请核对 VMware 中的网卡设置。",
        "nat": "网卡已接入 NAT，可能直接联网。请恢复独立的自定义网络后手动开启。",
        "bridged": "网卡已接入桥接网络，可能直接联网。请恢复独立的自定义网络后手动开启。",
        "network": "请核对 VMnet 编号。唯一网卡必须明确选择相同的自定义网络。",
        "identity": "网卡或虚拟机身份已变更。请核对所选虚拟机和原网卡后手动开启。",
        "unverified": "无法确认网卡配置。请检查 VMX 文件及读取权限，再手动开启。",
    }

    def __init__(self, reason):
        self.reason = reason
        super().__init__(self.messages[reason])


def _digest(*fields):
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


def _mac(value):
    if not re.fullmatch(r"(?i)[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}", value):
        raise IdentityError("无法确定虚拟机网卡地址。")
    compact = value.replace(":", "").replace("-", "").lower()
    if compact == "0" * 12 or int(compact[:2], 16) & 1:
        raise IdentityError("虚拟机网卡地址无效。")
    return compact


def decode(raw):
    for enc in ("utf-8-sig", "mbcs", "oem"):
        try:
            return raw.decode(enc)
        except (LookupError, UnicodeDecodeError):
            pass
    raise IdentityError("无法读取 VMware 运行列表。")


def parse_vmx(raw, path, device, *, require_custom=False):
    if require_custom and (b"\x00" in raw or len(raw) > 4 * 1024 * 1024):
        raise AdapterError("unverified")
    fields = {}
    for line in decode(raw).splitlines():
        m = re.fullmatch(r'\s*([^=\s]+)\s*=\s*"([^"]*)"\s*', line)
        if not m:
            if require_custom and re.match(r"(?i)\s*(ethernet|pcipassthru|\.include)", line):
                raise AdapterError("unverified")
            if re.match(r"(?i)\s*(?:ethernet\d+\.|uuid\.bios\b)", line):
                raise IdentityError("虚拟机网络信息格式不完整。")
            continue
        key, value = m[1].lower(), m[2].strip()
        if require_custom and (key == ".include" or
                               re.fullmatch(r"pcipassthru\d+\.present", key) and value.lower() != "false"):
            raise AdapterError("unverified")
        if key in fields and key.startswith(("ethernet", "uuid.")):
            raise IdentityError("虚拟机信息存在重复字段。")
        fields[key] = value
    adapters = []
    for key, value in fields.items():
        if re.fullmatch(r"ethernet\d+\.present", key):
            if value.lower() not in ("true", "false"):
                raise IdentityError("网卡启用状态未知。")
            if value.lower() == "true":
                adapters.append(key.split(".")[0] + ".")
    if len(adapters) != 1:
        if require_custom:
            raise AdapterError("extra_adapter" if adapters else "missing_adapter")
        raise IdentityError("仅允许一张已启用的隔离网卡。")
    nic = adapters[0]
    connection = fields.get(nic + "connectiontype", "").lower()
    network = fields.get(nic + "vnet", "").lower()
    if require_custom and (connection != "custom" or network != device.lower()):
        raise AdapterError(connection if connection in ("nat", "bridged") else "network")
    if connection == "hostonly" and not network:
        network = "vmnet1"
    if (connection not in ("custom", "hostonly") or network != device.lower()
            or not re.fullmatch(r"vmnet[1-9]\d*", network)):
        raise IdentityError("来宾未使用当前配置的仅主机网络。")
    method = fields.get(nic + "addresstype", "").lower()
    field = {"static":"address", "generated":"generatedaddress"}.get(method)
    if not field:
        raise IdentityError("无法核对网卡地址来源。")
    mac = _mac(fields.get(nic + field, ""))
    uid = re.sub(r"[\s-]", "", fields.get("uuid.bios", "")).lower()
    if not re.fullmatch("[0-9a-f]{32}", uid) or int(uid, 16) == 0:
        raise IdentityError("未读到唯一的虚拟机标识。")
    name = fields.get("displayname", "")[:64]
    if not name or any(ord(c) < 32 for c in name):
        name = "VMware"
    result = dict(name=name, vm=_digest(path, uid, network, mac), mac=mac)
    if require_custom:
        if not re.fullmatch(r"ethernet(?:0|[1-9][0-9]?)\.", nic):
            raise AdapterError("unverified")
        # Keep the durable pairing digest stable. Pin the device separately
        # for this session, even if a replacement reuses the MAC.
        result["adapter"] = (nic, method, fields.get(nic+"pcislotnumber", ""),
                             fields.get(nic+"virtualdev", "").lower(),
                             fields.get(nic+"startconnected", "true").lower())
    return result


def _vmrun():
    import winreg
    for subkey in (r"SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation",
                   r"SOFTWARE\VMware, Inc.\VMware Workstation"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
                base = winreg.QueryValueEx(key, "InstallPath")[0]
            path = Path(base) / "vmrun.exe"
            if path.is_absolute() and path.is_file():
                return path
        except OSError:
            pass
    raise IdentityError("未识别 VMware Workstation 安装目录。")


def running_machine(device):
    try:
        p = subprocess.run([str(_vmrun()), "-T", "ws", "list"], capture_output=True,
                           timeout=4, creationflags=subprocess.CREATE_NO_WINDOW)
        lines = decode(p.stdout).strip().splitlines()
        if p.returncode or len(lines) != 2 or not re.search(r"\b1\s*$", lines[0]):
            raise IdentityError("请仅运行要绑定的这一台 VMware 来宾，关闭其他来宾后再核验。")
        vmx = Path(lines[1].strip())
        if not vmx.is_absolute() or vmx.drive.startswith("\\") or vmx.suffix.lower() != ".vmx":
            raise IdentityError("无法确认本机的虚拟机配置文件。")
        vmx = vmx.resolve(strict=True)
        if vmx.stat().st_size > 4 * 1024 * 1024:
            raise IdentityError("虚拟机配置文件超出识别范围。")
        return parse_vmx(vmx.read_bytes(), os.path.normcase(str(vmx)), device)
    except (OSError, subprocess.SubprocessError, RuntimeError):
        raise IdentityError("无法确认正在运行的 VMware 来宾。") from None


def neighbor(index, guest):
    """Read the specific IPv4 interface/peer pair via IP Helper, without shelling out."""
    from ctypes import wintypes as w
    class Row(ctypes.Structure):
        _fields_ = [("index", w.DWORD), ("length", w.DWORD), ("mac", ctypes.c_ubyte * 8),
                    ("addr", w.DWORD), ("kind", w.DWORD)]
    read = ctypes.WinDLL("iphlpapi").GetIpNetTable
    read.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.DWORD), w.BOOL]
    read.restype = w.DWORD
    size = w.DWORD()
    if read(None, ctypes.byref(size), False) != 122 or not 4 <= size.value <= 16*1024*1024:
        raise IdentityError("未能读取本机邻居表。")
    buf = ctypes.create_string_buffer(size.value)
    if read(buf, ctypes.byref(size), False):
        raise IdentityError("本机邻居表正在变化，请重新核验。")
    n = w.DWORD.from_buffer(buf).value
    if 4 + n * ctypes.sizeof(Row) > len(buf):
        raise IdentityError("本机邻居表不完整。")
    addr = int.from_bytes(socket.inet_aton(str(ipaddress.IPv4Address(guest))), "little")
    found = [bytes(r.mac[:6]).hex() for r in (Row*n).from_buffer(buf, 4)
             if r.index == index and r.addr == addr and r.kind in (3, 4) and r.length == 6]
    return found[0] if len(found) == 1 else None


def target(adapter, config, pairing):
    try:
        guid = str(UUID(adapter["guid"]))
        device = adapter["device"].lower()
        if not re.fullmatch("vmnet[1-9][0-9]*", device) or not 0 < int(adapter["index"]) <= 2**32-1:
            raise ValueError()
        return _digest(guid, device, config["interfaceAlias"], config["guestIp"], config["listenIp"],
                       config["listenPort"], config["prefixLength"], pairing)
    except (AttributeError, KeyError, ValueError, TypeError):
        raise IdentityError("缺少完整的宿主隔离接口信息。") from None


def observe(adapter, config, pairing):
    link = target(adapter, config, pairing)
    vm = running_machine(adapter["device"])
    return dict(name=vm["name"], machine=vm["vm"], binding=_digest(link, vm["vm"]), mac=vm["mac"],
                index=int(adapter["index"]), ip=config["guestIp"], device=adapter["device"])


def replace_pairing(sample, adapter, config, pairing):
    # Use the identity just re-observed. Do not resolve the current VM a third time.
    return dict(sample, binding=_digest(target(adapter, config, pairing), sample["machine"]))


def save(path, sample):
    atomic_write(path, json.dumps(dict(schema=1, name=sample["name"], binding=sample["binding"]),
                                  ensure_ascii=False).encode())


def load(path):
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if (data["schema"] != 1 or not isinstance(data["name"], str) or len(data["name"]) > 64
                or not re.fullmatch("[0-9a-f]{64}", data["binding"])):
            raise ValueError()
        return {"name":data["name"], "binding":data["binding"]}
    except (ValueError, OSError, KeyError, TypeError):
        raise IdentityError("本地绑定记录损坏，须在锁网时重新核验。") from None
