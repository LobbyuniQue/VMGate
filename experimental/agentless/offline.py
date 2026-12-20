"""Cold Workstation NIC transactions. Never start, suspend or power off a guest."""
from contextlib import contextmanager
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from deploy import identity
import settings

from . import binding
from .binding import IsolationError, NETWORKS, local_file, private_net

_NAMES = {"connectiontype": "connectionType", "vnet": "vnet",
          "startconnected": "startConnected", "displayname": "displayName"}
_LINE = re.compile(rb'([ \t]*([^= \t]+)[ \t]*=[ \t]*")([^"\r\n]*)("[ \t]*)(\r?\n)?')
_BOM = b"\xef\xbb\xbf"


def _fields(raw):
    if b"\x00" in raw or b"\r" in raw.replace(b"\r\n", b""):
        raise IsolationError("不支持这种 VMX 编码或换行格式。")
    fields, enabled = {}, []
    for line in raw.removeprefix(_BOM).splitlines(keepends=True):
        m = _LINE.fullmatch(line)
        if not m:
            if re.match(rb"(?i)\s*(ethernet|uuid\.bios|checkpoint\.|pciPassthru|\.include)", line):
                raise IsolationError("VMX 有无法确认的网络或挂起配置。")
            continue
        key = m[2].lower().decode("latin1")
        value = m[3].decode("latin1")
        if key in fields and key.startswith(("ethernet", "checkpoint.", "uuid.", "pcipassthru")):
            raise IsolationError("VMX 有重复的网卡或身份配置。")
        fields[key] = value
        if key == "checkpoint.vmstate" and value:
            raise IsolationError("请正常关闭虚拟机，不可在挂起时更改网卡。")
        if key == ".include" or (re.fullmatch(r"pcipassthru\d+\.present", key)
                                and value.lower() != "false"):
            raise IsolationError("不支持配置引用或 PCI 直通。")
        if re.fullmatch(r"ethernet\d+\.present", key):
            if value.lower() not in ("true", "false"):
                raise IsolationError("网卡状态未知。")
            if value.lower() == "true":
                enabled.append(key.split(".")[0])
    if len(enabled) != 1 or not re.fullmatch("ethernet(?:0|[1-9][0-9]?)", enabled[0]):
        raise IsolationError("仅支持一张已启用的网卡。其他网卡仍可能联网，请先在 VMware 中核对。")
    nic = enabled[0]
    values = {k: fields[nic+"."+k] for k in _NAMES if nic+"."+k in fields}
    _validate(values)
    return nic, values


def _validate(values):
    if (not isinstance(values, dict) or values.keys() - _NAMES.keys()
            or any(not isinstance(v, str) or len(v) > 256 or any(c in v for c in '"\r\n\x00')
                   for v in values.values())
            or values.get("connectiontype", "").lower() not in ("", "custom", "nat", "hostonly", "bridged")
            or values.get("startconnected", "true").lower() not in ("true", "false")
            or not re.fullmatch(r"(?i)vmnet[0-9]{1,3}", values.get("vnet", "VMnet0"))
            or (values.get("connectiontype", "").lower() == "custom" and "vnet" not in values)):
        raise IsolationError("原网卡类型或回退字段无法确认，请在 VMware 内核对。")


def _edit(raw, nic, values):
    """Substitute only allowed values. Do not recode the VMX, secrets or unrelated lines."""
    _validate(values)
    bom = _BOM if raw.startswith(_BOM) else b""
    newline = b"\r\n" if b"\r\n" in raw else b"\n"
    keys = {(nic+"."+k).encode("ascii"): k for k in _NAMES}
    out, remaining = [], dict(values)
    for line in raw.removeprefix(bom).splitlines(keepends=True):
        m = _LINE.fullmatch(line)
        k = keys.get(m[2].lower()) if m else None
        if not k:
            out.append(line)
        elif k in remaining:
            out.append(m[1]+remaining.pop(k).encode("latin1")+m[4]+(m[5] or b""))
    if remaining and out and not out[-1].endswith(b"\n"):
        out[-1] += newline
    for k, v in remaining.items():
        out.append(f'{nic}.{_NAMES[k]} = "{v}"'.encode("latin1")+newline)
    return bom+b"".join(out)


def _managed(number):
    private_net(number)
    return dict(connectiontype="custom", vnet=f"VMnet{number}",
                startconnected="FALSE", displayname=f"VMnet{number}")


def _matches_deployment(current, number):
    # Workstation can omit a redundant display label on shutdown.
    expected = _managed(number)
    if "displayname" not in current:
        del expected["displayname"]
    return current == expected


def managed_card(target):
    """Return a live switch identity only for a matching, locally deployed NIC."""
    path = local_file(target.path, ".vmx")
    raw = path.read_bytes()
    nic, current = _fields(raw)
    if not _matches_deployment(current, target.number):
        raise IsolationError("自动接线要求独立网卡且关闭“启动时连接”。请关机核对自动部署。")
    vm = identity.parse_vmx(raw, os.path.normcase(str(path)), target.device, require_custom=True)
    if (vm["vm"], vm["mac"]) != (target.machine, target.mac):
        raise IsolationError("虚拟机身份或网卡发生变化，已取消接线。")
    record = _load(_journal(path), _identity(path, raw, nic), nic)
    if not record or record["vmnet"] != target.number:
        raise IsolationError("此网卡没有匹配的本机部署记录。请先自动部署，或取消勾选自动接线。")
    return nic, vm["name"]


def _identity(path, raw, nic):
    # Normalize only the network fields to bind the journal across a switch change.
    canonical = _edit(raw, nic, _managed(19))
    return identity.parse_vmx(canonical, os.path.normcase(str(path)), "vmnet19", require_custom=True)["vm"]


def detected_network(vmx):
    """This is a hint only. Binding.inspect and confirm still verify the actual VM."""
    _, current = _fields(local_file(vmx, ".vmx").read_bytes())
    m = re.fullmatch(r"(?i)vmnet([1-9]\d*)", current.get("vnet", ""))
    if not m or current.get("connectiontype", "").lower() != "custom" or int(m[1]) not in NETWORKS:
        raise IsolationError("未找到独立网络。请关机、退出 VMware，点击“自动部署”。")
    return int(m[1])


def _cold(path):
    if os.name != "nt" or ctypes.windll.kernel32.GetDriveTypeW(str(path.anchor)) != 3:
        raise IsolationError("仅允许本机固定磁盘上的 VMX。")
    if (path.stat().st_nlink != 1 or ":" in path.name or path.with_suffix(".vmss").exists()
            or any(p.name.lower().startswith(path.stem.lower()) and p.name.lower().endswith(".lck")
                   for p in path.parent.iterdir())):
        raise IsolationError("请关机并退出 VMware。若仍失败，请检查挂起、锁定文件与硬链接。")
    ps = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    code = ("$ErrorActionPreference='Stop'; "
            "@(Get-Process | Where-Object ProcessName -match '^(vmware|vmplayer|vmware-vmx.*)$').Count")
    ui = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", code],
                        timeout=8, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    live = subprocess.run([str(identity._vmrun()), "-T", "ws", "list"], timeout=5,
                          capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    lines = identity.decode(live.stdout).strip().splitlines()
    if (ui.returncode or ui.stdout.strip() != b"0" or live.returncode or len(lines) != 1
            or not re.search(r"\b0\s*$", lines[0])):
        raise IsolationError("请正常关机并退出 VMware 主窗口，确认没有其他运行中的来宾。")


def _journal(path):
    token = hashlib.sha256(os.path.normcase(str(path)).encode()).hexdigest()
    folder = Path(os.environ["LOCALAPPDATA"])/"VMGate-Preview"/"Networks"
    if not folder.is_absolute() or folder.drive.startswith("\\") or folder.resolve() != folder:
        raise IsolationError("本机回退目录不可用。")
    folder.mkdir(parents=True, exist_ok=True)
    return folder/(token+".dat")


@contextmanager
def _exclusive(journal):
    # Two concurrent deployments for different machines must not choose one switch.
    with journal.with_name("pool.lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # portable transaction tests only
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise IsolationError("另一个窗口正在配置独立网络，请稍后重试。") from None
        yield


def _read_record(journal):
    try:
        if local_file(journal, ".dat").stat().st_size > 16384:
            raise ValueError()
        data = json.loads(settings.protect(journal.read_text("ascii"), decrypt=True))
        if (data["version"] != 1 or not re.fullmatch("[0-9a-f]{64}", data["machine"])
                or not re.fullmatch("ethernet[0-9]{1,2}", data["nic"])):
            raise ValueError()
        private_net(data["vmnet"])
        _validate(data["original"])
        return data
    except (ValueError, KeyError, TypeError, OSError):
        raise IsolationError("无法核验独立网络的加密记录，请使用原 Windows 用户检查。") from None


def _load(journal, machine, nic):
    try:
        journal.lstat()
    except FileNotFoundError:
        return None
    data = _read_record(journal)
    if data["machine"] != machine or data["nic"] != nic:
        raise IsolationError("回退记录与当前虚拟机或网卡不匹配。已停止写入。")
    return data


def _replace(path, before, after):
    if before == after:
        return
    with tempfile.NamedTemporaryFile("wb", dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(after)
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            tmp.close()
            name.unlink(missing_ok=True)
            raise
    try:
        _cold(path)
        if local_file(path, ".vmx").read_bytes() != before:
            raise IsolationError("核对期间 VMX 被修改，请重新选择。")
        if os.name == "nt":
            # Preserve the original Windows file ACL. Do not ignore merge errors.
            if not ctypes.windll.kernel32.ReplaceFileW(str(path), str(name), None, 0, None, None):
                raise ctypes.WinError()
        else:
            os.replace(name, path)
        if path.read_bytes() != after:
            raise IsolationError("网卡写入后校验失败。保持关机并检查回退记录。")
    finally:
        name.unlink(missing_ok=True)


def _choose(preferred, probe, reserved, pinned):
    private_net(preferred)
    inventory, host = binding.network_inventory(), binding.host_inventory()
    candidates = [preferred] if pinned else [preferred, *sorted(NETWORKS-{preferred}, reverse=True)]
    for number in candidates:
        if number in reserved:
            continue
        try:
            binding.check_switch(number, inventory, host)
            probe(number)
            return number
        except IsolationError:
            if pinned:
                raise
    raise IsolationError("没有可核验的独立 VMnet。请检查宿主路由、VMware 服务和网卡驱动。")


def configure(vmx, preferred, probe, *, restore=False):
    """A durable, user-bound record precedes any write. Retrying never replaces the original."""
    path = local_file(vmx, ".vmx")
    _cold(path)
    try:
        journal = _journal(path)
    except PermissionError:
        raise IsolationError("当前权限无法访问原网卡记录。请用原用户和原权限打开 VMGate，再尝试部署或恢复。") from None
    with _exclusive(journal):
        raw = path.read_bytes()
        nic, current = _fields(raw)
        machine = _identity(path, raw, nic)
        record = _load(journal, machine, nic)
        if record:
            original, number = record["original"], record["vmnet"]
            restored = dict(original, startconnected="FALSE")
            if not _matches_deployment(current, number) and current not in (original, restored):
                raise IsolationError("网卡已被其他程序修改，拒绝覆盖。请核对自定义网络和开机断开设置。")
        elif restore:
            raise IsolationError("未找到这台虚拟机的本机回退记录。")
        if restore:
            after = _edit(raw, nic, restored)
            if _fields(after) != (nic, restored) or _identity(path, after, nic) != machine:
                raise IsolationError("回退校验未通过。")
            _replace(path, raw, after)
            journal.unlink()
            return None

        reserved = {_read_record(p)["vmnet"] for p in journal.parent.iterdir()
                    if p != journal and re.fullmatch(r"(?i)[0-9a-f]{64}\.dat", p.name)}
        if preferred is None:
            preferred = max(NETWORKS)
        number = _choose(number if record else preferred, probe, reserved, pinned=bool(record))
        after = _edit(raw, nic, _managed(number))
        vm = identity.parse_vmx(after, os.path.normcase(str(path)), f"vmnet{number}", require_custom=True)
        if len(after) > 4*1024*1024 or _fields(after) != (nic, _managed(number)) or not vm["mac"]:
            raise IsolationError("部署校验未通过。")
        if not record:
            data = dict(version=1, machine=machine, nic=nic, vmnet=number, original=current)
            settings.atomic_write(journal, settings.protect(json.dumps(data)).encode("ascii"))
            if _load(journal, machine, nic) != data:
                raise IsolationError("无法核验回退记录，已停止写入。")
        _replace(path, raw, after)
        return number
