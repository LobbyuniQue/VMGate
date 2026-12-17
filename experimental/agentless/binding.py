"""Read-only admission for a single dedicated, adapterless Workstation switch."""
from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
import re
import subprocess
import sys

from deploy import identity

NETWORKS = frozenset(range(3, 20)) - {8}


class IsolationError(ValueError):
    pass


def local_file(path, suffix):
    p = Path(path)
    if (not p.is_absolute() or p.drive.startswith("\\") or p.suffix.lower() != suffix
            or p.is_symlink() or p.resolve(strict=True) != p or not p.is_file()
            or p.stat().st_size > 4*1024*1024):
        raise IsolationError("请选择未重定向的本机文件。")
    return p


def private_net(number):
    if type(number) is not int or number not in NETWORKS:
        raise IsolationError("请选择未占用的专用 VMnet（3–19，排除 8）。")
    return ipaddress.IPv4Network(f"172.28.{number}.0/24")


def check_inventory(text, number):
    net = private_net(number)
    known = set()
    lines = text.strip().splitlines()
    for line in lines[2:]:
        parts = line.split()
        if (len(parts) != 6 or not parts[0].isdecimal()
                or not re.fullmatch(r"vmnet(?:0|[1-9]\d*)", parts[1], re.I)):
            raise IsolationError("无法核对 VMware 网络列表。")
        key = parts[1].lower()
        if key in known or key == f"vmnet{number}":
            raise IsolationError("专用 VMnet 已被其他服务配置。")
        known.add(key)
        if parts[4].lower() != "empty":
            other = ipaddress.IPv4Network((parts[4], parts[5]), strict=False)
            if net.overlaps(other):
                raise IsolationError("专用网段与 VMware 已有网段冲突。")
    if len(lines) < 3 or not re.search(r"\b"+str(len(known))+r"\s*$", lines[0]):
        raise IsolationError("VMware 网络清单不完整。")


def check_services(number, nat, dhcp):
    net = private_net(number)
    nat_ids = re.findall(r"(?mi)^[ \t]*device\s*=\s*(\S+)", nat)
    if (len(nat_ids) != 1 or not re.fullmatch("vmnet[0-9]+", nat_ids[0], re.I)
            or re.search(rf"(?i)\bvmnet0*{number}\b", nat + "\n" + dhcp)):
        raise IsolationError("无法排除 NAT 或共享 DHCP 服务。")
    for line in dhcp.splitlines():
        if re.match(r"\s*subnet\b", line, re.I):
            m = re.match(r"\s*subnet\s+(\S+)\s+netmask\s+([0-9.]+)", line, re.I)
            if not m or net.overlaps(ipaddress.IPv4Network(m.groups(), strict=False)):
                raise IsolationError("专用地址池与已有 DHCP 冲突。")


def _service_state(number):
    import winreg as reg
    name = f"vmnet{number}"
    system = r"SYSTEM\CurrentControlSet\Services"
    switch = rf"SOFTWARE\VMware, Inc.\VMnetLib\VMnetConfig\{name}"

    def open_key(key, view=reg.KEY_WOW64_64KEY):
        return reg.OpenKey(reg.HKEY_LOCAL_MACHINE, key, 0, reg.KEY_READ | view)

    for view in (reg.KEY_WOW64_32KEY, reg.KEY_WOW64_64KEY):
        try:
            k = open_key(switch, view)
        except FileNotFoundError:
            continue
        with k:
            dirs, count, _ = reg.QueryInfoKey(k)
            if dirs or any(reg.EnumValue(k, i)[0] != "DisplayName" for i in range(count)):
                raise IsolationError("VMnet 存在宿主适配器或已有的配置。")

    try:
        dhcp_key = open_key(system+rf"\VMnetDHCP\Parameters\VirtualEthernetSegments\{number}")
    except FileNotFoundError:
        pass
    else:
        dhcp_key.Close()
        raise IsolationError("专用 VMnet 仍绑定 VMware DHCP。")

    def bridge_check(k):
        n, m, _ = reg.QueryInfoKey(k)
        for i in range(m):
            prop, value, _ = reg.EnumValue(k, i)
            if str(value).lower() == name or (
                    prop.lower() in ("vnet", "vmnet", "virtualethernetsegment") and str(value) == str(number)):
                raise IsolationError("专用 VMnet 仍绑定桥接。")
        for i in range(n):
            with reg.OpenKey(k, reg.EnumKey(k, i)) as sub:
                bridge_check(sub)

    with open_key(system+r"\VMnetBridge\Parameters") as b:
        bridge_check(b)
    with open_key(system+r"\VMware NAT Service\Parameters") as k:
        root = Path(os.path.expandvars(reg.QueryValueEx(k, "ConfigPath")[0]))
        if not root.is_absolute() or root.drive.startswith("\\"):
            raise IsolationError("VMware NAT 配置位置无法核验。")
    nat = (root/"vmnetnat.conf").read_bytes()
    dhcp = (Path(os.environ["ProgramData"])/"VMware"/"vmnetdhcp.conf").read_bytes()
    check_services(number, nat.decode("latin1"), dhcp.decode("latin1"))


def _host_check(number):
    """Check interfaces (including hidden ones) and conflicting IPv4 links once before attach."""
    net = private_net(number)
    ps = Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0/powershell.exe"
    code = r"""
$ErrorActionPreference='Stop'
@(Get-NetAdapter -IncludeHidden | Where-Object InterfaceDescription -match '(?i)\bVMnetNN\b').Count
Get-NetRoute -AddressFamily IPv4 | Select-Object -ExpandProperty DestinationPrefix -Unique
""".replace("NN", str(number))
    result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", code],
                            timeout=18, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    lines = result.stdout.decode("ascii").strip().splitlines()
    if result.returncode or len(lines) < 2 or lines[0] != "0":
        raise IsolationError("无法排除宿主网卡接入专用 VMnet。")
    for prefix in lines[1:]:
        route = ipaddress.IPv4Network(prefix.strip())
        if route.prefixlen > 1 and net.overlaps(route):
            raise IsolationError("专用网段与宿主路由有重叠。")


@dataclass(frozen=True)
class Binding:
    path: Path
    number: int
    machine: str
    mac: str

    @property
    def device(self):
        return f"vmnet{self.number}"

    @property
    def service(self):
        return str(private_net(self.number)[1])

    @property
    def guest(self):
        return str(private_net(self.number)[100])

    @classmethod
    def inspect(cls, path, number):
        private_net(number)
        path = local_file(path, ".vmx")
        vm = identity.parse_vmx(path.read_bytes(), os.path.normcase(str(path)),
                                f"vmnet{number}", require_custom=True)
        return cls(path, number, vm["vm"], vm["mac"])

    def confirm(self, *, first=False):
        if sys.platform != "win32" or self != Binding.inspect(self.path, self.number):
            raise IsolationError("运行平台或虚拟机绑定已变化。")
        if first:
            _host_check(self.number)
        vm = identity.running_machine(self.device)
        if (vm["vm"], vm["mac"]) != (self.machine, self.mac):
            raise IsolationError("VMware 当前运行的来宾不是所选目标。")
        inventory = subprocess.run([str(identity._vmrun()), "-T", "ws", "listHostNetworks"],
                                   timeout=4, capture_output=True, check=True,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        check_inventory(identity.decode(inventory.stdout), self.number)
        _service_state(self.number)
