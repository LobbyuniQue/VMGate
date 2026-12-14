"""Local host checks and offline, credential-free guest deployment packages."""
from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import zipfile


HERE = Path(__file__).resolve().parent
LABELS = {
    "adapter":"隔离网卡与地址", "ics":"Windows Internet 连接共享", "bridge":"桥接绑定",
    "nat":"Windows NAT 重叠网段", "hns":"Hyper-V 托管网络", "firewall":"防火墙配置文件",
    "forwarding":"IPv4 / IPv6 转发", "ruleTCP":"其他 TCP 入口阻断", "ruleDNS":"来宾专用 DNS 入口",
    "ruleUDP":"UDP 入口阻断", "ruleGateway":"指定网关端口放行", "ready":"维护锁已解除",
    "staticLease":"来宾固定 IP 与 DHCP",
    "listener":"网关端口归属",
}
MESSAGES = {
    "Host isolation verified":"宿主隔离检查通过",
    "Host isolation incomplete":"宿主隔离检查未通过，请查看未通过项",
    "Fix the failed Host-only, sharing or firewall checks before applying":"请先修正隔离网卡、系统共享或防火墙配置，再应用宿主保护",
    "Guest firewall removal verified in both policy stores.":"已确认本来宾的专属规则均已撤销。网卡转发设置保持不变。",
    "Guest firewall removal could not be verified in both policy stores.":"未能确认活动和持久策略中的规则均已撤销，请保持网关锁定并复核原配置。",
    "Select the original Host-only adapter before restoring":"请先选中原来的仅主机网卡并核对地址和前缀长度。",
    "Firewall rule ownership could not be confirmed.":"规则归属无法确认，已停止修改。请在锁网后核对原部署记录。",
    "Firewall rule scope does not match the selected deployment.":"现有规则与当前配置不符，已停止撤销。请核对原网卡、地址和端口。",
    "Selected adapter identity changed before maintenance.":"维护前网卡标识已变，未改动规则。请刷新网卡并复核原部署。",
    "The selected address must belong to exactly one verified host virtual adapter":"地址必须唯一对应一张已识别的宿主虚拟网卡",
}


def _guest(config):
    host = ipaddress.IPv4Address(config["listenIp"])
    guest = ipaddress.IPv4Address(config["guestIp"])
    private = [ipaddress.ip_network(c) for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    prefix = int(config.get("prefixLength", 24))
    if not 8 <= prefix <= 30:
        raise ValueError("仅主机网段前缀长度必须在 8 至 30 之间")
    network = ipaddress.ip_network(f"{host}/{prefix}", strict=False)
    if not any(network.subnet_of(n) for n in private) or guest not in network or guest == host:
        raise ValueError("来宾和宿主应使用同一私有隔离网段中的不同地址")
    if {guest, host} & {network.network_address, network.broadcast_address}:
        raise ValueError("不能使用网络地址或广播地址")
    port = int(config["listenPort"])
    if not 1 <= port <= 65535:
        raise ValueError("网关端口无效")
    return dict(gateway=str(host), guest=str(guest), port=port, prefix=prefix, network=str(network))


def _lease_detail(item, guest):
    reason = item.get("reason")
    ranges = item.get("ranges", "")
    if reason == "disabled":
        return f"该网段已关闭 VMware DHCP，来宾固定地址为 {guest}。"
    if reason == "outsidePool":
        return f"{guest} 在 DHCP 动态池（{ranges}）外，且未被预留。"
    if reason == "inPool":
        return f"{guest} 位于 DHCP 动态池（{ranges}）内，请改用池外且未被预留的地址。"
    if reason == "reserved":
        return f"{guest} 已有 DHCP 预留，请在动态池（{ranges}）外另选未被预留的地址。"
    if reason == "inPoolAndReserved":
        return f"{guest} 位于 DHCP 动态池（{ranges}）内，且已有预留，请改用池外且未被预留的地址。"
    return {
        "settings": "无法读取 VMware DHCP 启用状态，请检查该虚拟网卡的 DHCP 设置和读取权限。",
        "file": "无法读取 VMware DHCP 配置文件 vmnetdhcp.conf，请检查文件是否存在及读取权限。",
        "subnet": "无法确认 VMware DHCP 子网，请核对虚拟网卡的网段和子网掩码。",
        "ranges": "无法确认 VMware DHCP 动态池，请检查地址范围是否完整且位于该子网内。",
        "reservations": "无法确认 VMware DHCP 预留地址，请检查配置中的 fixed-address 记录。",
    }.get(item.get("stage"), "无法核实 VMware DHCP 配置，请检查后重试。")


def _call(mode, config=None, *, web_guest=False):
    if web_guest and os.name != "nt":
        raise ValueError("G7 需要 Windows 宿主机")
    if sys.platform.startswith("linux"):
        from . import linux_host
        if mode == "Inventory":
            return linux_host.host_inventory()
        methods = {"Audit": linux_host.audit_host, "Harden": linux_host.harden_host, "Undo": linux_host.undo_host}
        return methods[mode](config)
    if os.name != "nt":
        return {"ok": False, "supported": False, "checks": [], "interfaces": [],
                "message": "自动宿主审计需要 Windows 和已识别的隔离虚拟网卡"}
    args = {}
    if config is not None:
        args = _guest(config)
        alias = config.get("interfaceAlias", "")
        if not isinstance(alias, str) or not alias.strip() or len(alias) > 160 or any(ord(c)<32 or c in "*?[]" for c in alias):
            raise ValueError("需要选择宿主隔离网卡")
        args["alias"] = alias
        if mode in ("Harden", "Undo") and config.get("expectedAdapterGuid"):
            args["expectedAdapterGuid"] = config["expectedAdapterGuid"]
        args["id"] = hashlib.sha256(f"{alias.lower()}|{args['guest']}".encode()).hexdigest()[:18]
        if web_guest:
            args["webGuest"] = True
            args["expectedAdapterGuid"] = config["expectedAdapterGuid"]
        args["ownerPid"] = os.getpid()
        args["program"] = str(Path(sys.executable).resolve())
    ps = Path(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    env = dict(os.environ, VMGATE_LOCAL_REQUEST=json.dumps(args, ensure_ascii=True))
    try:
        p = subprocess.run([str(ps), "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned",
                            "-File", str(HERE/"host.ps1"), "-Mode", mode],
                           capture_output=True, timeout=105, env=env, creationflags=subprocess.CREATE_NO_WINDOW)
        if p.returncode:
            raise ValueError("宿主检查程序退出，请确认 PowerShell 能读取部署目录")
        data = json.loads(p.stdout.decode("utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("宿主检查没有返回有效结果")
        message = data.get("message", "")
        for item in data.get("checks", []):
            item["label"] = LABELS.get(item.get("id"), item.get("label", ""))
            if web_guest and item.get("id") == "ruleUDP":
                item["label"] = "非 DNS 的 UDP 入口阻断"
            if (item.get("id") in ("ruleGateway", "ruleDNS") and not item.get("ok")
                    and item.get("reason") == "programMismatch"):
                item["detail"] = ("防火墙规则绑定的程序与当前安装位置不符。请断开虚拟网线，"
                                  "退出旧版，从当前版本重新配置宿主隔离并检查。")
                if message == "Host isolation incomplete":
                    message = item["detail"]
            if item.get("id") == "staticLease" and item.get("reason"):
                item["detail"] = _lease_detail(item, args["guest"])
                if not item.get("ok") and message in (
                        "Host isolation incomplete", "Fix the failed Host-only, sharing or firewall checks before applying"):
                    message = item["detail"]
        data["message"] = MESSAGES.get(message, message)
        return data
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "supported": True, "checks": [], "interfaces": [], "message": str(exc)}


def host_inventory():
    return _call("Inventory")


def audit_host(config):
    return _call("Audit", config)


def harden_host(config):
    return _call("Harden", config)


def undo_host(config):
    return _call("Undo", config)


def _windows_test(settings):
    # Interpolate only the normalized IPv4 address and integer port from _guest.
    # Override NO_PROXY so the diagnostic never falls back to a direct request.
    proxy = f"http://{settings['gateway']}:{settings['port']}"
    lines = [
        "@echo off", "setlocal", "title VMGate - HTTPS check",
        f"echo Testing https://example.com/ through {proxy}",
        "echo The first certificate check can take up to 45 seconds.",
        r'"%SystemRoot%\System32\curl.exe" -q -sSI -o NUL --connect-timeout 30 --max-time 45 '
        f'--proxy {proxy} --noproxy invalid.invalid '
        r'-w "Proxy CONNECT %%{http_connect}   HTTPS %%{http_code}   Time %%{time_total}s\n" https://example.com/',
        'set "result=%errorlevel%"',
        "echo Curl exit code %result%. Expected CONNECT 200 and HTTPS 200.",
        "echo If CONNECT is 000, check the host lock, the adapter and the gateway address.",
        "echo If CONNECT is 200 but HTTPS fails, check the guest clock and host log.",
        "echo If only Edge fails, open edge://policy and click Reload Policies.",
        "pause", "exit /b %result%", "",
    ]
    return "\r\n".join(lines).encode("ascii")


def check_kit(config, challenge, online):
    if not re.fullmatch("[a-f0-9]{32}", challenge):
        raise ValueError("请重新运行体检。")
    spec = dict(**_guest(config), schema=1, challenge=challenge, online=bool(online),
                regional=config["blockRegions"])
    # Reuse only the installer's read-only filter and adapter checks.
    src = (HERE/"guest-windows.ps1").read_text("utf-8-sig")
    block = src[src.index("function OtherIPv4Ranges {"):src.index("function Verify($s,")]
    if not block or re.search(r"(?i)\b(?:set|new|remove|enable|disable|reset|add|clear|start|stop)-", block):
        raise ValueError("只读体检脚本校验失败。")
    template = (HERE/"guest-check.ps1").read_text("utf-8-sig")
    if template.count("# VMGATE_SHARED_READONLY_CHECKS") != 1:
        raise ValueError("来宾检查模板无效。")
    script = template.replace("# VMGATE_SHARED_READONLY_CHECKS", block)
    launch = ('@echo off\r\nsetlocal\r\ntitle VMGate - Read-only guest check\r\n'
              '"%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoLogo '
              '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "%~dp0guest-check.ps1"\r\n'
              'set "rc=%errorlevel%"\r\npause\r\nexit /b %rc%\r\n')
    result = io.BytesIO()
    with zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("check.json", json.dumps(spec).encode())
        archive.writestr("Windows-Check.cmd", launch.encode("ascii"))
        archive.writestr("guest-check.ps1", script.encode("utf-8-sig"))
    return result.getvalue()


# Append one entry for every published installer, regardless of the host's
# channel or label. RC names track their stable base, so guest upgrades
# always compare build numbers. G1 was the one-time RC4 migration kit.
GUEST_RELEASES = ("rc4-migration", "v1.2-rc.5", "v1.3", "v1.3.1", "v1.3-rc.1", "v1.3-rc.2")
GUEST_BUILD = len(GUEST_RELEASES)
REMOVAL_ZIP = f"VMGate-Guest-Remove-G{GUEST_BUILD}.zip"


def _kit_spec(config, removal):
    pairing = config.get("pairingId", "")
    if not isinstance(pairing, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", pairing):
        raise ValueError("需要控制台生成的来宾部署编号")
    return dict(**_guest(config), pairingId=pairing, guestBuild=GUEST_BUILD,
                guestFormat=2, removalOnly=removal)


def _installers(removal):
    windows = (HERE / "guest-windows.ps1").read_text("utf-8-sig")
    linux = (HERE / "linux-setup.sh").read_text("utf-8-sig")
    # Both interpreters pin the revision in executable code. The JSON is
    # descriptive only and must agree. Refuse incomplete or mixed installs.
    for text, marker in ((windows, f"$guestBuild={GUEST_BUILD}\n"),
                         (linux, f"GUEST_BUILD = {GUEST_BUILD}\n"),
                         (windows, "$removalOnly=$false\n"), (linux, "REMOVAL_ONLY = False\n")):
        if text.count(marker) != 1:
            raise ValueError("来宾脚本版本不一致，未生成部署包。")
    if removal:
        windows = windows.replace("$removalOnly=$false", "$removalOnly=$true")
        windows = windows[:windows.index("$installed='New installation'")]
        linux = linux.replace("REMOVAL_ONLY = False", "REMOVAL_ONLY = True")
    else:
        windows = (windows[:windows.index("function Assert-RemovalTarget")] +
                   windows[windows.index("$mutex=[Threading.Mutex]"):])
        windows = (windows[:windows.index("if($removalOnly){\n try{")] +
                   windows[windows.index("$installed='New installation'"):])
    return windows.encode("utf-8-sig"), linux.encode("utf-8")


def _bundle(config, removal):
    spec = _kit_spec(config, removal)
    ps, sh = _installers(removal)
    cmd = (HERE/"Windows-Setup.cmd").read_text("ascii").replace("\n", "\r\n")
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("gateway.json", json.dumps(spec, indent=2) + "\n")
        if removal:
            z.writestr("Windows-Remove.cmd", cmd.replace("guest-windows.ps1", "guest-remove.ps1"))
            z.writestr("guest-remove.ps1", ps)
            z.writestr("linux-remove.sh", sh)
            z.writestr("README.txt", (
                f"VMGate Guest G{GUEST_BUILD} removal only\r\n"
                "Lock the host. Disconnect the virtual cable and disable Connect at power on.\r\n"
                "Run Windows-Remove.cmd or sudo sh linux-remove.sh undo. Restoring the original\r\n"
                "firewall overwrites later local changes. Keep the cable disconnected until the\r\n"
                "replacement version confirms its offline lock. Delete old receipts separately.\r\n\r\n"
                "请先锁定宿主网关，断开虚拟网线并取消启动时连接。保持来宾网卡启用。\r\n"
                "Windows 运行 Windows-Remove.cmd，Linux 运行 sudo sh linux-remove.sh undo。\r\n"
                "卸载将恢复原有网络权限，覆盖后加的 Windows 防火墙规则。请勿复用旧回执。\r\n"
                "更换版本期间全程保持断线，目标版本离线锁定成功后才能接回仅主机网卡。\r\n"
            ).encode("utf-8-sig"))
        else:
            z.writestr("Windows-Setup.cmd", cmd)
            z.writestr("Windows-Test.cmd", _windows_test(spec))
            z.writestr("guest-windows.ps1", ps)
            z.writestr("linux-setup.sh", sh)
            z.writestr("README.txt", (HERE/"README.txt").read_bytes())
            # Preserve an exact, separately extracted uninstaller even after
            # the host rotates its pairing or the operator switches profiles.
            z.writestr(REMOVAL_ZIP, _bundle(config, True))
    return bundle.getvalue()


def build_kit(config):
    return _bundle(config, False)


def removal_kit(config):
    return _bundle(config, True)
