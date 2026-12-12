"""Linux host guard for persistent, isolated libvirt bridges on systemd hosts."""
from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
import xml.etree.ElementTree as ET


CONF = Path("/etc/vmgate-host")
UNITS = Path("/etc/systemd/system")
SYS = Path("/sys/class/net")
SAFE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}\Z")
UUID = re.compile(r"[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\Z")
PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
LISTENER_MARK = 0x564D4701
OWNER = re.compile(r'\("(?:[^"\\]|\\.)*",pid=([0-9]+),fd=[0-9]+\)')


def _fixed_tool(name):
    for parent in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        path = Path(parent, name)
        if path.is_file() and os.access(path, os.X_OK):
            info = path.stat()
            if info.st_uid == 0 and not (info.st_mode & 0o022):
                return str(path)
    raise ValueError("缺少系统命令 " + name)


def _exec(name, *args, data=None, check=True):
    result = subprocess.run([_fixed_tool(name), *args], input=data, text=True, encoding="utf-8",
                            errors="replace", capture_output=True, timeout=20,
                            env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL":"C", "HOME":"/root"})
    if check and result.returncode:
        raise ValueError(f"{name} 执行失败：" + result.stderr.strip()[:200])
    return result


def _virsh(*args):
    return _exec("virsh", "--connect", "qemu:///system", *args).stdout


def _isolated(xml):
    doc = ET.fromstring(xml)
    bridge = doc.find("bridge")
    if (doc.tag != "network" or doc.find("forward") is not None or bridge is None
            or doc.find(".//virtualport") is not None or doc.findall("route")
            or any("}" in item.tag for item in doc.iter())):
        return None
    name = bridge.get("name", "")
    uuid = doc.findtext("uuid", "")
    if not SAFE_NAME.fullmatch(name) or not UUID.fullmatch(uuid):
        return None
    ipv4, leases = [], []
    for ip in doc.findall("ip"):
        if ip.get("family", "ipv4") != "ipv4":
            return None
        try:
            address = ipaddress.IPv4Interface(ip.attrib["address"] + "/" + (ip.get("prefix") or ip.attrib["netmask"]))
        except (ValueError, KeyError):
            return None
        if any(address.network.subnet_of(block) for block in PRIVATE):
            ipv4.append(address)
        try:
            for entry in ip.findall("dhcp/range"):
                start, end = (ipaddress.IPv4Address(entry.attrib[k]) for k in ("start", "end"))
                if start > end or start not in address.network or end not in address.network:
                    return None
                leases.append((int(start), int(end)))
            for entry in ip.findall("dhcp/host"):
                reserved = int(ipaddress.IPv4Address(entry.attrib["ip"]))
                leases.append((reserved, reserved))
        except (ValueError, KeyError):
            return None
    if len(ipv4) != 1:
        return None
    return dict(alias=name, ip=str(ipv4[0].ip), prefixLength=ipv4[0].network.prefixlen,
                uuid=uuid.lower(), description="libvirt 隔离网络 · " + doc.findtext("name", name),
                hostOnly=True, platform="KVM/libvirt", device=name, leases=sorted(leases))


def _linux():
    if sys.platform != "linux" or not Path("/run/systemd/system").is_dir():
        raise ValueError("该宿主需要原生 Linux、systemd、libvirt 和 nftables")


def _root():
    _linux()
    if os.geteuid() != 0:
        raise ValueError("宿主审计和加固需要 root；请从受信任的本地安装目录以 root 运行控制台")


def _tap_only(root, bridge):
    path = root / bridge
    if not (path / "bridge").is_dir() or (path / "master").exists() or (path / "device").exists():
        raise ValueError("接口不是独立的 Linux 虚拟网桥")
    attached = list((path / "brif").iterdir())
    if len(attached) > 1:
        raise ValueError("该网桥已接入多台设备。请选择专供这一台来宾的隔离网桥。")
    for entry in attached:
        port = root / entry.name
        if (port / "device").exists() or not (port / "tun_flags").is_file():
            raise ValueError("网桥含物理端口或非 TAP 端口：" + entry.name)
        flags = int((port / "tun_flags").read_text().strip(), 0)
        if flags & 3 != 2:
            raise ValueError("网桥端口不是来宾 TAP：" + entry.name)


def _interfaces():
    _linux()
    active = _virsh("net-list", "--persistent", "--uuid").split()
    result = []
    for ident in active:
        if not UUID.fullmatch(ident):
            raise ValueError("libvirt 网络编号无效")
        live = _isolated(_virsh("net-dumpxml", ident))
        if live is None or live != _isolated(_virsh("net-dumpxml", ident, "--inactive")):
            continue
        try:
            _tap_only(SYS, live["alias"])
        except (ValueError, OSError):
            continue
        result.append(live)
    return result


def _cfg(value):
    alias = value["interfaceAlias"]
    if not isinstance(alias, str) or not SAFE_NAME.fullmatch(alias):
        raise ValueError("Linux 网桥名称无效")
    prefix = int(value["prefixLength"])
    listen = ipaddress.IPv4Interface(str(value["listenIp"]) + "/" + str(prefix))
    guest = ipaddress.IPv4Address(value["guestIp"])
    port = int(value["listenPort"])
    if (not 8 <= prefix <= 30 or not any(listen.network.subnet_of(p) for p in PRIVATE)
            or guest not in listen.network or listen.ip == guest or not 1024 <= port <= 65535
            or {listen.ip, guest} & {listen.network.network_address, listen.network.broadcast_address}):
        raise ValueError("Linux 隔离网段或监听端口无效")
    return dict(interfaceAlias=alias, listenIp=str(listen.ip), guestIp=str(guest), prefixLength=prefix, listenPort=port)


def _port_owners(text, listen, port, pid):
    """ss -H -O -ltnp output. Reject unobservable or shared listeners."""
    family4 = ipaddress.IPv4Address(listen)
    for line in text.splitlines():
        if not line.strip():
            continue
        words = line.split(None, 5)
        if len(words) < 5 or words[0] != "LISTEN":
            raise ValueError("无法确认 Linux TCP 监听记录")
        address, colon, value = words[3].rpartition(":")
        if not colon or value != str(port):
            raise ValueError("Linux 端口监听查询结果异常")
        address = address.removeprefix("[").removesuffix("]").split("%", 1)[0]
        if address != "*":
            local = ipaddress.ip_address(address)
            mapped = local.ipv4_mapped if local.version == 6 else local
            if not local.is_unspecified and mapped != family4 and not (mapped and mapped.is_unspecified):
                continue
        owners = re.fullmatch(r"users:\((.+)\)", words[5].strip()) if len(words) == 6 else None
        if not owners:
            raise ValueError("无法确认网关端口监听者，请检查 root 权限与网络命名空间")
        details = owners[1]
        # Every complete ss owner entry must be understood; reject anonymous,
        # partially redacted, or jointly held sockets as well.
        matched = list(OWNER.finditer(details))
        if (not matched or ",".join(m.group(0) for m in matched) != details
                or any(int(m[1]) != pid for m in matched)):
            raise ValueError("网关端口被其他进程占用或归属无法确认")


def _live(cfg):
    rows = [i for i in _interfaces() if i["alias"] == cfg["interfaceAlias"] and
            i["ip"] == cfg["listenIp"] and i["prefixLength"] == cfg["prefixLength"]]
    if len(rows) != 1:
        raise ValueError("未找到配置匹配的活动 libvirt 隔离网桥；请确认没有 forward、外部端口或第二种虚拟交换方式")
    guest = int(ipaddress.IPv4Address(cfg["guestIp"]))
    if any(start <= guest <= end for start, end in rows[0]["leases"]):
        raise ValueError("来宾静态地址与 libvirt DHCP 地址池或保留地址冲突")
    alias = cfg["interfaceAlias"]
    info = json.loads(_exec("ip", "-j", "-4", "address", "show", "dev", alias).stdout)
    if len(info) != 1 or "UP" not in info[0]["flags"]:
        raise ValueError("隔离网桥链路未启用")
    addrs = [(a["local"], a["prefixlen"]) for a in info[0]["addr_info"] if a["family"] == "inet"]
    if addrs != [(cfg["listenIp"], cfg["prefixLength"])]:
        raise ValueError("Linux 网桥实际 IPv4 地址或前缀不匹配")
    sockets = _exec("ss", "-H", "-O", "-ltnp", "sport", "=", ":" + str(cfg["listenPort"])).stdout
    _port_owners(sockets, cfg["listenIp"], cfg["listenPort"], os.getpid())
    return rows[0]


def _ident(cfg):
    return "vmgate_" + hashlib.sha256(cfg["interfaceAlias"].encode()).hexdigest()[:16]


def _policy(cfg):
    """Re-apply atomically, including when libvirt or nftables has restarted."""
    k = _ident(cfg)
    bridge, host, guest, port = cfg["interfaceAlias"], cfg["listenIp"], cfg["guestIp"], cfg["listenPort"]
    return f'''add table bridge {k}
delete table bridge {k}
table bridge {k} {{
 chain ingress {{
  type filter hook input priority -310; policy accept;
  meta ibrname "{bridge}" ether type arp accept
  meta ibrname "{bridge}" ether type ip ip saddr {guest} ip daddr {host} tcp dport {port} accept
  meta ibrname "{bridge}" drop
 }}
 chain lateral {{
  type filter hook forward priority -310; policy accept;
  meta ibrname "{bridge}" drop
  meta obrname "{bridge}" drop
 }}
}}
add table inet {k}
delete table inet {k}
table inet {k} {{
 chain ingress {{
  type filter hook input priority -310; policy accept;
  iifname "{bridge}" ip saddr {guest} ip daddr {host} tcp dport {port} tcp flags & syn == syn socket mark 0x{LISTENER_MARK:08x} ct mark set 0x{LISTENER_MARK:08x} accept
  iifname "{bridge}" ip saddr {guest} ip daddr {host} tcp dport {port} tcp flags & syn == 0 ct state established ct mark 0x{LISTENER_MARK:08x} accept
  iifname "{bridge}" drop
 }}
 chain routed {{
  type filter hook forward priority -310; policy accept;
  iifname "{bridge}" drop
  oifname "{bridge}" drop
 }}
}}
'''


def _unit(cfg):
    name = _ident(cfg)
    return f'''[Unit]
Description=VMGate isolated bridge {cfg["interfaceAlias"]}
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target libvirtd.service virtqemud.service virtnetworkd.service

[Service]
Type=oneshot
ExecStart={_fixed_tool("nft")} -f {CONF}/{name}.nft
RemainAfterExit=yes

[Install]
WantedBy=sysinit.target
'''


def _location(cfg):
    k = _ident(cfg)
    return CONF / (k + ".json"), CONF / (k + ".nft"), UNITS / (k + ".service")


def _secure(path, directory=False):
    info = path.lstat()
    if info.st_uid != 0 or info.st_mode & 0o022 or (not stat.S_ISDIR(info.st_mode) if directory else not stat.S_ISREG(info.st_mode)):
        raise ValueError("保护文件路径不是受 root 管理的普通文件或目录：" + str(path))


def _atomic(path, value):
    _secure(path.parent, True)
    if path.is_symlink() or path.exists():
        _secure(path)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf8", dir=path.parent, delete=False) as tmp:
        name = tmp.name
        try:
            tmp.write(value)
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            os.unlink(name)
            raise
    try:
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


@contextlib.contextmanager
def _exclusive():
    import fcntl
    CONF.mkdir(mode=0o700, exist_ok=True)
    _secure(CONF, True)
    fd = os.open(CONF / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _signature(cfg):
    """Compare stateless dumps (excluding volatile counters and rule handles)."""
    tables = [_exec("nft", "-s", "-n", "list", "table", f, _ident(cfg)).stdout for f in ("bridge", "inet")]
    return hashlib.sha256("\n".join(tables).encode()).hexdigest()


def _existing(cfg):
    doc, policy, unit = _location(cfg)
    if doc.exists() or doc.is_symlink():
        _secure(doc)
        saved = json.loads(doc.read_text())
        if saved.get("id") != _ident(cfg) or saved.get("bridge") != cfg["interfaceAlias"]:
            raise ValueError("现有防火墙记录不属于选定网桥")
        return saved
    if any(p.exists() or p.is_symlink() for p in (unit, policy)):
        raise ValueError("同名系统文件已存在，已停止以免覆盖其他配置")
    tables = json.loads(_exec("nft", "-j", "list", "tables").stdout)["nftables"]
    if any(x.get("table", {}).get("name") == _ident(cfg) for x in tables):
        raise ValueError("同名 nftables 表已存在，无法确认归属")
    return None


def _verified(cfg, checks):
    _root()
    live = _live(cfg)
    checks.append(dict(id="link", label="libvirt 隔离网络", ok=True, detail=live["description"]))
    doc, policy, unit = _location(cfg)
    for directory in (CONF, UNITS):
        _secure(directory, True)
    for path in (doc, policy, unit):
        _secure(path)
    saved = json.loads(doc.read_text())
    if (saved.get("id") != _ident(cfg) or saved.get("bridge") != cfg["interfaceAlias"] or saved.get("config") != cfg
            or saved.get("uuid") != live["uuid"] or policy.read_text() != _policy(cfg) or unit.read_text() != _unit(cfg)):
        raise ValueError("隔离规则未部署、宿主配置已变或启动文件已被修改")
    if saved.get("signature") != _signature(cfg):
        raise ValueError("实际 nftables 规则与已部署策略不同")
    checks.append(dict(id="filter", label="IPv4、IPv6 及桥接转发", ok=True, detail="只放行来宾到带 VMGate 内核标记的 TCP 套接字"))
    for cmd, state in (("is-enabled", "enabled"), ("is-active", "active")):
        if _exec("systemctl", cmd, unit.name).stdout.strip() != state:
            raise ValueError("开机防护未启用或当前未运行")
    fragment = _exec("systemctl", "show", "-p", "FragmentPath", "--value", unit.name).stdout.strip()
    overrides = _exec("systemctl", "show", "-p", "DropInPaths", "--value", unit.name).stdout.strip()
    if fragment != str(unit) or overrides:
        raise ValueError("systemd 实际加载的防护单元路径错误或存在额外覆盖")
    checks.append(dict(id="boot", label="开机自动加载", ok=True, detail=unit.name))


def _result(fn, *args):
    checks = []
    try:
        values = fn(*args, checks=checks) or {}
        return dict(ok=True, supported=True, checks=checks, **values)
    except (KeyError, TypeError, ValueError, OSError, ET.ParseError, subprocess.SubprocessError) as exc:
        return dict(ok=False, supported=sys.platform == "linux", checks=checks, interfaces=[], message=str(exc)[:400])


def host_inventory():
    def inventory(checks):
        return dict(interfaces=[{k:v for k,v in row.items() if k != "leases"} for row in _interfaces()],
                    message="libvirt 活动的持久隔离网桥")
    return _result(inventory)


def audit_host(config):
    def audit(checks):
        _verified(_cfg(config), checks)
        return dict(message="Linux 宿主隔离已验证")
    return _result(audit)


def harden_host(config):
    def harden(checks):
        _root()
        cfg = _cfg(config)
        with _exclusive():
            live = _live(cfg)
            doc, policy, unit = _location(cfg)
            _existing(cfg)
            rules = _policy(cfg)
            _exec("nft", "--check", "-f", "-", data=rules)
            marker = dict(id=_ident(cfg), bridge=cfg["interfaceAlias"], uuid=live["uuid"], config=cfg)
            _atomic(doc, json.dumps(marker))
            _atomic(policy, rules)
            _atomic(unit, _unit(cfg))
            _exec("nft", "-f", str(policy))
            marker["signature"] = _signature(cfg)
            _atomic(doc, json.dumps(marker))
            _exec("systemctl", "daemon-reload")
            _exec("systemctl", "enable", "--now", unit.name)
            _verified(cfg, checks)
        return dict(message="此网桥已启用专属 nftables 策略和开机保护")
    return _result(harden)


def undo_host(config):
    def undo(checks):
        _root()
        cfg = _cfg(config)
        with _exclusive():
            doc, policy, unit = _location(cfg)
            saved = _existing(cfg)
            if not saved:
                return dict(message="该网桥没有已部署的 VMGate 策略")
            if saved.get("config") != cfg:
                raise ValueError("恢复的地址或网桥不匹配，请选择原部署参数")
            if unit.exists():
                _secure(unit)
                _exec("systemctl", "disable", "--now", unit.name)
            tables = json.loads(_exec("nft", "-j", "list", "tables").stdout)["nftables"]
            families = {x["table"]["family"] for x in tables if x.get("table", {}).get("name") == _ident(cfg)}
            script = "".join(f"delete table {f} {_ident(cfg)}\n" for f in ("bridge", "inet") if f in families)
            if script:
                _exec("nft", "-f", "-", data=script)
            for path in (policy, unit):
                if path.exists():
                    _secure(path)
                    path.unlink()
            _exec("systemctl", "daemon-reload")
            doc.unlink()
        return dict(message="此网桥的专属规则已撤销")
    return _result(undo)
