"""Local configuration, validation and per-user protection of upstream credentials."""
import base64
import ctypes
import contextlib
from ctypes import wintypes
from copy import deepcopy
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile

import node_import
from claude_rules import normalize_ids, normalize_custom, permanent

LEGACY_CLAUDE_RULES = frozenset(normalize_ids({"claudeEch": True}))
DEFAULT = {
    "interfaceAlias": "VMware Network Adapter VMnet1", "listenIp": "192.168.163.1",
    "listenPort": 18443, "guestIp": "192.168.163.20", "prefixLength": 24, "blockRegions": True,
    "allowedRuleIds": [], "customRules": [], "claudeEch": False, "secondHop": None,
    "upstream": {"scheme": "http", "host": "127.0.0.1", "port": None,
                 "username": "", "password": ""},
}


def local_directory(*, preview=None):
    # Keep preview defaults separate. Explicit --state-dir always wins.
    from host_version import VERSION
    if preview is None:
        preview = "-rc." in VERSION
    if os.name == "nt":
        return Path(os.environ["LOCALAPPDATA"]) / ("VMGate-Preview" if preview else "VMGate")
    return Path(os.getenv("XDG_STATE_HOME", Path.home() / ".local/state")) / ("vmgate-preview" if preview else "vmgate")


@contextlib.contextmanager
def instance_lock(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    file = (directory/"instance.lock").open("a+b")
    if file.tell() == 0:
        file.write(b"0")
        file.flush()
    try:
        file.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        file.close()
        yield False
        return
    try:
        yield True
    finally:
        file.close()


def atomic_write(path, data):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("wb", dir=path.parent, delete=False) as tmp:
        name = tmp.name
        try:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            tmp.close()
            os.unlink(name)
            raise
    try:
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def protect(text, decrypt=False):
    if not text:
        return ""
    if os.name != "nt":
        binary = Path("/usr/bin/systemd-creds")
        if not binary.is_file():
            raise ValueError("带口令的 Linux 上游需要 systemd-creds 250 或更高版本。")
        args = [str(binary), "--name=vmgate-proxy"]
        args.extend(["decrypt", "-", "-"] if decrypt else ["--with-key=host", "encrypt", "-", "-"])
        try:
            completed = subprocess.run(args, input=text.encode(), capture_output=True, check=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            raise ValueError("systemd-creds 无法使用此宿主的密钥保护代理口令。") from None
        return completed.stdout.decode()
    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]
    raw = base64.b64decode(text, validate=True) if decrypt else text.encode()
    buf = ctypes.create_string_buffer(raw)
    src, dst = Blob(len(raw), ctypes.addressof(buf)), Blob()
    fn = ctypes.windll.crypt32.CryptUnprotectData if decrypt else ctypes.windll.crypt32.CryptProtectData
    fn.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    if not fn(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(dst)):
        raise ValueError("Windows 无法读取或保存此用户的代理口令。")
    try:
        result = ctypes.string_at(dst.data, dst.size)
        return result.decode() if decrypt else base64.b64encode(result).decode()
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(dst.data))


def port(value):
    if type(value) not in (int, str) or not str(value).isascii() or not str(value).isdigit():
        raise ValueError("端口应为 1 至 65535 的整数。")
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError("端口应为 1 至 65535 的整数。")
    return number


def string(value, name, limit=255):
    if not isinstance(value, str) or len(value) > limit or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError(f"{name}含有无效字符或过长。")
    return value


def guest_link_ip(value):
    addr = ipaddress.IPv4Address(value)
    if not any(addr in net for net in PRIVATE_NETS):
        raise ValueError("来宾和宿主接口必须使用隔离网段的私有 IPv4 地址。")
    return str(addr)


PRIVATE_NETS = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def selected_rule_ids(value, previous):
    if "claudeEch" in value and type(value["claudeEch"]) is not bool:
        raise ValueError("Claude Desktop 握手兼容设置必须为布尔值。")
    if previous and "allowedRuleIds" not in value:
        if "allowedRuleIds" in previous:
            retained = normalize_ids(previous)
            if "claudeEch" in value and value["claudeEch"] != LEGACY_CLAUDE_RULES.issubset(retained):
                raise ValueError("请刷新控制台，在域名放行表中更改规则后保存。")
            return retained
        if "claudeEch" not in value:
            return normalize_ids(previous)
    return normalize_ids(value)


def _external(value, previous, second_hop, proxy_listener, listen, lport):
    up = value["upstream"]
    scheme = up.get("scheme")
    if scheme not in (("http", "https", "http-basic", "socks5") if second_hop else ("http", "https")):
        raise ValueError("请选择 HTTP 或 HTTPS CONNECT 上游。")
    host = string(up.get("host"), "上游主机").strip().lower()
    try:
        ipaddress.ip_address(host)
        if "%" in host:
            raise ValueError("不支持带区域标记的上游地址。")
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", host):
            raise ValueError("上游主机请填写 IP 或 DNS 主机名。") from None
    # An explicit null is a not-yet-configured first hop, e.g. after a rules-only save.
    # Never substitute a client-specific port, even for a loopback endpoint.
    unset = not second_hop and "port" in up and up["port"] is None
    upstream = {"scheme": scheme, "host": host, "port": None if unset else port(up.get("port")),
                "username": string(up.get("username", ""), "上游用户名")}
    old_up = (previous or {}).get("upstream")
    if (second_hop and old_up and up.get("usernameSet") is True and not upstream["username"]
            and not up.get("clearPassword") and all(old_up[k] == upstream[k] for k in ("scheme", "host", "port"))):
        upstream["username"] = old_up["username"]
    if ":" in upstream["username"]:
        raise ValueError("上游用户名不能包含冒号。")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address and (address.is_unspecified or address.is_multicast):
        raise ValueError("上游主机必须是可连接的单播地址。")
    if proxy_listener and upstream["port"] == lport and (host in (listen,"localhost") or (address and address.is_loopback)):
        raise ValueError("上游指向网关自身，会形成循环。")
    pw = string(up.get("password", ""), "上游口令", 1024)
    if previous and not pw and not up.get("clearPassword") and not value.get("clearPassword"):
        old = previous["upstream"]
        if all(old[k] == v for k, v in upstream.items()):
            pw = old["password"]
    if scheme == "http-basic" and (not pw or not upstream["username"]):
        raise ValueError("HTTP 第二跳账号登录需要用户名和密码。更换代理或账号后请重新输入凭据。")
    if pw and not upstream["username"]:
        raise ValueError("保存代理口令时需要填写用户名。")
    if scheme == "socks5" and (pw or upstream["username"]):
        if not (1 <= len(upstream["username"].encode()) <= 255 and 1 <= len(pw.encode()) <= 255):
            raise ValueError("SOCKS5 用户名和口令须同时填写，各为 1 至 255 字节。")
    upstream["password"] = pw
    return upstream


def validate(value, previous=None, *, second_hop=False, proxy_listener=True):
    if not isinstance(value, dict) or not isinstance(value.get("upstream"), dict):
        raise ValueError("提交的配置不完整。")
    alias = string(value.get("interfaceAlias"), "网卡名", 160).strip()
    if not alias or any(c in alias for c in "*?[]"):
        raise ValueError("请选择单一宿主网卡。")
    listen, guest = (guest_link_ip(value.get(k)) for k in ("listenIp", "guestIp"))
    if listen == guest:
        raise ValueError("宿主与来宾需要使用两个不同的地址。")
    lport = port(value.get("listenPort"))
    if lport < 1024:
        raise ValueError("网关监听端口应在 1024 至 65535 之间。")
    if type(value.get("blockRegions")) is not bool:
        raise ValueError("请选择地区封锁状态。")
    allowed_rule_ids = selected_rule_ids(value, previous)
    custom = normalize_custom(value.get("customRules", (previous or {}).get("customRules", [])))
    up = value["upstream"]
    if not second_hop and up.get("scheme") == "mihomo":
        upstream = node_import.upstream(up, (previous or {}).get("upstream"))
        if not value["blockRegions"] or not value.get("secondHop"):
            raise ValueError("独立内核需要开启地区封锁，并填写固定境外第二跳。")
    else:
        upstream = _external(value, previous, second_hop, proxy_listener, listen, lport)
    prefix = value.get("prefixLength", (previous or DEFAULT)["prefixLength"])
    if type(prefix) is not int or not 8 <= prefix <= 30:
        raise ValueError("隔离子网前缀无效。")
    network = ipaddress.ip_network(f"{listen}/{prefix}", strict=False)
    if not any(network.subnet_of(n) for n in PRIVATE_NETS) or any(
        ipaddress.ip_address(a) not in network or ipaddress.ip_address(a) in (network.broadcast_address, network.network_address)
        for a in (listen, guest)
    ):
        raise ValueError("来宾与宿主必须位于同一隔离子网，且使用有效主机地址。")
    second = value.get("secondHop")
    if second is not None:
        if not isinstance(second, dict):
            raise ValueError("第二跳格式错误。")
        addr = ipaddress.ip_address(second.get("host"))
        if not addr.is_global or addr.is_multicast or "%" in str(addr):
            raise ValueError("第二跳需要公网 IP。")
        old = (previous or {}).get("secondHop")
        second_cfg = validate({**value, "secondHop": None, "upstream": second, "prefixLength": prefix},
                              {"upstream": old, "prefixLength": prefix} if old else None,
                              second_hop=True, proxy_listener=proxy_listener)
        second = second_cfg["upstream"]
        if second["host"] == upstream["host"] and second["port"] == upstream["port"]:
            raise ValueError("两跳不能指向同一代理端口。")
    return dict(interfaceAlias=alias, listenIp=listen, listenPort=lport, guestIp=guest, prefixLength=prefix,
                blockRegions=value["blockRegions"], allowedRuleIds=allowed_rule_ids, customRules=custom,
                claudeEch=LEGACY_CLAUDE_RULES.issubset(allowed_rule_ids), upstream=upstream, secondHop=second)


def display(config):
    result = deepcopy(config)
    if result["upstream"]["scheme"] == "mihomo":
        hop = result["upstream"]
        hop["nodeType"] = hop.pop("node")["type"]
    for part in ("upstream", "secondHop"):
        if result.get(part):
            result[part]["passwordSet"] = bool(result[part].pop("password", ""))
    if result.get("secondHop"):
        result["secondHop"]["usernameSet"] = bool(result["secondHop"].pop("username", ""))
    return result


def load(path, *, with_history=False, require_existing=False):
    try:
        contents = path.read_text("utf-8")
    except FileNotFoundError:
        if require_existing:
            raise ValueError("档案配置丢失，请先恢复原文件。") from None
        result = deepcopy(DEFAULT), secrets.token_urlsafe(24)
        return (*result, []) if with_history else result
    doc = json.loads(contents)
    raw = doc["config"]
    if raw["upstream"].get("scheme") == "mihomo":
        hop = raw["upstream"]
        if set(hop) != {"scheme", "encryptedNode"}:
            raise ValueError("内核档案不完整，请恢复原配置。")
        hop["node"] = node_import.parse(protect(hop.pop("encryptedNode"), True))
    for part in ("upstream", "secondHop"):
        if raw.get(part):
            raw[part]["password"] = protect(raw[part].pop("encryptedPassword", ""), True)
            if "encryptedUsername" in raw[part]:
                raw[part]["username"] = protect(raw[part].pop("encryptedUsername"), True)
    pairing = doc["pairingId"]
    if not re.fullmatch(r"[a-zA-Z0-9_-]{20,90}", pairing):
        raise ValueError("部署编号无效。")
    clean = validate(raw)
    clean["customRules"] = permanent(clean["customRules"])
    result = clean, pairing
    return (*result, doc.get("ruleHistory", [])) if with_history else result


def save(path, config, pairing, *, rule_history=()):
    raw = deepcopy(config)
    if "customRules" in raw:
        raw["customRules"] = permanent(raw["customRules"])
    for part in ("upstream", "secondHop"):
        if raw.get(part):
            if part == "upstream" and raw[part]["scheme"] == "mihomo":
                node = node_import.upstream(raw[part])["node"]
                raw[part] = {"scheme": "mihomo", "encryptedNode": protect(json.dumps(node))}
                continue
            raw[part]["encryptedPassword"] = protect(raw[part].pop("password"))
            if part == "secondHop":
                raw[part]["encryptedUsername"] = protect(raw[part].pop("username"))
    document = dict(config=raw, pairingId=pairing)
    if rule_history:
        document["ruleHistory"] = [dict(item, customRules=permanent(item["customRules"]))
                                   for item in rule_history]
    atomic_write(path, json.dumps(document, ensure_ascii=False).encode())
