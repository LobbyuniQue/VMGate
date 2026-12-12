"""Import an explicitly configured fixed relay and use SOCKS5 over the first hop."""
import base64
import binascii
import ipaddress
import json
import os
from pathlib import Path
import stat


class FixedRelayError(ValueError):
    """Safe for display in the local panel. Never include settings or credentials."""


def _public_address(value):
    try:
        address = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        raise FixedRelayError("固定代理需要公网 IP 地址。") from None
    if (not isinstance(value, str) or "%" in value or not address.is_global
            or address.is_multicast or address.is_reserved
            or (address.version == 6 and (address.ipv4_mapped or address.sixtofour or address.teredo))):
        raise FixedRelayError("固定代理需要独立的公网单播 IP。")
    return address


def _socks_credentials(user, password):
    if not user and not password:
        return b""
    if not (1 <= len(user) <= 255 and 1 <= len(password) <= 255):
        raise FixedRelayError("SOCKS5 用户名和密码的长度必须各为 1 至 255 字节。")
    return b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password


def _read_sakuracat_hop(path):
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise FixedRelayError("SakuraCat 偏好文件不在预期的本地位置。")
        with path.open("rb") as stream:
            raw = stream.read(8 * 1024 * 1024 + 1)
        if len(raw) > 8 * 1024 * 1024:
            raise FixedRelayError("SakuraCat 偏好文件超出读取上限。")
        doc = json.loads(raw.decode("utf-8-sig"))
        items = doc.get("flutter.custom_chain_proxies")
        if isinstance(items, str):
            items = json.loads(items)
        if not isinstance(items, list):
            raise FixedRelayError("SakuraCat 中尚未配置固定链式代理。")
        enabled = [r for r in items if isinstance(r, dict) and r.get("enabled") is True]
        if len(enabled) != 1:
            raise FixedRelayError("请手动填写固定第二跳，或在 SakuraCat 中只启用一条链式代理后导入。")
        row = enabled[0]
        scheme = {"socks":"socks5","socks5":"socks5","http":"http","https":"https"}.get(row.get("type"))
        if not scheme:
            raise FixedRelayError("该固定第二跳的协议不受支持。")
        address = _public_address(row.get("server"))
        port = row.get("port")
        if type(port) is not int or not 1 <= port <= 65535:
            raise FixedRelayError("固定第二跳端口无效。")
        user, password = row.get("username", ""), row.get("password", "")
        if (not isinstance(user, str) or not isinstance(password, str) or ":" in user
                or len(user) > 255 or len(password) > 1024 or (password and not user)
                or any(ord(c) < 32 or ord(c) == 127 for c in user + password)):
            raise FixedRelayError("固定第二跳凭据格式无效。")
        if scheme == "socks5":
            _socks_credentials(user.encode(), password.encode())
        return dict(scheme=scheme, host=str(address), port=port, username=user, password=password)
    except FixedRelayError:
        raise
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        raise FixedRelayError("无法读取本机 SakuraCat 的自配链式代理。") from None


def load_sakuracat_hop():
    """Server-side only. Call on explicit import; keep returned secrets out of API responses."""
    if os.name != "nt" or not os.environ.get("APPDATA"):
        raise FixedRelayError("从 SakuraCat 导入仅支持当前 Windows 用户的本机配置。")
    return _read_sakuracat_hop(Path(os.environ["APPDATA"]) / "SakuraCat/SakuraCat/shared_preferences.json")


async def socks5_connect(reader, writer, address, port, basic_auth):
    """Open one IP-pinned web connection over the existing stream. Never opens a socket."""
    target = _public_address(address)
    if type(port) is not int or port not in (80, 443):
        raise FixedRelayError("固定代理只允许连接已经核准的 Web 端口。")
    credentials = b""
    if basic_auth:
        try:
            user, sep, password = base64.b64decode(basic_auth, validate=True).partition(b":")
        except (binascii.Error, TypeError, ValueError):
            raise FixedRelayError("固定代理认证配置无效。") from None
        if not sep:
            raise FixedRelayError("固定代理认证配置无效。")
        credentials = _socks_credentials(user, password)
        if not credentials:
            raise FixedRelayError("固定代理认证配置无效。")
    method = 2 if credentials else 0
    writer.write(bytes((5, 1, method)))
    await writer.drain()
    if await reader.readexactly(2) != bytes((5, method)):
        raise FixedRelayError("固定 SOCKS5 第二跳拒绝所配置的认证方式。")
    if credentials:
        writer.write(credentials)
        await writer.drain()
        if await reader.readexactly(2) != b"\x01\x00":
            raise FixedRelayError("固定 SOCKS5 第二跳的用户名或密码未通过验证。")
    writer.write(bytes((5, 1, 0, 1 if target.version == 4 else 4)) + target.packed + port.to_bytes(2, "big"))
    await writer.drain()
    version, reply, reserved, family = await reader.readexactly(4)
    if (version, reply, reserved) != (5, 0, 0):
        raise FixedRelayError("固定 SOCKS5 第二跳未能连接目标，已阻断。")
    size = {1:4, 4:16}.get(family)
    if family == 3:
        size = (await reader.readexactly(1))[0]
    if not size:
        raise FixedRelayError("固定 SOCKS5 第二跳返回了无效地址。")
    await reader.readexactly(size + 2)
