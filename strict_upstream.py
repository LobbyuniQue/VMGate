"""Negotiate SOCKS5 over the configured first hop."""
import asyncio
import time
import base64
import binascii
import ipaddress


class FixedRelayError(ValueError):
    """Safe for display in the local panel. Never include settings or credentials."""


class FixedRelayAuthError(FixedRelayError):
    """The relay rejected authentication before it received a destination."""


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


def _web_target(address, port):
    target = _public_address(address)
    if type(port) is not int or port not in (80, 443):
        raise FixedRelayError("固定代理只允许连接已经核准的 Web 端口。")
    return bytes((5, 1, 0, 1 if target.version == 4 else 4)) + target.packed + port.to_bytes(2, "big")


async def socks5_authenticate(reader, writer, basic_auth, *, on_greeting=None):
    """Negotiate only the configured method and credentials. No destination yet."""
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
        raise FixedRelayAuthError("固定 SOCKS5 第二跳拒绝所配置的认证方式。")
    if on_greeting is not None:
        on_greeting()
    if credentials:
        writer.write(credentials)
        await writer.drain()
        if await reader.readexactly(2) != b"\x01\x00":
            raise FixedRelayAuthError("固定 SOCKS5 第二跳的用户名或密码未通过验证。")


async def socks5_connect(reader, writer, address, port, basic_auth, *, connect_at=None, on_greeting=None):
    """Validate before sending credentials, including on the heartbeat path."""
    request = _web_target(address, port)
    await socks5_authenticate(reader, writer, basic_auth, on_greeting=on_greeting)
    if connect_at is not None:
        # Authenticate a new stream, but never send CONNECT ahead of the exit check.
        while (remaining := connect_at - time.monotonic()) > 0:
            await asyncio.sleep(remaining)
    await _send_connect(reader, writer, request)


async def socks5_finish(reader, writer, address, port):
    """Consume one authenticated, unused stream with a checked IP-literal request."""
    await _send_connect(reader, writer, _web_target(address, port))


async def _send_connect(reader, writer, request):
    writer.write(request)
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
