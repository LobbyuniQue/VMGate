import asyncio
import base64
import ipaddress
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from strict_upstream import FixedRelayError, socks5_connect


class Received:
    def __init__(self, data):
        self.data = bytearray(data)

    async def readexactly(self, size):
        if len(self.data) < size:
            raise asyncio.IncompleteReadError(bytes(self.data), size)
        result = bytes(self.data[:size])
        del self.data[:size]
        return result


class Sent:
    def __init__(self): self.parts = []
    def write(self, piece): self.parts.append(piece)
    async def drain(self): pass


class FixedTransportTests(unittest.IsolatedAsyncioTestCase):
    async def test_authentication_then_pinned_ipv4_and_ipv6(self):
        for host, atyp in [("8.8.8.8", 1), ("2606:4700:4700::1111", 4)]:
            reader = Received(b"\x05\x02\x01\x00\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00payload")
            writer = Sent()
            await socks5_connect(reader, writer, host, 443, base64.b64encode(b"name:pass"))
            self.assertEqual(writer.parts, [
                b"\x05\x01\x02", b"\x01\x04name\x04pass",
                bytes([5, 1, 0, atyp])+ipaddress.ip_address(host).packed+b"\x01\xbb"])
            self.assertEqual(reader.data, b"payload")

    async def test_refuse_downgrade_before_disclosing_credentials_or_target(self):
        for reply in (b"\x05\x00", b"\x05\xff", b"\x04\x02"):
            writer = Sent()
            with self.assertRaises(FixedRelayError):
                await socks5_connect(Received(reply), writer, "8.8.8.8", 443, base64.b64encode(b"user:secret"))
            self.assertEqual(writer.parts, [b"\x05\x01\x02"])

    async def test_auth_failure_never_writes_target_and_connection_failure_rejected(self):
        auth_fail = Sent()
        with self.assertRaises(FixedRelayError):
            await socks5_connect(Received(b"\x05\x02\x01\x01"), auth_fail,
                                 "8.8.8.8", 443, base64.b64encode(b"user:secret"))
        self.assertEqual(len(auth_fail.parts),2)
        for response in (b"\x05\x05\x00\x01", b"\x05\x00\x01\x01", b"\x05\x00\x00\x08"):
            with self.assertRaises(FixedRelayError):
                await socks5_connect(Received(b"\x05\x00"+response), Sent(), "8.8.8.8", 80, b"")

    async def test_no_dns_or_private_destination_and_no_out_of_band_socket(self):
        sent = Sent()
        with patch("asyncio.open_connection", side_effect=AssertionError("unexpected new connection")):
            for host, p in [("1.1.1.1", 22),("localhost", 443),("127.0.0.1",443),("::ffff:127.0.0.1",443)]:
                with self.assertRaises(FixedRelayError):
                    await socks5_connect(Received(b""),sent,host,p,b"")
        self.assertFalse(sent.parts)
