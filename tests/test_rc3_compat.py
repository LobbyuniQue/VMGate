"""Regression cases from the RC2 provider and nested handshake trials, no network."""
import asyncio
import base64
from dataclasses import replace
import gzip
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import mihomo
import node_service
import subscriptions as sub
from test_mihomo import NODE, US
from test_strict_core import output_stream, strict_session
from test_subscriptions import URL, strict

PROFILE = b"proxies:\n  - {name: Test, type: trojan, server: tls.example.org, port: 444, password: '001'}\n"


class Provider(unittest.IsolatedAsyncioTestCase):
    async def download(self, body, *, content=b"text/html", extra=b"", status=b"200 OK", addresses=None):
        session = core.Session(core.Config.read(strict()))
        self.addCleanup(session.cancel)
        session.countries, session.exit_marker = US, b"approved"
        head = (b"HTTP/1.1 " + status + b"\r\nContent-Type: " + content +
                b"\r\nContent-Length: " + str(len(body)).encode() + extra + b"\r\n\r\n")
        tls = AsyncMock()
        tls.until.return_value = head
        tls.body.return_value = body
        with (patch.object(core, "_resolve", return_value=addresses or ["9.9.9.9"]),
              patch.object(core, "_tunnel", return_value=(object(), Mock())) as tunnel,
              patch.object(core, "InnerTLS", return_value=tls)):
            try:
                return await sub.fetch(session, URL)
            finally:
                self.calls = tunnel.await_count
                self.request = tls.request.await_args.args[0] if tls.request.await_count else b""

    def test_first_hop_warning_never_reaches_the_caller(self):
        for raw, expected in [(b"x509: signed by unknown authority", "入口证书未通过"),
                              (b"context deadline exceeded", "入口节点超时"),
                              (b"actively refused", "入口拒绝连接"),
                              (b"tls: handshake failure", "入口 TLS 失败"),
                              (b"sensitive", None)]:
            reason = mihomo._dial_issue(b"dial VMGATE sensitive error: " + raw + b" sensitive")
            self.assertEqual(reason, expected)
        self.assertIsNone(mihomo._dial_issue(b"sensitive error: x509: something"))

    def test_certificate_rejection_is_terminal_and_signalled_once(self):
        stop = Mock()
        kernel = mihomo.FirstHop(on_certificate_error=stop)
        line = b"dial VMGATE sensitive error: "
        cert = line + b"x509: untrusted sensitive\n"
        with io.BytesIO(line + b"timeout\n" + cert * 3 + line + b"timeout\n") as pipe:
            kernel._drain_warnings(pipe)
        stop.assert_called_once_with()
        self.assertEqual(kernel.dial_issue(), "入口证书未通过")
        self.assertNotIn("sensitive", repr(vars(kernel)))

    async def test_certificate_error_aborts_probe_without_overriding_user_cancel(self):
        for op in ("test", "prepare", "cancel"):
            svc = node_service.NodeService(Path.cwd())
            def fake_start(kernel, cfg, countries):
                kernel.alive = lambda: True
                return dict(cfg, _local_core=kernel)
            async def blocked(session):
                if op == "cancel":
                    svc.cancel()
                session.config.local_core._drain_warnings(io.BytesIO(b"dial VMGATE error: x509: untrusted\n"))
                await asyncio.sleep(1)
                self.fail("Pending probe was not cancelled")
            with (patch.object(mihomo, "enabled", return_value=True),
                  patch.object(mihomo.FirstHop, "start", fake_start),
                  patch.object(core, "_probe", blocked)):
                task = asyncio.create_task(svc._exchange(svc._generation, strict(), US,
                                                        "prepare" if op == "prepare" else "test", None))
                if op == "test":
                    last = await task
                    self.assertFalse(last["ok"])
                    self.assertEqual(last["reason"], "入口证书未通过")
                else:
                    reason = "操作已停止" if op == "cancel" else "入口证书未通过"
                    with self.assertRaisesRegex(sub.PublicError, reason):
                        await task
                self.assertIsNone(svc._active)

    async def test_mislabelled_profile_and_base64_are_data_only(self):
        for raw in (PROFILE, base64.b64encode(NODE.encode()), NODE.encode(),
                    b'{"proxies":[{"server":"9.9.9.9","port":999,"type":"socks5"}]}'):
            text = await self.download(raw)
            self.assertEqual(len(sub.parse(text, US)[0]), 1)
            self.assertIn(b"\r\nUser-Agent: clash.meta\r\n", self.request)
            self.assertEqual(self.calls, 1)

    async def test_real_html_and_mixed_documents_cannot_be_scraped(self):
        for payload in (b"<!doctype html>Sign in", b"<pre>" + PROFILE + b"</pre>", b"Not subscribed",
                        base64.b64encode(b"<form>hidden</form>"), NODE.encode()+b"\n<script>alert(1)</script>",
                        PROFILE+b"\n<html>forbidden</html>", b"\xef\xbb\xbf \x00", b"\xff"):
            with self.subTest(payload=payload[:12]), self.assertRaises(core.Denied) as err:
                await self.download(payload)
            self.assertNotIn("hidden", str(err.exception))
            self.assertNotIn("secret", str(err.exception))
            self.assertEqual(self.calls, 1)

    async def test_gzip_is_complete_single_member_bounded_and_no_retry(self):
        good = gzip.compress(PROFILE)
        enc = b"\r\nContent-Encoding: gzip"
        self.assertEqual((await self.download(good, extra=enc)).encode(), PROFILE)
        for body in (good[:-2], good+good, good+b"!", gzip.compress(b"x"*(sub.MAX_BYTES+1)), b"bogus"):
            with self.assertRaises(core.Denied):
                await self.download(body, content=b"text/plain", extra=enc)
            self.assertEqual(self.calls, 1)
        for extra in (enc+enc, enc+b", deflate", b"\r\nContent-Type: application/json",
                      b"\r\nContent-Encoding: br"):
            with self.assertRaises(core.Denied):
                await self.download(good, extra=extra)
        for status in (b"302 Found", b"401 Denied", b"403 token-do-not-echo", b"429 Later"):
            with self.assertRaises(core.Denied) as denied:
                await self.download(PROFILE, status=status)
            self.assertNotIn("token", str(denied.exception))
            self.assertEqual(self.calls, 1)

    async def test_mixed_answers_are_rechecked_before_opening_subscription(self):
        for address in ("10.0.0.1", "127.0.0.1", "::ffff:127.0.0.1"):
            with self.assertRaises(core.Denied):
                await self.download(PROFILE, addresses=["9.9.9.9", address])
            self.assertEqual(self.calls, 0)

    def test_notices_and_disabled_verification_are_separate_from_valid_nodes(self):
        feed = PROFILE.decode() + """
  - {name: '官网：https://invalid.example', server: 8.8.8.8, type: socks5, port: 443}
  - {name: '剩余流量 100 GB', server: 9.9.9.9, type: socks5, port: 443}
  - {name: Test2, type: hysteria2, server: host.example.org, port: 443, password: secret, skip-cert-verify: true}
  - {name: Test3, type: http, server: example.cn, port: 443}
  - {name: 'USA Traffic 02', type: socks5, server: 8.8.8.8, port: 88}
"""
        accepted, skipped = sub.parse(feed, US)
        self.assertEqual(skipped, {"notice": 2, "insecure": 1, "blocked": 1})
        self.assertEqual([n["name"] for n in accepted], ["Test", "USA Traffic 02"])
        node = accepted[0]["node"]
        self.assertEqual((node["password"], node["sni"]), ("001", "tls.example.org"))
        with self.assertRaisesRegex(sub.PublicError, "证书"):
            sub.parse("hy2://sample@1.1.1.1:443?insecure=1", US)

    def test_safe_aliases_keep_tls_names_and_reject_ambiguity(self):
        raw = {"type":"hy2","server":"edge.example.org","port":"443","password":"demo",
               "servername":"cert.example.org","skip-cert-verify":"false"}
        node = sub.parse(json.dumps([raw]), US)[0][0]["node"]
        self.assertEqual(node, {"type":"hysteria2","server":"edge.example.org","port":443,
                                "password":"demo","sni":"cert.example.org"})
        for change in [{"sni":"other.example.org"}, {"skip-cert-verify":True},
                       {"servername":"example.hk"}, {"dialer-proxy":"DIRECT"}, {"tls":False}]:
            with self.assertRaises(sub.PublicError):
                sub.parse(json.dumps([{**raw, **change}]), US)


class ColdStart(unittest.IsolatedAsyncioTestCase):
    async def failed(self, data):
        session = strict_session()
        session.config = replace(session.config, local_core=Mock(alive=lambda: True, owns_port=lambda: True))
        self.addCleanup(session.cancel)
        writers = []
        async def connect(*args, **kwargs):
            reader = asyncio.StreamReader()
            reader.feed_data(b"HTTP/1.1 200 Connection established\r\n\r\n" + data)
            reader.feed_eof()
            writers.append(output_stream())
            return reader, writers[-1]
        with patch.object(asyncio,"open_connection",side_effect=connect):
            with self.assertRaises(core.ProbeError) as denied:
                await core._probe(session)
        self.assertEqual(len(writers), 1, "failed cold entry must not fan out to DNS")
        self.assertFalse(session.writers)
        self.assertIsNone(session.exit_marker)
        self.assertNotIn("sensitive", str(denied.exception))
        return denied.exception

    async def test_local_connect_200_does_not_imply_remote_socks_auth_failure(self):
        for data, code in [(b"", "relayGreeting"), (b"\x05", "relayGreeting"),
                           (b"HTTP/1.1 sensitive", "relayProtocol"), (b"\x05\xff", "auth")]:
            with self.subTest(code=code):
                err = await self.failed(data)
                self.assertEqual(err.failure_code, code)
                self.assertEqual(err.failed_stage, "secondHop")
                self.assertNotIn("sensitive", node_service.probe_reason(err))

    async def test_live_unreachable_relay_locks_but_target_refusal_stays_scoped(self):
        for response, lock in [(b"", True), (b"\x05\x02", True), (b"\x05\x02\x01\x00\x05\x05\x00\x01", False)]:
            session = strict_session()
            self.addCleanup(session.cancel)
            session.link_failure = Mock()
            reader = asyncio.StreamReader()
            reader.feed_data(b"HTTP/1.1 200 OK\r\n\r\n" + response)
            reader.feed_eof()
            with patch.object(asyncio, "open_connection", return_value=(reader, output_stream())):
                with self.assertRaises(core.Denied):
                    await core._tunnel(session, "8.8.8.8", 443)
            self.assertEqual(session.link_failure.called, lock)
            self.assertFalse(session.writers)

    async def test_interruption_after_method_is_not_rejection_or_target_timeout(self):
        for data, code in [(b"\x05\x02", "relayAuthReply"), (b"\x05\x02\x01\x09", "auth"),
                           (b"\x05\x02\x01\x00", "relayConnect"),
                           (b"\x05\x02\x01\x00\x05\x05\x00\x01", "relayTarget")]:
            with self.subTest(code=code):
                err = await self.failed(data)
                self.assertEqual(err.failure_code, code)


if __name__ == "__main__":
    unittest.main()
