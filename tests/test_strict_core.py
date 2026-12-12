"""No external requests. Exercise strict routing at the proxy entry and transport boundaries."""
import asyncio
import dataclasses
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
from test_core import fixture, hello


class Geo:
    country_codes = {"CN", "HK", "MO", "US", "AU", "SG"}

    def lookup(self, addr):
        return {"8.8.8.8":"US", "1.1.1.1":"AU", "8.8.4.4":"SG",
                "1.2.3.4":"CN", "1.2.3.5":"HK", "1.2.3.6":"MO"}.get(str(addr), "ZZ")


def strict_session():
    cfg = fixture()
    cfg["secondHop"] = dict(host="8.8.4.4", port=1080, scheme="socks5",
                            username="fixture-user", password="fixture-password")
    session = core.Session(core.Config.read(cfg))
    session.countries = Geo()
    return session


def output_stream():
    writer = mock.Mock()
    writer.drain = mock.AsyncMock()
    writer.wait_closed = mock.AsyncMock()
    return writer


def with_ech(sni, payload):
    packet = bytearray(hello(sni))
    extensions = 9 + 2 + 32
    extensions += 1 + packet[extensions]
    extensions += 2 + int.from_bytes(packet[extensions:extensions + 2], "big")
    extensions += 1 + packet[extensions]
    extension = b"\xfe\x0d" + len(payload).to_bytes(2, "big") + payload
    for start, size in [(3, 2), (6, 3), (extensions, 2)]:
        current = int.from_bytes(packet[start:start + size], "big")
        packet[start:start + size] = (current + len(extension)).to_bytes(size, "big")
    packet.extend(extension)
    return packet


class StrictTests(unittest.IsolatedAsyncioTestCase):
    async def assert_blocked(self, request, host, *, acknowledged=False):
        engine = core.Engine.__new__(core.Engine)
        engine._emit = mock.Mock()
        reader = asyncio.StreamReader()
        reader.feed_data(request)
        reader.feed_eof()
        writer = output_stream()
        with mock.patch.object(core, "_resolve", new_callable=mock.AsyncMock) as resolve, \
             mock.patch.object(core, "_tunnel", new_callable=mock.AsyncMock) as tunnel:
            await engine._client(strict_session(), reader, writer)
            resolve.assert_not_awaited()
            tunnel.assert_not_awaited()
        prefix = b"HTTP/1.1 200" if acknowledged else b"HTTP/1.1 403"
        self.assertTrue(writer.write.call_args.args[0].startswith(prefix))
        kind, reason = engine._emit.call_args.args
        self.assertEqual(kind, "deny")
        self.assertTrue(reason)
        self.assertEqual(engine._emit.call_args.kwargs["host"], host)

    async def test_http_and_connect_literals_rejected_before_dns_or_network(self):
        for ip in ["8.8.8.8", "1.2.3.4", "2606:4700::1"]:
            bracketed = "[" + ip + "]" if ":" in ip else ip
            for command in ["CONNECT " + bracketed + ":443", "GET http://" + bracketed + "/"]:
                await self.assert_blocked((command + " HTTP/1.1\r\n\r\n").encode(), ip)

    async def test_mainland_service_public_suffix_and_sni_stopped_locally(self):
        await self.assert_blocked(b"GET http://www.baidu.com/ HTTP/1.1\r\n\r\n", "www.baidu.com")
        await self.assert_blocked(b"CONNECT www.baidu.com:443 HTTP/1.1\r\n\r\n", "www.baidu.com")
        for sni in ["www.baidu.com", "www.other-site.org", None]:
            await self.assert_blocked(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n" + hello(sni),
                                      "example.com", acknowledged=True)

    async def test_encrypted_clienthello_rejected_before_dns(self):
        packet = with_ech("example.com", b"")
        await self.assert_blocked(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n" + packet,
                                  "example.com", acknowledged=True)

    def test_claude_ech_config_is_opt_in(self):
        self.assertFalse(core.Config.read(fixture()).allowed_rule_ids)
        self.assertEqual(core.Config.read(dict(fixture(), claudeEch=True)).allowed_rule_ids,
                         {"claude.ai", "api.anthropic.com"})
        for invalid in [1, "true", None]:
            with self.subTest(invalid=invalid), self.assertRaises(core.Denied):
                core.Config.read(dict(fixture(), claudeEch=invalid))

    async def test_claude_ech_at_proxy_entry(self):
        valid = bytes.fromhex("00 0001 0001 ab 0020") + bytes(32) + bytes.fromhex("0010") + bytes(16)
        ipv4, other_ipv4, ipv6 = "160.79.105.27", "153.61.225.42", "2607:6bc0::12"
        answers = [ipv4, other_ipv4, ipv6]
        # Test in the normal connection flow, including the real dual-family resolver and country check.
        cases = [
            ("claude.ai", "claude.ai", valid, answers, True, 443, True),
            ("api.anthropic.com", "api.anthropic.com", valid, [ipv6], True, 443, True),
            ("claude.ai", "claude.ai", valid, answers, False, 443, False),
            ("beta.claude.ai", "beta.claude.ai", valid, answers, True, 443, False),
            ("claude.ai", "api.anthropic.com", valid, answers, True, 443, False),
            ("claude.ai", None, valid, answers, True, 443, False),
            ("claude.ai", "claude.ai", valid, answers, True, 8443, False),
            ("claude.ai", "claude.ai", valid, [ipv4, "8.8.8.8"], True, 443, False),
            ("claude.ai", "claude.ai", valid, [ipv4, "160.79.105.29"], True, 443, False),
            ("claude.ai", "claude.ai", valid, [ipv4, "160.79.105.30"], True, 443, False),
            ("claude.ai", "claude.ai", valid, [], True, 443, False),
        ]
        for bad in [b"", b"\x01", valid[:-1], valid + b"\x00", valid[:6] + b"\x00\x00" + valid[40:]]:
            cases.append(("claude.ai", "claude.ai", bad, answers, True, 443, False))
        countries = {ipv4: "US", other_ipv4: "US", ipv6: "US", "8.8.8.8": "US", "160.79.105.29": "HK"}
        for host, sni, payload, ips, enabled, port, allowed in cases:
            with self.subTest(host=host, sni=sni, payload=len(payload), ips=ips, enabled=enabled, port=port):
                session = strict_session()
                session.config = dataclasses.replace(session.config, allowed_rule_ids=(
                    frozenset({"claude.ai", "api.anthropic.com"}) if enabled else frozenset()))
                session.countries.lookup = lambda ip: countries.get(str(ip), "ZZ")
                async def dns(session, host, typ):
                    return [ip for ip in ips if (typ == "AAAA") == (":" in ip)]
                engine = core.Engine.__new__(core.Engine)
                engine._emit = mock.Mock()
                reader, remote_writer = asyncio.StreamReader(), output_stream()
                packet = with_ech(sni, payload)
                reader.feed_data(f"CONNECT {host}:{port} HTTP/1.1\r\n\r\n".encode() + packet)
                reader.feed_eof()
                with mock.patch.object(core, "_dns", dns), \
                     mock.patch.object(core, "_tunnel", new=mock.AsyncMock(return_value=(mock.Mock(), remote_writer))) as tunnel, \
                     mock.patch.object(core, "_relay", new_callable=mock.AsyncMock):
                    await engine._client(session, reader, output_stream())
                if allowed:
                    tunnel.assert_awaited_once_with(session, ips[0], 443)
                    remote_writer.write.assert_called_once_with(packet)
                    self.assertIn("Claude ECH", engine._emit.call_args.args[1])
                    self.assertEqual(engine._emit.call_args.kwargs["address"], ips[0])
                else:
                    tunnel.assert_not_awaited()
                    if not ips:  # empty A + AAAA is a resolver failure, still fail closed
                        self.assertEqual(engine._emit.call_args.args[0], "error")
                        self.assertEqual(engine._emit.call_args.kwargs["stage"], "dns")
                        self.assertIn("没有可用公网地址",engine._emit.call_args.args[1])
                    else:
                        self.assertEqual(engine._emit.call_args.args[0], "deny")

    async def test_first_hop_cannot_resume_routing_if_fixed_socks_rejects(self):
        session = strict_session()
        reader, writer = mock.Mock(), output_stream()
        with mock.patch.object(asyncio, "open_connection", new=mock.AsyncMock(return_value=(reader, writer))) as dial, \
             mock.patch.object(core, "_connect_request", new_callable=mock.AsyncMock) as connect, \
             mock.patch.object(core.strict_upstream, "socks5_connect", new_callable=mock.AsyncMock) as socks:
            socks.side_effect = core.strict_upstream.FixedRelayError("fixture denial")
            with self.assertRaisesRegex(core.Denied, "fixture denial"):
                await core._tunnel(session, "8.8.8.8", 443)
        dial.assert_awaited_once()
        connect.assert_awaited_once_with(reader, writer, "8.8.4.4", 1080, session.config.auth, "第一跳")
        socks.assert_awaited_once_with(reader, writer, "8.8.8.8", 443, session.config.second.auth)
        writer.transport.abort.assert_called_once()

    async def test_local_and_insecure_or_blocked_hops_do_not_dial(self):
        session = strict_session()
        with mock.patch.object(asyncio, "open_connection", new_callable=mock.AsyncMock) as dial:
            cfg = session.config
            for scheme, host in [("http","8.8.4.4"), ("https","local.proxy.org"), ("https","127.0.0.1"),
                                 ("https","1.2.3.4"), ("https","1.2.3.5"), ("https","1.2.3.6")]:
                session.config = dataclasses.replace(cfg, scheme=scheme, upstream=host, second=None)
                with self.assertRaises(core.Denied):
                    await core._tunnel(session, "8.8.8.8", 443)
            for ip in ["1.2.3.4", "1.2.3.5", "1.2.3.6", "9.9.9.9"]:
                session.config = dataclasses.replace(cfg, second=dataclasses.replace(cfg.second, address=ip))
                with self.assertRaises(core.Denied):
                    await core._tunnel(session, "8.8.8.8", 443)
            dial.assert_not_awaited()
            session.config = dataclasses.replace(cfg, scheme="https", upstream="8.8.4.4", second=None)
            core._check_chain(session)

    async def test_exit_uses_same_pinned_tunnel_and_authenticated_trace(self):
        session = strict_session()
        reader, writer = mock.Mock(), output_stream()
        with mock.patch.object(core, "_tunnel", new=mock.AsyncMock(return_value=(reader, writer))) as tunnel, \
             mock.patch.object(core, "InnerTLS") as tls_class:
            tls = tls_class.return_value
            tls.request = mock.AsyncMock()
            tls.until = mock.AsyncMock(return_value=b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
            tls.body = mock.AsyncMock(return_value=b"loc=SG\nip=8.8.4.4\n")
            self.assertEqual(await core._verify_exit(session), "SG")
            tunnel.assert_awaited_once_with(session, "1.1.1.1", 443)
            tls_class.assert_called_once_with(reader, writer, core.TRACE_NAME)
            self.assertIn(b"GET /cdn-cgi/trace HTTP/1.1", tls.request.call_args.args[0])

    async def test_dns_alias_is_subject_to_the_domain_list(self):
        session = strict_session()
        with mock.patch.object(core, "_tunnel", new=mock.AsyncMock(return_value=(mock.Mock(), output_stream()))), \
             mock.patch.object(core, "InnerTLS") as tls_class:
            tls = tls_class.return_value
            tls.request = mock.AsyncMock()
            tls.until = mock.AsyncMock(return_value=b"HTTP/1.1 200 OK\r\n\r\n")
            tls.body = mock.AsyncMock(return_value=b'{"Status":0,"TC":false,'
                b'"Question":[{"name":"example.com","type":1}],'
                b'"Answer":[{"name":"example.com","type":5,"data":"www.baidu.com"}]}')
            with self.assertRaisesRegex(core.Denied, "baidu.com"):
                await core._dns(session, "example.com", "A")

    async def test_preflight_stops_before_probes_if_domain_asset_is_invalid(self):
        engine = core.Engine.__new__(core.Engine)
        with mock.patch.object(core.domain_policy, "verify_policy",
                               side_effect=core.domain_policy.DomainPolicyError("规则文件无效")), \
             mock.patch.object(core, "_probe", new_callable=mock.AsyncMock) as probe:
            with self.assertRaisesRegex(core.Denied, "规则文件无效"):
                await engine._verify(strict_session())
            probe.assert_not_awaited()

    def test_exit_needs_independent_allowed_location_and_ip(self):
        for body in [b"loc=CN\nip=8.8.8.8", b"loc=HK\nip=8.8.8.8", b"loc=MO\nip=8.8.8.8",
                     b"loc=SG\nip=1.2.3.4", b"loc=SG\nip=1.2.3.5", b"loc=SG\nip=1.2.3.6",
                     b"loc=SG\nip=127.0.0.1", b"loc=ZZ\nip=8.8.8.8", b"loc=SG\nip=9.9.9.9",
                     b"loc=SG", b"ip=8.8.8.8", b"loc=SG\nloc=HK\nip=8.8.8.8", b"loc=XY\nip=8.8.8.8"]:
            with self.subTest(body=body), self.assertRaises(core.Denied):
                core._trace_country(body, Geo())

    async def test_failed_exit_recheck_aborts_live_relays(self):
        engine = core.Engine.__new__(core.Engine)
        session = core.Session(core.Config.read(fixture()))
        engine._session, engine._probes = session, set()
        engine._emit = mock.Mock()
        engine._verify = mock.AsyncMock(side_effect=core.Denied("出口复核失败"))
        writer = session.keep(output_stream())
        session.server = mock.Mock()
        with self.assertRaises(core.Denied):
            await engine._probe_only(fixture())
        writer.transport.abort.assert_called_once()
        session.server.close.assert_called_once()
        self.assertFalse(engine.status()["running"])
        self.assertIsNone(engine.status()["exitCountry"])
