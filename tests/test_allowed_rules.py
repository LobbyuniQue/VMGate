"""Verify catalog selection and target checks at the proxy entry, without external traffic."""
import asyncio
import unittest
from unittest import mock

from test_strict_core import core, fixture, output_stream, strict_session, with_ech
import claude_rules


INGRESS_IP = "160.79.105.27"
CDN_IP = "8.8.8.8"
ROTATING = "rotating.w.hcaptcha.com"
W_HOST = "1684d586c0d1.w.hcaptcha.com"
OUTER = bytes.fromhex("00 0001 0001 ab 0020") + bytes(32) + bytes.fromhex("0010") + bytes(16)
EXPECTED = {"claude.ai", "api.anthropic.com", "assets-proxy.anthropic.com", "s-cdn.anthropic.com",
            "hcaptcha.com", "js.hcaptcha.com", "newassets.hcaptcha.com", "api.hcaptcha.com",
            "api2.hcaptcha.com", ROTATING}


class AllowedRuleTests(unittest.IsolatedAsyncioTestCase):
    def test_api_catalog_matches_enforcement_and_legacy_migration(self):
        catalog = claude_rules.catalog()
        self.assertEqual({rule["id"] for rule in catalog}, EXPECTED)
        self.assertEqual(len(catalog), len(EXPECTED))
        self.assertEqual({row["id"] for row in catalog if row["ipPolicy"] == "anthropic"},
                         {"claude.ai", "api.anthropic.com", "assets-proxy.anthropic.com"})
        self.assertEqual({row["id"] for row in catalog if row["match"] == "rotating12"}, {ROTATING})
        self.assertTrue(all(row["port"] == 443 and row["purpose"] for row in catalog))
        catalog[0]["id"] = "altered"
        self.assertEqual(claude_rules.catalog()[0]["id"], "claude.ai")
        for config, expected in [({}, []), ({"claudeEch": True}, ["claude.ai", "api.anthropic.com"]),
                                 ({"allowedRuleIds": [], "claudeEch": True}, []),
                                 ({"allowedRuleIds": [ROTATING, "claude.ai", ROTATING]}, ["claude.ai", ROTATING])]:
            self.assertEqual(claude_rules.normalize_ids(config), expected)
            self.assertEqual(core.Config.read(dict(fixture(), **config)).allowed_rule_ids, set(expected))
        for value in [False, {}, None, "claude.ai", [None], [["claude.ai"]], ["*.hcaptcha.com"],
                      ["claude.ai", "some-other.org"], [W_HOST]]:
            with self.subTest(value=value), self.assertRaises(core.Denied):
                core.Config.read(dict(fixture(), allowedRuleIds=value))

    async def proxy_attempt(self, ids, host, sni, ips, allowed, port=443):
        session = strict_session()
        session.config = core.Config.read(dict(fixture(), allowedRuleIds=ids))
        base_lookup = session.countries.lookup
        session.countries.lookup = lambda ip: "US" if str(ip) == INGRESS_IP else base_lookup(ip)
        async def dns(session, host, typ):
            return [ip for ip in ips if (typ == "AAAA") == (":" in ip)]
        engine = core.Engine.__new__(core.Engine)
        engine._emit = mock.Mock()
        reader, writer = asyncio.StreamReader(), output_stream()
        packet = with_ech(sni, OUTER)
        reader.feed_data(f"CONNECT {host}:{port} HTTP/1.1\r\n\r\n".encode() + packet)
        reader.feed_eof()
        with mock.patch.object(core, "_dns", dns), \
             mock.patch.object(core, "_tunnel", new=mock.AsyncMock(return_value=(mock.Mock(), writer))) as tunnel, \
             mock.patch.object(core, "_relay", new_callable=mock.AsyncMock):
            await engine._client(session, reader, output_stream())
        if allowed:
            tunnel.assert_awaited_once_with(session, ips[0], 443)
            writer.write.assert_called_once_with(packet)
            self.assertEqual(engine._emit.call_args.args[0], "allow")
            self.assertIn(ids[0], engine._emit.call_args.args[1])
        else:
            tunnel.assert_not_awaited()
            self.assertEqual(engine._emit.call_args.args[0], "deny")

    async def test_each_rule_has_independent_opt_in_and_matching_sni(self):
        for row in claude_rules.catalog():
            rule_id = row["id"]
            host = W_HOST if rule_id == ROTATING else rule_id
            ips = [INGRESS_IP] if row["ipPolicy"] == "anthropic" else [CDN_IP]
            with self.subTest(rule=rule_id):
                await self.proxy_attempt([rule_id], host, host, ips, True)
                await self.proxy_attempt(sorted(EXPECTED - {rule_id}), host, host, ips, False)
                await self.proxy_attempt([rule_id], host, "other.org", ips, False)
                await self.proxy_attempt([rule_id], host, host, ips, False, port=8443)
                for bad in ["1.2.3.4", "1.2.3.5", "1.2.3.6", "2606:4700::1"]:
                    await self.proxy_attempt([rule_id], host, host, [*ips, bad], False)
                if row["ipPolicy"] == "anthropic":
                    await self.proxy_attempt([rule_id], host, host, [INGRESS_IP, CDN_IP], False)

    async def test_rotating_pattern_and_exact_hosts_have_no_suffix_wildcards(self):
        for host in [ROTATING, "hcaptcha.com", "api3.hcaptcha.com", "1684d586c0d.w.hcaptcha.com",
                     "1684d586c0d21.w.hcaptcha.com", "1684d586c0dg.w.hcaptcha.com", W_HOST + ".elsewhere.org",
                     "child." + W_HOST, "w.hcaptcha.com"]:
            with self.subTest(host=host):
                await self.proxy_attempt([ROTATING], host, host, [CDN_IP], False)
        await self.proxy_attempt([ROTATING], "ABCDEF012345.w.hcaptcha.com", "abcdef012345.w.hcaptcha.com",
                                 [CDN_IP], True)
        await self.proxy_attempt([ROTATING], "abcdef012345.w.hcaptcha.com", W_HOST, [CDN_IP], False)
        await self.proxy_attempt(["s-cdn.anthropic.com"], "s-cdn.anthropic.com.other.org",
                                 "s-cdn.anthropic.com.other.org", [CDN_IP], False)
