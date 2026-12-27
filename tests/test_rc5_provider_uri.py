"""Subscription URI compatibility using made-up hosts and no live endpoints."""
import base64
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mihomo
import node_import
import subscriptions


US = Mock(lookup=Mock(return_value="US"))
BASE = "trojan://fixture@1.1.1.1:443?"
PAIR = "sni=edge.example.org&peer=EDGE.example.org&allowInsecure=0"


def bundle(*rows):
    return base64.b64encode("\n".join(rows).encode()).decode()


class ProviderURI(unittest.TestCase):
    def test_matching_peer_and_sni_are_one_verification_name(self):
        expected = node_import.parse(BASE + "sni=edge.example.org")
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError):
            for q in (PAIR, "peer=edge.example.org", "peer=edge.example.org&sni=edge%2Eexample.org&type=tcp"):
                self.assertEqual(node_import.parse(BASE + q), expected)
            rows, skipped = subscriptions.parse(bundle(BASE + PAIR, BASE + "sni=edge.example.org"), US)
        self.assertEqual(skipped, {"duplicate": 1})
        self.assertEqual(rows[0]["node"], expected)
        self.assertNotIn("peer", rows[0]["node"])

    def test_conflicting_or_malformed_aliases_are_rejected(self):
        for q in ("sni=one.example.org&peer=two.example.org", "peer=edge.example.org&peer=edge.example.org",
                  "peer=&sni=valid.example.org", "peer=localhost", "peer=1.1.1.1", PAIR + "&dialer-proxy=direct",
                  "sni=ok.example.org&peer=ok.example.org%0A", "peer=www.example.org&allowInsecure=true&insecure=0"):
            with self.subTest(q=q), self.assertRaises(ValueError):
                subscriptions.parse(bundle(BASE + q), US, force_verify=True)
        with self.assertRaises(ValueError):
            subscriptions.parse(bundle(BASE + "peer=region.mo"), US)
        with self.assertRaises(ValueError):
            node_import.parse("hy2://x@1.1.1.1:443?peer=unsupported.example.org")

    def test_opt_in_is_strict_and_never_migrates_to_the_runtime(self):
        for link in ("hysteria2://fixture@a.example.org:443?insecure=1&sni=cert.example.org",
                     "hy2://fixture@a.example.org:443?insecure=true&sni=cert.example.org",
                     BASE + "peer=cert.example.org&sni=cert.example.org&allowInsecure=1"):
            with self.subTest(scheme=link.partition(":")[0]):
                for force in (False, 1, "true", None):
                    with self.assertRaises(ValueError):
                        subscriptions.parse(bundle(link), US, force_verify=force)
                with self.assertRaises(ValueError):
                    subscriptions.parse(link, US, force_verify=True)
                with self.assertRaises(ValueError):
                    node_import.parse_item(link, allow_domain=True)
                rows, skipped = subscriptions.parse(bundle(link + "#Overseas"), US, force_verify=True)
                self.assertFalse(skipped)
                self.assertEqual(rows[0]["name"], "Overseas")
                self.assertTrue(rows[0]["forcedVerify"])
                pinned = node_import.parse(dict(rows[0]["node"], server="1.1.1.1"))
                target = json.loads(mihomo._payload(pinned, Mock(address="8.8.8.8", port=8080),
                                                     10001, "user", "secret"))["proxies"][0]
                self.assertEqual(target["sni"], "cert.example.org")
                self.assertFalse({"insecure", "peer", "allowInsecure", "skip-cert-verify"} & target.keys())

    def test_strict_conversion_is_selective_and_preserves_policy(self):
        prefix = "hysteria2://fixture@1.1.1.1:443?"
        for q in ("insecure=1", "insecure=1&sni=entry.cn", "insecure=yes&sni=ok.example.org",
                  "insecure=1&sni=ok.example.org&insecure=0", "insecure=1&sni=ok.example.org&unknown=1",
                  "insecure=1&sni=ok.example.org&allowInsecure=1"):
            with self.subTest(q=q), self.assertRaises(ValueError):
                subscriptions.parse(bundle(prefix + q), US, force_verify=True)
        with self.assertRaises(ValueError):
            subscriptions.parse(bundle("tuic://id:pw@1.1.1.1:443?sni=cert.example.org&insecure=1"),
                                US, force_verify=True)
        rows, counts = subscriptions.parse(bundle(BASE + PAIR, BASE + "peer=s.test.hk&allowInsecure=1",
                                                  prefix+"insecure=1&sni=ok.example.org#%E5%88%B0%E6%9C%9F%E6%97%B6%E9%97%B4"),
                                            US, force_verify=True)
        self.assertEqual(len(rows), 1)
        self.assertEqual(counts, {"blocked": 1, "notice": 1})

    def test_singbox_requires_explicit_tls_identity_for_strict_conversion(self):
        tls = dict(enabled=True, server_name="cert.example.org", insecure=True)
        n = dict(tag="entry", type="hysteria2", server="a.example.org",
                 server_port=443, password="fixture", tls=tls)
        def feed(item):
            return json.dumps(dict(outbounds=[item]))
        for flag in (False, 1, "true", None):
            with self.assertRaises(ValueError):
                subscriptions.parse(feed(n), US, force_verify=flag)
        for invalid in (dict(disable_sni=True), dict(enabled=False), dict(insecure=1), dict(insecure="true"),
                        dict(server_name=""), dict(server_name="test.mo"), dict(certificate="surprise")):
            with self.subTest(fields=list(invalid)), self.assertRaises(ValueError):
                subscriptions.parse(feed(dict(n, tls=dict(tls, **invalid))), US, force_verify=True)
        for invalid in (dict(type="http"), dict(tls=dict(enabled=True, insecure=True)),
                        dict(detour="direct"), dict(bind_interface="ethernet")):
            with self.assertRaises(ValueError):
                subscriptions.parse(feed(dict(n, **invalid)), US, force_verify=True)
        for proto in ("trojan", "hysteria2"):
            source = dict(n, type=proto)
            converted = subscriptions.parse(feed(source), US, force_verify=True)[0][0]
            secure = subscriptions.parse(feed(dict(source, tls=dict(tls, insecure=False))), US)[0][0]
            self.assertEqual(converted, dict(secure, forcedVerify=True))
            self.assertNotIn("skip-cert-verify", converted["node"])
            self.assertEqual(converted["node"]["sni"], tls["server_name"])

    def test_bundle_wrap_comment_size_and_raw_json_boundary(self):
        link = BASE + "peer=gateway.example.org&allowInsecure=1"
        data = bundle("# heading", "; vendor", link)
        wrapped = "\ufeff" + "\r\n".join(data[i:i+8] for i in range(0, len(data), 8))
        received = subscriptions._decode_body(wrapped.encode(), b"identity", b"text/plain")
        self.assertEqual(len(subscriptions.parse(received, US, force_verify=True)[0]), 1)
        for invalid in (json.dumps([link]), bundle(json.dumps([link])),
                        bundle(link + "#" + "A" * node_import.MAX_TEXT)):
            with self.assertRaises(ValueError):
                subscriptions.parse(invalid, US, force_verify=True)


if __name__ == "__main__":
    unittest.main()
