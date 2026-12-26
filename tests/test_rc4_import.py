"""The share box, subscription importer and runtime must agree on the TLS identity."""
import json
from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import mihomo
import node_import
import subscriptions as sub

US = Mock(lookup=Mock(return_value="US"))
TLS = {"type": "trojan", "server": "1.1.1.1", "port": 443, "password": "private-sample",
       "sni": "edge.example.org", "alpn": ["h2", "http/1.1"]}


class ImportCompatibility(unittest.TestCase):
    def test_inline_and_library_use_one_tls_identity(self):
        raw = dict(TLS, port="443", alpn="h2, http/1.1", tls="true")
        raw["servername"] = raw.pop("sni").upper()
        expected = node_import.parse(TLS)
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError):
            direct = node_import.parse(json.dumps(raw))
            library = sub.parse(json.dumps([raw]), US)[0][0]["node"]
            uri = node_import.parse("trojan://private-sample@1.1.1.1:443?sni=edge.example.org&alpn=h2%2Chttp%2F1.1")
        self.assertEqual((direct, library, uri), (expected,) * 3)
        self.assertNotIn("servername", direct)

    def test_quic_name_survives_pinning_and_refuses_ambiguous_tls(self):
        raw = {"type": "hy2", "server": "node.example.org", "port": "443", "alpn": "h3",
               "password": "fixture", "skip-cert-verify": "true"}
        with self.assertRaises(ValueError):
            sub.parse(json.dumps([raw]), US)
        parsed = sub.parse(json.dumps([raw]), US, force_verify=True)[0][0]
        self.assertTrue(parsed["forcedVerify"])
        pinned = node_import.parse(dict(parsed["node"], server="1.0.0.1"))
        actual = json.loads(mihomo._payload(pinned, Mock(address="8.8.8.8", port=1080), 10080, "x", "y"))["proxies"][0]
        self.assertEqual(actual["sni"], "node.example.org")
        self.assertEqual(actual["alpn"], ["h3"])
        self.assertEqual(actual["server"], "1.0.0.1")
        self.assertNotIn("skip-cert-verify", actual)
        for invalid in (dict(sni=False), dict(sni="denied.mo"), dict(sni="a.example.org", servername="b.example.org"),
                        dict(alpn="h3,,h2"), dict(alpn="h3,h3"), dict(alpn="h2\nh3"),
                        dict(alpn={"h3": 1}), {"dialer-proxy": "DIRECT"}, {"tls": "false"}):
            with self.subTest(case=tuple(invalid)), self.assertRaises(ValueError):
                sub.parse(json.dumps([{**raw, **invalid}]), US, force_verify=True)

    def test_errors_have_bounded_counters_without_provider_content(self):
        sample = [TLS, dict(TLS, type="untrusted-vendor"), dict(TLS, port=70000),
                  dict(TLS, network="not-a-transport"), dict(TLS, alpn=["secret-alpn"]),
                  dict(TLS, **{"dialer-proxy": "private-upstream"}), dict(TLS, password=""),
                  dict(TLS, sni="blocked.cn"), dict(TLS, **{"skip-cert-verify": True})]
        result = {}
        rows, rejected = sub.parse(json.dumps(sample), US, invalid_reasons=result)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rejected, dict(invalid=6, blocked=1, insecure=1))
        self.assertEqual(result, dict(protocol=1, endpoint=1, transport=1, tls=1, extension=1, other=1))
        self.assertEqual(sum(result.values()), rejected["invalid"])
        for bad in sample[1:7]:
            with self.assertRaises(sub.PublicError) as e:
                sub.parse(json.dumps([bad]), US)
            for private in ("private", "secret", "untrusted", "example.org", "1.1.1.1"):
                self.assertNotIn(private, str(e.exception))

    def test_clash_and_singbox_inputs_do_not_mutate_or_relax_safety(self):
        obj = dict(type="trojan", server="1.1.1.1", server_port=443, password="test",
                   tls=dict(enabled=True, server_name="edge.example.org", alpn=["h2"]))
        saved = json.dumps(obj)
        sub._normalise_fields(obj)
        self.assertEqual(json.dumps(obj), saved)
        for bad in (dict(tls=dict(enabled=True, insecure=True)), dict(detour="secret"),
                    dict(tls=dict(enabled=False)), dict(tls=dict(enabled=True, disable_sni=True))):
            with self.assertRaises(sub.PublicError):
                sub.parse(json.dumps({"outbounds": [{**obj, **bad}]}), US, force_verify=True)

    def test_no_silent_conflict_or_insecure_downgrade_on_inline_import(self):
        for changes in (dict(servername="edge.example.org"), dict(tls=False), dict(port=True),
                        {"skip-cert-verify": True}, {"tls": "off"}, {"network": "grpc"},
                        {"certificate": "not-accepted"}, {"interface-name": "not-accepted"},
                        {"alpn": "h2,,http/1.1"}, {"alpn": [True]}, {"alpn": "HTTP/1.1"}):
            with self.subTest(case=tuple(changes)), self.assertRaisesRegex(ValueError, "节点"):
                node_import.parse(json.dumps(dict(TLS, **changes)))


if __name__ == "__main__":
    unittest.main()
