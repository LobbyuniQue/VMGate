"""Offline fixtures for the same destination policy used by the running relay."""

import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import domain_policy as policy


class DomainPolicyTests(unittest.TestCase):
    def test_release(self):
        info = policy.verify_policy()
        self.assertEqual(info["ruleCount"], 6857)
        self.assertTrue(info["ready"])
        self.assertRegex(info["version"], r"^v2fly-(\d{4})(0[1-9]|1[012])\d{8}(?:\+|$)")

    def test_known_cn_services_and_probe_hosts(self):
        for host in ("S1.HDSLB.COM.", "xiumi.us", "cstaticdun.126.net", "media-img.puui.qpic.cn",
                     "v26-web.douyinvod.com", "mjs.sinaimg.cn", "m.ykimg.com", "sns-avatar-qc.xhscdn.com",
                     "perfops.byte-test.com", "myip.ipip.net", "example.hk", "example.mo", "例子.香港",
                     "例子.澳门", "例子.澳門", "例子.中国", "例子.中國"):
            with self.subTest(host=host), self.assertRaises(policy.DomainPolicyError):
                policy.check_domain(host)

    def test_rule_types_and_unrelated_domains(self):
        for blocked in ("api.blipsandchitz.me", "images-mihayo.akamaized.net", "ns.awsdns-cn-18.net"):
            with self.subTest(host=blocked), self.assertRaises(policy.DomainPolicyError):
                policy.check_domain(blocked)
        for allowed in ("child.api.blipsandchitz.me", "images.akamaized.net", "cloudfront.net",
                        "www.github.com", "example.com", "notxiumi.us", "xiumi.us.example.org",
                        "abc.cn.example.com", "104.16.1.1", "2606:4700:4700::1111"):
            with self.subTest(host=allowed):
                self.assertIsNone(policy.check_domain(allowed))

    def test_missing_or_modified_rules_deny_even_after_success(self):
        original = policy.ASSET.read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rules.txt"
            with patch.object(policy, "ASSET", path):
                path.write_bytes(original)
                self.assertIsNone(policy.check_domain("example.com"))
                path.write_bytes(original + b"\n")
                for check in (policy.verify_policy, lambda: policy.check_domain("example.com")):
                    with self.assertRaises(policy.DomainPolicyError):
                        check()
                tampered = bytearray(original)
                tampered[-1] ^= 0x01
                path.write_bytes(bytes(tampered))
                for check in (policy.verify_policy, lambda: policy.check_domain("example.com")):
                    with self.assertRaises(policy.DomainPolicyError):
                        check()
                path.unlink()
                for check in (policy.verify_policy, lambda: policy.check_domain("104.16.1.1")):
                    with self.assertRaises(policy.DomainPolicyError):
                        check()

    def test_invalid_name(self):
        for bad in ("", "a..com", "foo.com/", "name.example:443", "::1%4", None):
            with self.subTest(host=bad), self.assertRaises(policy.DomainPolicyError):
                policy.check_domain(bad)


if __name__ == "__main__":
    unittest.main()
