import ast
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy.kit import build_kit


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.config = dict(listenIp="192.168.163.1", guestIp="192.168.163.128",
                           listenPort=18443, pairingId="this-guest", prefixLength=24,
                           upstream={"password":"NEVER_INCLUDE_SECRET"})

    def test_export_contains_no_upstream_and_scripts_are_readable(self):
        with zipfile.ZipFile(io.BytesIO(build_kit(self.config))) as bundle:
            for name in bundle.namelist():
                self.assertNotIn(b"NEVER_INCLUDE_SECRET", bundle.read(name))
            self.assertEqual(json.loads(bundle.read("gateway.json"))["pairingId"], "this-guest")
            self.assertNotIn("VMGate-Receipt.json", bundle.namelist())
            self.assertTrue(bundle.read("guest-windows.ps1").startswith(b"\xef\xbb\xbf"))
            shell = bundle.read("linux-setup.sh").decode()
            ast.parse(shell.split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0])
            self.assertNotIn("\r", shell)

    def test_export_rejects_unsafe_networks_and_missing_pairing(self):
        for change in (dict(guestIp="192.168.164.2"), dict(guestIp="192.168.163.255"),
                       dict(guestIp="192.168.163.1"), dict(prefixLength=0),
                       dict(pairingId=""), dict(pairingId="../etc/passwd")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                build_kit({**self.config, **change})

    def test_guest_https_diagnostic_uses_only_the_configured_proxy(self):
        cfg = dict(self.config, listenIp="10.20.1.7", guestIp="10.20.1.53", listenPort=19381)
        with zipfile.ZipFile(io.BytesIO(build_kit(cfg))) as bundle:
            script = bundle.read("Windows-Test.cmd").decode("ascii")
        self.assertIn("http://10.20.1.7:19381", script)
        self.assertNotIn("192.168.163.1", script)
        self.assertNotIn(cfg["pairingId"], script)
        self.assertNotIn("\n", script.replace("\r\n", ""))
        self.assertIn("%%{http_connect}", script)
        self.assertIn("%%{http_code}", script)
        self.assertIn("https://example.com/", script)
        self.assertIn("--noproxy invalid.invalid", script)
        for flag in ("--insecure", "--ssl-no-revoke", "--noproxy *"):
            self.assertNotIn(flag, script)
