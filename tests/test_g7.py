"""G7 deployment format, receipt lifetime and compatibility with the classic kit."""
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experimental import g7


class GuestG7Tests(unittest.TestCase):
    def setUp(self):
        self.config = dict(listenIp="192.168.65.1", guestIp="192.168.65.21", prefixLength=24,
                           upstream={"password": "not-for-guest"})
        self.target = g7.spec(self.config, "02-00-00-00-00-21")
        self.now = datetime(2026, 12, 14, 1, 2, 3, tzinfo=timezone.utc)
        self.receipt = dict(schema=2, mode="web-dns-v1", pairingId=self.target["pairingId"],
                            guestIp="192.168.65.21", listenIp="192.168.65.1", prefix=24,
                            mac="020000000021", installed=True, platform="Windows",
                            checkedAt="2026-12-14T01:02:03Z", guestBuild=7,
                            proxyEnabled=False, defaultRoute=False, dns="192.168.65.1",
                            tcp=[53, 80, 443], udp=[53])

    def test_target(self):
        for mac in ("ff:ff:ff:ff:ff:ff", "00" * 6, "001122", "011122334455"):
            with self.assertRaises(ValueError):
                g7.spec(self.config, mac)
        with self.assertRaises(ValueError):
            g7.spec(dict(self.config, guestIp="192.168.64.1"), self.target["mac"])
        self.assertNotEqual(self.target, g7.spec(self.config, self.target["mac"]))

    def test_receipt_identity_and_protection(self):
        self.assertTrue(g7.check_receipt(self.target, self.receipt, self.now))
        for key, value in dict(guestIp="192.168.65.22", pairingId="b"*48, mac="020000000022",
                               mode="classic", guestBuild=6, defaultRoute=0, proxyEnabled=True,
                               installed=1, dns="192.168.65.22", tcp=[443], udp=[53, 443],
                               checkedAt=None, extra=True).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                g7.check_receipt(self.target, dict(self.receipt, **{key: value}), self.now)
        for target in ({}, dict(self.target, guestBuild=6), dict(self.target, port=18443)):
            with self.assertRaises(ValueError):
                g7.check_receipt(target, self.receipt, self.now)
            with self.assertRaises(ValueError):
                g7.bundle(target)

    def test_clock_skew_and_expiry(self):
        for seconds in (-121, 901, -57600):
            with self.assertRaises(ValueError):
                g7.check_receipt(self.target, self.receipt, self.now+timedelta(seconds=seconds))
        for seconds in (-120, 900):
            self.assertTrue(g7.check_receipt(self.target, self.receipt, self.now+timedelta(seconds=seconds)))

    def test_separate_removal_and_recovery(self):
        self.assertEqual(g7.kit.GUEST_BUILD, 6)
        with zipfile.ZipFile(io.BytesIO(g7.bundle(self.target))) as setup:
            self.assertEqual(json.loads(setup.read("gateway.json")), dict(self.target, removalOnly=False))
            self.assertNotIn(b"not-for-guest", setup.read("gateway.json"))
            script = setup.read("guest-windows.ps1").decode("utf-8-sig")
            self.assertIn("Downgrade blocked", script)
            self.assertIn("G7 OFFLINE LOCK VERIFIED", script)
            self.assertIn("Confirm-G7State", script)
            self.assertNotIn("function Undo", script)
            with zipfile.ZipFile(io.BytesIO(setup.read("VMGate-Guest-Remove-G7.zip"))) as undo:
                self.assertEqual(json.loads(undo.read("gateway.json")), dict(self.target, removalOnly=True))
                code = undo.read("guest-remove.ps1").decode("utf-8-sig")
                self.assertIn("function Undo", code)
                self.assertIn("Assert-RemovalTarget", code)
                self.assertNotIn("function Invoke-G7", code)
                self.assertIn(b"guest-remove.ps1", undo.read("Windows-Remove.cmd"))
