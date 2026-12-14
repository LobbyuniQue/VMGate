"""G7 deployment format, receipt lifetime and compatibility with the classic kit."""
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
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
        for seconds in (-121, 900, 901, -57600):
            with self.assertRaises(ValueError):
                g7.check_receipt(self.target, self.receipt, self.now+timedelta(seconds=seconds))
        for seconds in (-120, 899.999):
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
            self.assertIn("Set-G7Recovery $s (Get-GuestDigest $policy)", script)
            self.assertNotIn("Update / re-pair", script)
            self.assertNotIn("function Undo", script)
            with zipfile.ZipFile(io.BytesIO(setup.read("VMGate-Guest-Remove-G7.zip"))) as undo:
                self.assertEqual(json.loads(undo.read("gateway.json")), dict(self.target, removalOnly=True))
                code = undo.read("guest-remove.ps1").decode("utf-8-sig")
                self.assertIn("function Undo", code)
                self.assertIn("Assert-RemovalTarget", code)
                self.assertIn("function Confirm-G7State", code)
                self.assertIn("Assert-RemovalTarget $s\r\n try{Restore-GuestFirewall}", code)
                self.assertNotIn("Update / re-pair", code)
                self.assertNotIn("function Invoke-G7", code)
                self.assertIn(b"guest-remove.ps1", undo.read("Windows-Remove.cmd"))

    @unittest.skipUnless(os.name == "nt", "PowerShell guest kit checks")
    def test_generated_recovery_checks_run_before_restore_or_upgrade(self):
        # Parse both generated kits. Execute only selected validation functions,
        # with a synthetic disconnected adapter and temporary byte fixtures.
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "install.ps1").write_bytes(g7.script())
            (root / "remove.ps1").write_bytes(g7.script(True))
            (root / "original.bin").write_bytes(b"unchanged backup")
            (root / "other.bin").write_bytes(b"changed backup")
            ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
            result = subprocess.run(
                [str(ps), "-NoProfile", "-NoLogo", "-NonInteractive", "-Command", RECOVERY],
                cwd=root, env={**os.environ, "VMGATE_TEST_MANIFEST": json.dumps(self.target)},
                capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertIn(b"Verified G7 recovery", result.stdout)


RECOVERY = r"""
$ErrorActionPreference='Stop'
function Read-Functions($file,$wanted) {
 $errors=$null
 $tree=[Management.Automation.Language.Parser]::ParseFile((Join-Path $pwd $file),[ref]$null,[ref]$errors)
 if($errors.Count){throw ($errors.Message -join ', ')}
 $defs=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $wanted},$true))
 if($defs.Count -ne $wanted.Count){throw 'Missing validation function'}
 $code=($defs.Extent.Text -join [Environment]::NewLine).Replace('Get-NetAdapter','Test-DisconnectedAdapter')
 if($code -match '\w+-Net\w+|netsh\.exe'){throw 'Unexpected system network operation'}
 [scriptblock]::Create($code)
}
function AdapterFor($s){[pscustomobject]@{Status='Disconnected'}}
function Test-DisconnectedAdapter([switch]$Physical){AdapterFor $null}
function Expect-Failure($action,$pattern){
 try{& $action}catch{if($_.Exception.Message -match $pattern){return};throw}
 throw 'Operation should be rejected'
}
$cfg=$env:VMGATE_TEST_MANIFEST | ConvertFrom-Json
$guestBuild=7
$policy=(Join-Path $pwd 'original.bin')
$removalOnly=$false
. (Read-Functions 'install.ps1' @('Get-GuestDigest','Set-G7Recovery','Confirm-G7State','Read-GuestVersion','Convert-GuestRecord'))
$old=[pscustomobject]@{guestBuild=6;guestFormat=2;bindingId='old';guest=$cfg.guest;gateway=$cfg.gateway;port=18443;prefix=$cfg.prefix;proxyKey='kept';stage='installed'}
if((Read-GuestVersion $old) -ne 6){throw 'Cannot upgrade G6'}
$s=Convert-GuestRecord $old
$s.port=$cfg.port
Set-G7Recovery $s (Get-GuestDigest $policy)
Confirm-G7State $s
if($s.proxyKey -ne 'kept' -or (Read-GuestVersion $s) -ne 7){throw 'Original recovery metadata lost'}
$s.guestBuild=8
Expect-Failure {Read-GuestVersion $s} 'Downgrade blocked'
$s.guestBuild=7
$removalOnly=$true
. (Read-Functions 'remove.ps1' @('Get-GuestDigest','Confirm-G7State','Read-GuestVersion','Assert-SameEndpoint','Assert-RemovalTarget'))
Assert-RemovalTarget $s
$s.mac='020000000099'
Expect-Failure {Assert-RemovalTarget $s} 'G7 identity'
$s.mac=$cfg.mac
$s.bindingId='wrong'
Expect-Failure {Assert-RemovalTarget $s} 'pairing'
$s.bindingId=$cfg.pairingId
$policy=(Join-Path $pwd 'other.bin')
Expect-Failure {Assert-RemovalTarget $s} 'firewall recovery'
$policy=(Join-Path $pwd 'original.bin')
Assert-RemovalTarget $s
'Verified G7 recovery'
"""
