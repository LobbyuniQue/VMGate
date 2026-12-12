"""Regression for the Windows guest installer rejecting its IPv6 rule in phase two."""
import ipaddress
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy.kit import build_kit


class GuestIPv6RuleTests(unittest.TestCase):
    def setUp(self):
        package = build_kit(dict(listenIp="192.168.163.1", guestIp="192.168.163.20",
                                 listenPort=18443, prefixLength=24, pairingId="test-prefix"))
        with zipfile.ZipFile(io.BytesIO(package)) as z:
            script = z.read("guest-windows.ps1").decode("utf-8-sig")
        rules = re.findall(r"(?m)^\s*Rule 'VMGate-Guest-IPv6' Block Any Any (.+)$", script)
        self.assertEqual(len(rules), 1)
        self.prefixes = re.findall(r"'([^']+)'", rules[0])

    def test_shipped_rule_covers_every_ipv6_address_with_nonzero_prefixes(self):
        nets = [ipaddress.IPv6Network(p) for p in self.prefixes]
        self.assertTrue(all(n.prefixlen > 0 for n in nets))
        self.assertEqual(list(ipaddress.collapse_addresses(nets)), [ipaddress.IPv6Network("::/0")])

    @unittest.skipUnless(os.name == "nt" and os.getenv("VMGATE_TEST_FIREWALL") == "1",
                         "explicit opt-in for a disabled temporary Windows firewall rule")
    def test_windows_accepts_and_reads_back_the_shipped_prefixes(self):
        ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
        script = r"""
$ErrorActionPreference='Stop'
$name='VMGate-Prefix-Test-'+[guid]::NewGuid().ToString('N')
$expected=@($env:VMGATE_TEST_PREFIXES -split ',')
try {
    $r=New-NetFirewallRule -PolicyStore PersistentStore -Name $name -DisplayName $name -Enabled False -Profile Any -Action Block -Direction Outbound -Protocol Any -RemoteAddress $expected
    $live=Get-NetFirewallRule -PolicyStore ActiveStore -Name $name
    if($live.Enabled -ne 'False'){throw 'Disabled test rule did not read back as disabled'}
    $addresses=($live|Get-NetFirewallAddressFilter).RemoteAddress
    if(Compare-Object $expected $addresses){throw 'Stored IPv6 prefixes differ from guest package'}
} finally {
    Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue|Remove-NetFirewallRule -ErrorAction Stop
}
"""
        env = {**os.environ, "VMGATE_TEST_PREFIXES": ",".join(self.prefixes)}
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp, "verify.ps1")
            file.write_text(script, encoding="utf-8-sig")
            completed = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                                        "RemoteSigned", "-File", str(file)],
                                       capture_output=True, env=env, timeout=60)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode(errors="replace"))
