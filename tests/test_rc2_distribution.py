"""Packaging boundaries and the actual generated Windows read-only check script, offline."""
import importlib.util
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import settings
from deploy import kit


def load_build():
    spec = importlib.util.spec_from_file_location("vmgate_build", ROOT / "packaging/build.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Distribution(unittest.TestCase):
    def test_manifest_must_be_present_and_cannot_be_replaced_by_verification(self):
        spec = importlib.util.spec_from_file_location("vmgate_verify", ROOT / "packaging/verify.py")
        verifier = importlib.util.module_from_spec(spec)
        with patch.object(sys, "path", [str(ROOT/"packaging"), *sys.path]):
            spec.loader.exec_module(verifier)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            manifest = folder / "SHA256SUMS.txt"
            checksums = "0" * 64 + "  VMGate-Windows-x64.zip\n"
            with self.assertRaisesRegex(ValueError, "Missing SHA256SUMS"):
                verifier.check_manifest(folder, checksums)
            self.assertFalse(manifest.exists())
            verifier.check_manifest(folder, checksums, write_checksums=True)
            verifier.check_manifest(folder, checksums)
            for write in (False, True):
                with self.assertRaisesRegex(ValueError, "checksums have changed"):
                    verifier.check_manifest(folder, "1" + checksums[1:], write_checksums=write)
            self.assertEqual(manifest.read_bytes(), checksums.encode("ascii"))

    def test_workspace_default_and_pinned_file_list(self):
        build = load_build()
        workspace = ROOT.parent if ROOT.name == "00-源码" and ROOT.parent.name == "工作区" else ROOT / "工作区"
        self.assertTrue(build.output_folder().is_relative_to(workspace / "02-构建" / build.VERSION))
        for path in (ROOT, ROOT / "release", ROOT / "release" / "fake", ROOT / "备份区" / "fake"):
            with self.assertRaises(ValueError):
                build.output_folder(path)
        self.assertEqual(len(set(build.APP_FILES)), len(build.APP_FILES))
        for file in build.APP_FILES + build.DOCS:
            self.assertTrue((ROOT/file).is_file(), file)
            self.assertNotIn(Path(file).suffix, {".json", ".png", ".log", ".zip", ".exe"})
        self.assertIn("deploy/guest-check.ps1", build.APP_FILES)
        self.assertIn("profiles.py", build.APP_FILES)

    def test_managed_checkout_protects_real_backup_and_delivery_roots(self):
        build = load_build()
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp).resolve()
            work = project / "工作区"
            build.ROOT = work / "00-源码"
            target = work / "02-构建" / build.VERSION
            self.assertEqual(build.output_folder().parent, target)
            self.assertEqual(build.output_folder(target / "new"), target / "new")
            for path in [project/"备份区", project/"release", work/"04-发布", build.ROOT,
                         work/"02-构建"/"v1.3.1", target/".."/".."/".."/"备份区"]:
                with self.subTest(path=path), self.assertRaises(ValueError):
                    build.output_folder(path/"unused")
            self.assertFalse(list(project.iterdir()))

    def test_never_overwrite_an_existing_build_or_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            sentinel = target / "valuable-data"
            sentinel.write_bytes(b"original")
            build = load_build()
            with self.assertRaises(FileExistsError):
                build.build(target / "nonexistent.zip", target)
            self.assertEqual(sentinel.read_bytes(), b"original")
            self.assertEqual(list(target.iterdir()), [sentinel])


# Use an isolated synthetic adapter and in-memory responses only. The generated
# code is executed by Windows PowerShell. No live firewall or registry is touched.
POWERSHELL_STUBS = r"""
function Get-NetAdapter([switch]$Physical) {
 [pscustomobject]@{Name='Synthetic NIC';ifIndex=2;Status='Up'}
}
function Get-NetRoute($PolicyStore) {
 if($env:VMG_TEST_CASE -eq 'route'){[pscustomobject]@{DestinationPrefix='::/0'}}
}
function Get-NetIPAddress($InterfaceIndex,$AddressFamily) {
 [pscustomobject]@{IPAddress=$cfg.guest;PrefixLength=$cfg.prefix;AddressState='Preferred'}
}
function Get-NetFirewallProfile($PolicyStore) {
 foreach($name in 'Domain','Private','Public'){
  [pscustomobject]@{Name=$name;Enabled='True';DefaultOutboundAction='Block';AllowLocalFirewallRules='True'}
 }
}
function Get-NetFirewallRule($PolicyStore,$Name,$Action,$Direction,$Enabled,$ErrorAction) {
 if($Name -eq 'VMGate-Guest-Hold' -and $env:VMG_TEST_CASE -ne 'maintenance'){return}
 if(!$Name){$Name='VMGate-Guest-Gateway'}
 if($env:VMG_TEST_CASE -eq 'extra' -and $PolicyStore -eq 'ActiveStore' -and $Action -eq 'Allow'){
  [pscustomobject]@{Name='Unexpected'}
 }
 $a=if($Name -eq 'VMGate-Guest-Gateway'){'Allow'}else{'Block'}
 [pscustomobject]@{Group='VMGate Guest Boundary';Enabled='True';Profile='Any';Name=$Name;Direction='Outbound';Action=$a}
}
function Get-NetFirewallPortFilter {
 process {
  $ports=$protocol='Any'
  switch($_.Name){
    'VMGate-Guest-Gateway' {$ports=[string]$cfg.port;$protocol=6}
    'VMGate-Guest-UDP' {$protocol=17}
    'VMGate-Guest-Ports' {$protocol=6;$ports=OtherTcpPorts}
  }
  [pscustomobject]@{Protocol=$protocol;LocalPort='Any';RemotePort=$ports}
 }
}
function Get-NetFirewallAddressFilter {
 process {
  $local=$remote='Any'
  switch($_.Name){
    'VMGate-Guest-Gateway' {$local=$cfg.guest;$remote=$cfg.gateway}
    'VMGate-Guest-OtherIPv4' {$remote=OtherIPv4Ranges}
    'VMGate-Guest-IPv6' {$remote='::/0'}
    'VMGate-Guest-Ports' {$remote=$cfg.gateway}
  }
  [pscustomobject]@{LocalAddress=$local;RemoteAddress=$remote}
 }
}
function Get-NetFirewallInterfaceFilter {
 process {
  $i=if($_.Name -eq 'VMGate-Guest-Gateway'){'Synthetic NIC'}else{'Any'}
  [pscustomobject]@{InterfaceAlias=$i}
 }
}
function Get-NetFirewallApplicationFilter { process { [pscustomobject]@{Program='Any'} } }
function Get-NetFirewallServiceFilter { process { [pscustomobject]@{Service='Any'} } }
function Get-DnsClientServerAddress($InterfaceIndex,$AddressFamily) {
 [pscustomobject]@{ServerAddresses=@('127.0.0.1')}
}
function Get-ItemProperty($LiteralPath) {
 if($LiteralPath -notlike 'HKCU:*Internet Settings'){throw 'Unexpected key.'}
 [pscustomobject]@{ProxyEnable=1;ProxyServer="$($cfg.gateway):$($cfg.port)";ProxyOverride=($env:VMG_TEST_CASE -eq 'override')}
}
function Test-VMGateHead {
 if($args -notcontains '--head' -or $args -notcontains '--proxy' -or
     $args -notcontains "http://$($cfg.gateway):$($cfg.port)" -or
     $args -notcontains '--noproxy' -or $args -notcontains 'invalid.invalid'){throw 'Unexpected request.'}
 if(!$cfg.online){$global:LASTEXITCODE=7;return '000:000'}
 if($args -contains 'https://example.com/'){$global:LASTEXITCODE=0;return '200:200'}
 $global:LASTEXITCODE=56;return '403:000'
}
"""


@unittest.skipUnless(os.name == "nt", "Windows PowerShell required")
class GuestCheckScript(unittest.TestCase):
    def run_case(self, scenario, online=True, local_port=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zipped = kit.check_kit(settings.DEFAULT, "c"*32, online)
            with zipfile.ZipFile(io.BytesIO(zipped)) as z:
                (root / "check.json").write_bytes(z.read("check.json"))
                script = z.read("guest-check.ps1").decode("utf-8-sig")
            call = r'& "$env:SystemRoot\System32\curl.exe"'
            self.assertEqual(script.count(call), 1)
            script = POWERSHELL_STUBS + script.replace(call, "Test-VMGateHead")
            self.assertNotIn("curl.exe", script)
            self.assertNotRegex(script.lower(), r"\b(?:new|set|remove|disable|enable)-net")
            if not online:
                self.assertIsNotNone(local_port)
                check = "Test-LockedEntry $cfg.gateway $cfg.port"
                self.assertEqual(script.count(check), 1)
                script = script.replace(check, f"Test-LockedEntry '127.0.0.1' {local_port}")
            entry = root / "guest-check.ps1"
            entry.write_text(script, encoding="utf-8-sig")
            ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
            result = subprocess.run([str(ps), "-NoLogo","-NoProfile","-NonInteractive","-ExecutionPolicy",
                                     "RemoteSigned","-File",str(entry)], capture_output=True, timeout=30,
                                    env=dict(os.environ, VMG_TEST_CASE=scenario))
            path = root / "VMGate-Check-cccccccc.json"
            self.assertTrue(path.is_file(), (result.stdout,result.stderr))
            self.assertEqual(result.returncode, 0 if scenario == "ok" else 1, (result.stdout,result.stderr))
            return json.loads(path.read_text("utf-8"))

    def test_both_policy_stores_and_expected_tunnel_rejections(self):
        checked = self.run_case("ok")
        self.assertEqual(checked["gateway"], dict(connect=200, https=200, code=0))
        for key in ("cn", "hk", "mo"):
            self.assertEqual(checked[key], dict(connect=403, https=0, code=56))

    def test_lock_requires_closed_tcp_even_if_proxy_never_replies(self):
        # Run the actual PowerShell TCP check against a listener that never
        # reads or writes HTTP, and against the same local port while not listening.
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            port = server.getsockname()[1]
            for listening, outcome in [(False,"refused"),(True,"connected")]:
                if listening:
                    server.listen(1)
                checked = self.run_case("ok", False, port)
                self.assertEqual(checked["gateway"], {"tcp": outcome})
                self.assertIsNone(checked["cn"])
                self.assertIsNone(checked["hk"])
                self.assertIsNone(checked["mo"])
                if listening:
                    server.settimeout(3)
                    with server.accept()[0] as conn:
                        conn.settimeout(2)
                        self.assertEqual(conn.recv(1), b"")

    def test_no_outbound_probe_if_policy_invalid(self):
        for case in ("extra", "route", "override", "maintenance"):
            with self.subTest(case=case):
                checked = self.run_case(case)
                self.assertIsNone(checked["gateway"])
                self.assertFalse(all(checked[key] for key in ("dns","adapter","proxy","boundary")))
