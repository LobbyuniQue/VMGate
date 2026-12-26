"""Guest upgrades operate on synthetic records. Never change the host firewall."""
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from deploy import kit

CONFIG = dict(listenIp="192.168.100.1", guestIp="192.168.100.10", listenPort=3333,
              pairingId="next-deployment", upstream={"password":"NOT_FOR_GUEST"})


class GuestPackages(unittest.TestCase):
    def archive(self, raw):
        z=zipfile.ZipFile(io.BytesIO(raw))
        self.addCleanup(z.close)
        self.assertIsNone(z.testzip())
        self.assertFalse(any(b"NOT_FOR_GUEST" in z.read(k) for k in z.namelist()))
        return z

    def test_removal_matches_setup_and_remains_separate(self):
        setup=self.archive(kit.build_kit(CONFIG))
        removal=self.archive(setup.read(kit.REMOVAL_ZIP))
        exported=self.archive(kit.removal_kit(CONFIG))
        self.assertEqual(set(removal.namelist()),
                         {"guest-remove.ps1","Windows-Remove.cmd","linux-remove.sh","gateway.json","README.txt"})
        for key in removal.namelist():
            self.assertEqual(removal.read(key), exported.read(key))
        spec=json.loads(setup.read("gateway.json"))
        self.assertEqual(spec["guestBuild"], kit.GUEST_BUILD)
        self.assertFalse(spec["removalOnly"])
        self.assertEqual(json.loads(removal.read("gateway.json")),dict(spec,removalOnly=True))
        self.assertNotIn(b"function Undo",setup.read("guest-windows.ps1"))
        self.assertNotIn(b"Button 'Restore'",setup.read("guest-windows.ps1"))
        self.assertIn(b"$removalOnly=$true",removal.read("guest-remove.ps1"))
        self.assertIn(b"guest-remove.ps1",removal.read("Windows-Remove.cmd"))
        self.assertNotIn(b"Button '1.",removal.read("guest-remove.ps1"))
        self.assertIn(b"REMOVAL_ONLY = True",removal.read("linux-remove.sh"))
        self.assertIn(b"REMOVAL_ONLY = False",setup.read("linux-setup.sh"))
        self.assertNotIn(b"\r",removal.read("linux-remove.sh"))

    def test_host_previews_reuse_guest_and_preserve_release_order(self):
        from runpy import run_path
        build = run_path(str(ROOT/"packaging/build.py"))
        check = build["checked_ledger"]
        guests = build["G6_HISTORY"]
        self.assertEqual(check(ROOT, build["VERSION"])[0], kit.GUEST_BUILD)
        self.assertEqual(kit.GUEST_RELEASES[:6], guests)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            deploy = root/"deploy"
            deploy.mkdir()
            for name in build["G6_FILES"]:
                (deploy/name).write_bytes((ROOT/"deploy"/name).read_bytes())

            def write(hosts, ledger=guests):
                (root/"host_version.py").write_text(f"HOST_RELEASES = {hosts!r}\n", encoding="utf-8")
                (deploy/"kit.py").write_text(f"GUEST_RELEASES = {ledger!r}\n", encoding="utf-8")

            previews = guests[2:] + ("v1.3-rc.3", "v1.3-rc.4")
            write(previews)
            self.assertEqual(check(root, previews[-1]), (6, "v1.3.1", "1.3.1.4"))
            for wrong in (guests[:-1], guests + (previews[-1],), guests[:-1] + (previews[-1],)):
                write(previews, wrong)
                with self.assertRaises(ValueError):
                    check(root, previews[-1])
            for wrong in ("v1.3-rc.6", "v1.4-rc.1", "v1.3.1-rc.5", "v1.3.0"):
                write(previews + (wrong,))
                with self.assertRaises(ValueError):
                    check(root, wrong)
            write(previews)
            for name in ("guest-windows.ps1", "linux-setup.sh", "Observer.cs"):
                original = (deploy/name).read_bytes()
                (deploy/name).write_bytes(original + b"\n")
                with self.assertRaisesRegex(ValueError, "frozen G6"):
                    check(root, previews[-1])
                (deploy/name).write_bytes(original)
            # v1.4.0 adds an independent Windows kit. The classic ledger stays
            # frozen, even when the stable tag omits the trailing zero.
            for tag in ("v1.4", "v1.4.0"):
                write(previews + (tag,))
                self.assertEqual(check(root, tag), (6, tag, "1.4.0.0"))
                write(previews + (tag, "v1.4-rc.1"))
                self.assertEqual(check(root, "v1.4-rc.1"), (6, tag, "1.4.0.1"))
                write(previews + (tag,), guests + (tag,))
                with self.assertRaises(ValueError):
                    check(root, tag)
            patched = previews + ("v1.4.0", "v1.4.1")
            write(patched)
            self.assertEqual(check(root, "v1.4.1"), (6, "v1.4.1", "1.4.1.0"))
            write(patched + ("v1.4-rc.1",))
            self.assertEqual(check(root, "v1.4-rc.1"), (6, "v1.4.1", "1.4.1.1"))
            write(patched, guests + ("v1.4.1",))
            with self.assertRaises(ValueError):
                check(root, "v1.4.1")
            # The integrated Workstation mode introduces no guest payload.
            for tag in ("v1.5", "v1.5.0"):
                write(patched + (tag,))
                self.assertEqual(check(root, tag), (6, tag, "1.5.0.0"))
                write(patched + (tag, "v1.5-rc.1"))
                self.assertEqual(check(root, "v1.5-rc.1"), (6, tag, "1.5.0.1"))
                write(patched + (tag,), guests + (tag,))
                with self.assertRaises(ValueError):
                    check(root, tag)
            # Promoting the host engine must preserve the classic G6 ledger and kit.
            engine = patched + ("v1.5.0", "v1.5-rc.1", "v1.5-rc.2")
            for tag in ("v1.6", "v1.6.0"):
                write(engine + (tag,))
                self.assertEqual(check(root, tag), (6, tag, "1.6.0.0"))
                write(engine + (tag, "v1.6-rc.1"))
                self.assertEqual(check(root, "v1.6-rc.1"), (6, tag, "1.6.0.1"))
                write(engine + (tag,), guests + (tag,))
                with self.assertRaises(ValueError):
                    check(root, tag)
            # Simulate a future classic Guest advance, then a host-only RC.
            for stable, preview in (("v1.3.2", "v1.3-rc.5"), ("v1.7", "v1.7-rc.1")):
                write(previews + (stable,), guests + (stable,))
                (deploy/"guest-windows.ps1").write_text("$guestBuild=7\n")
                (deploy/"linux-setup.sh").write_text("GUEST_BUILD = 6\n")
                with self.assertRaises(ValueError):
                    check(root, stable)
                (deploy/"linux-setup.sh").write_text("GUEST_BUILD = 7\n")
                self.assertEqual(check(root, stable)[0], 7)
                write(previews + (stable,preview), guests + (stable,))
                self.assertEqual(check(root, preview)[:2], (7,stable))


@unittest.skipUnless(os.name == "nt", "Windows PowerShell upgrade fixture")
class WindowsUpgrade(unittest.TestCase):
    def test_live_powershell_record_transition_without_network_changes(self):
        ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
        # The packaged script may be read directly from a read-only test disc.
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory, "fixture.ps1")
            fixture.write_text(WINDOWS.replace("@BUILD@",str(kit.GUEST_BUILD)), encoding="utf-8-sig")
            result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-ExecutionPolicy",
                                     "RemoteSigned", "-File", str(fixture),
                                     str(ROOT / "deploy/guest-windows.ps1")],
                                    text=True, capture_output=True, errors="replace", timeout=45)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("guest-upgrade-passed", result.stdout)


WINDOWS = r"""
param($source)
$ErrorActionPreference='Stop'
$parse=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$parse)
if($parse){throw $parse[0]}
$names='Get-SetupStep','Read-GuestVersion','Assert-SameEndpoint','Assert-GuestOwner','LoadState','Assert-UpgradeTarget',
 'Convert-GuestRecord','Get-GuestDigest','Write-GuestRecord','Update-Guest','Assert-RemovalTarget','Undo'
foreach($fn in $ast.FindAll({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)){
 if($fn.Name -in $names){. ([scriptblock]::Create($fn.Extent.Text))}
}
$currentBuild=$guestBuild=@BUILD@
$cfg=[pscustomobject]@{guest='192.168.100.10';gateway='192.168.100.1';port=3333;prefix=24;pairingId='next-deployment'}
$kitRoot=$PSScriptRoot;$stateDir=$PSScriptRoot;$stateFile=Join-Path $stateDir 'state.json'
$policy=Join-Path $stateDir 'firewall.wfw';$edgeFile=Join-Path $stateDir 'edge-ech.json'
$who=[Security.Principal.WindowsIdentity]::GetCurrent()
$sid=$who.User.Value
$pk="Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$previous=[pscustomobject]@{stage='installed';guid='original';dhcp='Enabled';ips=@();dns='';proxyKey=$pk;proxy=[pscustomobject]@{ProxyEnable=0;ProxyServer='saved'};pairing='legacy';guest=$cfg.guest;gateway=$cfg.gateway;port=3333}
$previous|ConvertTo-Json -Depth 8 |Set-Content -LiteralPath $stateFile -Encoding UTF8
'firewall'|Set-Content -LiteralPath $policy;'edge'|Set-Content -LiteralPath $edgeFile
$sim=@{called='';fail=$false;cable='Up';removed=$false}
function VmOnly {[pscustomobject]@{UserName=$who.Name}}
function ReadProtectedState {Get-Content -LiteralPath $stateFile -Raw -Encoding UTF8|ConvertFrom-Json}
function Get-NetAdapter([switch]$Physical){[pscustomobject]@{Status=$sim.cable;InterfaceGuid='original'}}
function AdapterFor($s){if($s.guid -ne 'original'){throw 'wrong adapter'};Get-NetAdapter}
function CheckAdapter($a){if($a.Status -ne 'Up'){throw 'offline'}}
function RemoveReceipt {$sim.called+='D'}
function Verify($s,$hold,$legacy){$sim.called+='V';if($sim.fail){throw 'profile failed'}}
function VerifyHold($allow){$sim.called+='H'}
function LockAfterFailure($s,$reason){$sim.called+='L';throw $reason}
function CheckAndExport($s,$mode){if($mode -ne 'check'){throw 'unexpected repair'};$sim.called+='C'}
function MustFail($fn,[string]$expect){
 try{& $fn|Out-Null}catch{if($_.Exception.Message -match $expect){return};throw}
 throw "Expected rejection: $expect"
}
function Require($ok,$name){if(!$ok){throw $name}}
$before=(Get-GuestDigest $stateFile);$fw=(Get-GuestDigest $policy)
Require ((Get-SetupStep $null 0) -eq 'lock') 'new guest should start offline'
Require ((Get-SetupStep $previous 0) -eq 'update') 'legacy guest needs update'
$view=[pscustomobject]@{stage='held';bindingId=$cfg.pairingId}
Require ((Get-SetupStep $view $currentBuild) -eq 'finish') 'held guest needs step 2'
$view.stage='applying'
Require ((Get-SetupStep $view $currentBuild) -eq 'finish') 'repair target'
$view.stage='installed'
Require ((Get-SetupStep $view $currentBuild) -eq 'check') 'installed guest needs new receipt'
Require ((Get-SetupStep $view ($currentBuild-1)) -eq 'update') 'older guest needs update'
$view.bindingId='different'
Require ((Get-SetupStep $view $currentBuild) -eq 'update') 're-pair target'
MustFail {LoadState} 'Update'
$cfg.port=3334;MustFail {Update-Guest} 'port changed';$cfg.port=3333
$sim.cable='Disconnected';MustFail {Update-Guest} 'offline';$sim.cable='Up'
$orig=Join-Path $PSScriptRoot 'previous-gateway.json'
$cfg|ConvertTo-Json|Set-Content -LiteralPath $orig
MustFail {Update-Guest} 'Original kit'
Remove-Item -LiteralPath $orig
$sim.fail=$true;MustFail {Update-Guest} 'profile failed'
Require ($sim.called -ceq 'VL') 'verify must fail closed'
Require ((Get-GuestDigest $stateFile) -ceq $before) 'invalid upgrade wrote state'
$sim.fail=$false;$sim.called=''
Require (Update-Guest) 'upgrade'
Require ($sim.called -ceq 'VDC') 'verify then clear stale receipt then recheck'
$updated=LoadState
Require ($updated.bindingId -ceq $cfg.pairingId -and $updated.guestBuild -eq $guestBuild -and !$updated.PSObject.Properties['pairing']) 'old installer must fail'
Require ($updated.proxy.ProxyServer -ceq 'saved' -and $updated.guid -eq 'original' -and $updated.dhcp -eq 'Enabled' -and (Get-GuestDigest $policy) -ceq $fw) 'initial baseline was lost'
foreach($oldBuild in 1..($currentBuild-1)){
 $sim.called='';$older=ReadProtectedState;$older.guestBuild=$oldBuild
 $older|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $stateFile -Encoding UTF8
 Require (Update-Guest) 'older version upgrade'
 Require ($sim.called -ceq 'VDC' -and (LoadState).guestBuild -eq $currentBuild) 'previous release must upgrade without re-pair'
}
$sim.called='';Require (Update-Guest) 'idempotent check';Require ($sim.called -ceq 'C') 'repeat wrote state'
$cfg.pairingId='another-id';MustFail {LoadState} 'Update';Require (Update-Guest) 're-pair'
$updated=LoadState
$after=(Get-GuestDigest $stateFile)
foreach($oldBuild in 1..($currentBuild-1)){
 $guestBuild=$oldBuild;MustFail {LoadState} 'Downgrade';MustFail {Update-Guest} 'Downgrade'
 MustFail {Assert-RemovalTarget $updated} 'Downgrade'
}
$guestBuild=$currentBuild;MustFail {Assert-RemovalTarget $updated} 'Disconnect'
$sim.cable='Disconnected';Assert-RemovalTarget $updated
$cfg.pairingId='ANOTHER-ID';MustFail {Assert-RemovalTarget $updated} 'removal package'
$cfg.pairingId='another-id';$guestBuild=$currentBuild+1;MustFail {Assert-RemovalTarget $updated} 'removal package'
MustFail {Write-GuestRecord $updated 'stale'} 'changed during'
Require ((Get-GuestDigest $stateFile) -ceq $after) 'rejected change wrote state'
$guestBuild=$currentBuild;$updated.guestBuild=$currentBuild-1;$updated.stage='held';$updated |ConvertTo-Json -Depth 8|Set-Content -LiteralPath $stateFile -Encoding UTF8
$sim.called='';Require (!(Update-Guest)) 'maintenance stage';Require ($sim.called -ceq 'HDH') 'maintenance was released'
Require ((LoadState).guestBuild -eq $currentBuild) 'held version was not migrated'
$updated.guestBuild=-1;MustFail {Read-GuestVersion $updated} 'Unrecognized'
$updated.guestBuild='3';MustFail {Read-GuestVersion $updated} 'Unrecognized'
$updated.guestBuild=3;$updated|Add-Member -NotePropertyName pairing -NotePropertyValue 'mixed'
MustFail {Read-GuestVersion $updated} 'Unrecognized'
# Only the installer coordinator runs here. System actions are stand-ins.
function EnforceHold {$sim.called+='H'}
function Restore-GuestNetwork($s,$a){$sim.called+='N'}
function Restore-GuestFirewall {$sim.called+='F';if($sim.fail){throw 'firewall mock'}}
$stageFile=Join-Path $stateDir 'stages.log'
$s=ReadProtectedState;$s.stage='installed'
$s|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $stateFile -Encoding UTF8
$sim.called='';$removalOnly=$false;MustFail {Undo} 'dedicated'
$removalOnly=$true;$sim.cable='Up';MustFail {Undo} 'Disconnect'
Require (!$sim.called) 'uninstall ran with the cable connected'
$sim.cable='Disconnected'
$s.proxyKey='other-user'
$s|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $stateFile -Encoding UTF8
$other=Get-GuestDigest $stateFile
MustFail {Undo} 'same desktop account'
MustFail {LoadState} 'same desktop account'
MustFail {Update-Guest} 'same desktop account'
Require (!$sim.called -and (Get-GuestDigest $stateFile) -ceq $other) 'wrong user wrote recovery state'
$s.proxyKey=$pk
$s|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $stateFile -Encoding UTF8
$sim.fail=$true
MustFail {Undo} 'maintenance block'
Require ($sim.called -ceq 'HNFH' -and (ReadProtectedState).removing) 'restore failure must reapply hold and preserve journal'
Require ((Get-GuestDigest $policy) -ceq $fw) 'failed removal discarded firewall backup'
$removalOnly=$false;MustFail {LoadState} 'interrupted';MustFail {Update-Guest} 'interrupted'
$removalOnly=$true;$sim.fail=$false;$sim.called='';Undo
Require ($sim.called -ceq 'HNFD') 'resume without revalidating removal'
Require (!(Test-Path $stateFile) -and !(Test-Path $policy)) 'completed removal left a partial record'
'guest-upgrade-passed'
"""
