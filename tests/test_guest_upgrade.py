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

    def test_builder_requires_next_number_in_both_channels_and_both_scripts(self):
        from runpy import run_path
        check=run_path(str(ROOT/"packaging/build.py"))["check_guest_release"]
        self.assertEqual(check(ROOT, kit.GUEST_RELEASES[-1]), kit.GUEST_BUILD)
        # Keep the synthetic G6 transitions anchored to the first G5 preview.
        ledger=kit.GUEST_RELEASES[:5]
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            deploy=root/"deploy"
            deploy.mkdir()
            def write(version_rows, win, linux):
                (deploy/"kit.py").write_text(f"GUEST_RELEASES = {version_rows!r}\n")
                (deploy/"guest-windows.ps1").write_text(f"$guestBuild={win}\n")
                (deploy/"linux-setup.sh").write_text(f"GUEST_BUILD = {linux}\n")
            n=len(ledger)+1
            for version in ("v1.3-rc.2","v1.3.2","v1.4"):
                with self.subTest(version=version):
                    for rows,win,linux in [(ledger,n-1,n-1),(ledger+(version,),n,n-1),
                                           (ledger+(version,),n-1,n),(ledger+(ledger[-1],version),n+1,n+1),
                                           (ledger[:-1]+(version,),n-1,n-1)]:
                        write(rows,win,linux)
                        with self.assertRaises(ValueError):
                            check(root,version)
                    write(ledger+(version,),n,n)
                    self.assertEqual(check(root,version),n)
            for version in ("v1.4-rc.1","v1.3-rc.3","v1.3.1-rc.2","v1.3.0"):
                with self.subTest(rejected=version):
                    write(ledger+(version,),n,n)
                    with self.assertRaises(ValueError):
                        check(root,version)

    def test_every_release_has_an_append_only_build_number(self):
        import ast
        tree=ast.parse((ROOT/"packaging/build.py").read_text(encoding="utf-8-sig"))
        version=next(n.value.value for n in tree.body if isinstance(n,ast.Assign)
                     and getattr(n.targets[0],"id","")=="VERSION")
        self.assertEqual(kit.GUEST_RELEASES[:5],("rc4-migration","v1.2-rc.5","v1.3","v1.3.1","v1.3-rc.1"))
        self.assertEqual(kit.GUEST_RELEASES[-1],version)
        self.assertEqual(len(set(kit.GUEST_RELEASES)),kit.GUEST_BUILD)


@unittest.skipUnless(os.name == "nt", "Windows PowerShell upgrade fixture")
class WindowsUpgrade(unittest.TestCase):
    def test_live_powershell_record_transition_without_network_changes(self):
        ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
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
