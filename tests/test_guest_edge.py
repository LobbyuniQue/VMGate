"""Exercise the actual PowerShell deployment helpers with an in-memory registry."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


GUEST = Path(__file__).resolve().parents[1] / "deploy" / "guest-windows.ps1"


@unittest.skipUnless(os.name == "nt", "Windows PowerShell guest deployment")
class EdgePolicyTest(unittest.TestCase):
    def test_install_migrate_retry_and_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            test_env = dict(os.environ, VMGATE_TEST_SCRIPT=str(GUEST), VMGATE_TEST_STATE=temp)
            powershell = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
            result = subprocess.run([str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive",
                                     "-Command", FIXTURE], env=test_env, capture_output=True, timeout=40)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))


FIXTURE = r"""
$ErrorActionPreference = 'Stop'
$src = [IO.File]::ReadAllText($env:VMGATE_TEST_SCRIPT)
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($src,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$helpers = 'ReadEdgePolicy','WriteEdgePolicy','LoadEdgeBackup','ApplyEdgePolicy','VerifyEdgePolicy','RestoreEdgePolicy'
foreach($fn in $helpers){
 $node = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn},$true)
 . ([scriptblock]::Create($node.Extent.Text))
}
function Require($test,$message){if(!$test){throw $message}}
class FakeKey {
 [hashtable]$values = @{}
 [int]$ValueCount = 0
 [int]$SubKeyCount = 0
 [string[]] GetValueNames(){return [string[]]$this.values.Keys}
 [string] GetValueKind($name){return $this.values[$name].kind}
 [object] GetValue($name,$defaultValue,$options){return $this.values[$name].data}
 [void] SetValue($name,$data,$kind){
  $this.values[$name]=@{data=$data;kind=$kind.ToString()}
  $this.ValueCount=$this.values.Count
 }
 [void] DeleteValue($name,$shouldThrow){$this.values.Remove($name);$this.ValueCount=$this.values.Count}
 [void] Dispose(){}
}
class FakeBase {
 [FakeKey]$Key
 [FakeKey] OpenSubKey($path){return $this.Key}
 [FakeKey] OpenSubKey($path,$writable){return $this.Key}
 [FakeKey] CreateSubKey($path){if(!$this.Key){$this.Key=[FakeKey]::new()};return $this.Key}
 [void] DeleteSubKey($path,$shouldThrow){$this.Key=$null}
 [void] Dispose(){}
}
$baseFixture = [FakeBase]::new()
function EdgeHive {return $baseFixture}
$edgeValue = 'EncryptedClientHelloEnabled'
$edgePath = 'SOFTWARE\Policies\Microsoft\Edge'
$stateDir = $env:VMGATE_TEST_STATE
$edgeFile = Join-Path $stateDir 'edge-ech.json'
# Undo from an older untouched kit has no baseline and must leave any existing policy alone.
$k=$baseFixture.CreateSubKey($edgePath);$k.SetValue($edgeValue,1,'DWord')
RestoreEdgePolicy
Require (($k.GetValue($edgeValue,$null,$null)) -eq 1) 'legacy undo changed current policy'

foreach($case in 'keyAbsent','valueAbsent','otherPolicy','subkey','enabled','disabled','string','expand','multi','bytes','qword'){
 $baseFixture.Key=$null
 if($case -notin 'keyAbsent','otherPolicy','subkey'){
  $k=$baseFixture.CreateSubKey($edgePath)
  switch($case){
   'enabled' {$k.SetValue($edgeValue,1,'DWord')}
   'disabled' {$k.SetValue($edgeValue,0,'DWord')}
   'string' {$k.SetValue($edgeValue,'','String')}
   'expand' {$k.SetValue($edgeValue,'%TEMP%','ExpandString')}
   'multi' {$k.SetValue($edgeValue,[string[]]@('a','b'),'MultiString')}
   'bytes' {$k.SetValue($edgeValue,[byte[]]@(0,255),'Binary')}
   'qword' {$k.SetValue($edgeValue,([long]::MaxValue),'QWord')}
  }
 }
 $before=(ReadEdgePolicy)|ConvertTo-Json -Compress
 ApplyEdgePolicy
 $record=[IO.File]::ReadAllText($edgeFile)
 Require ($baseFixture.Key.GetValueKind($edgeValue) -eq 'DWord') 'missing DWORD'
 Require (($baseFixture.Key.GetValue($edgeValue,$null,$null)) -eq 0) 'wrong DWORD value'
 $baseFixture.Key.SetValue($edgeValue,1,'DWord')
 $denied=$false;try{VerifyEdgePolicy}catch{$denied=$true}
 Require $denied 'drift was not detected'
 ApplyEdgePolicy
 Require ($record -ceq [IO.File]::ReadAllText($edgeFile)) 'migration overwrote the recovery baseline'
 if($case -eq 'otherPolicy'){$baseFixture.Key.SetValue('ExistingPolicy',42,'DWord')}
 if($case -eq 'subkey'){$baseFixture.Key.SubKeyCount=1}
 RestoreEdgePolicy
 if($case -in 'otherPolicy','subkey'){
  Require ($null -ne $baseFixture.Key) 'unrelated Edge settings were deleted'
  Require ($baseFixture.Key.GetValueNames() -notcontains $edgeValue) 'orphan ECH policy'
 }else{
  $after=(ReadEdgePolicy)|ConvertTo-Json -Compress
  Require ($before -ceq $after) ("failed to restore original policy for " + $case)
 }
 [IO.File]::Delete($edgeFile)
}
"""
