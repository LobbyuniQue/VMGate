"""Run guest setup functions in Windows PowerShell with in-memory policy stores only."""
import os
from pathlib import Path
import subprocess
import unittest


GUEST = Path(__file__).resolve().parents[1] / "deploy" / "guest-windows.ps1"


@unittest.skipUnless(os.name == "nt", "Windows PowerShell guest deployment")
class GuestRecheckTest(unittest.TestCase):
    def run_fixture(self, scenario):
        ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
        result = subprocess.run(
            [str(ps), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", FIXTURE + scenario],
            env={**os.environ, "VMGATE_TEST_SCRIPT": str(GUEST)}, capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
        self.assertIn(b"passed", result.stdout)

    def test_offline_lock_and_receipt_order(self):
        self.run_fixture(r"""
# Resume after a simulated snapshot. A connected cable must still stop step 1.
$mock.state.stage='snapshot'
$errorText=MustFail {Bootstrap}
Require ($errorText.Contains('virtual cable disconnected') -and
         $mock.state.stage -eq 'snapshot' -and !$mock.receipt) 'accepted a connected cable'
$mock.adapters[0].Status='Disconnected'
Bootstrap
VerifyHold
Require ($mock.state.stage -eq 'held' -and !$mock.receipt) 'step 1 issued a receipt'
$errorText=MustFail {Prepare}
VerifyHold
Require ($errorText.Contains('Host-only') -and !$mock.receipt) 'step 2 accepted disconnected adapter'
$mock.adapters[0].Status='Up'
Prepare
Require ($mock.state.stage -eq 'installed' -and $mock.receipt.installed) 'missing step 2 receipt'
'passed'
""")

    def test_receipt_and_legacy_normalization(self):
        self.run_fixture(r"""
$before=[datetime]::UtcNow.AddSeconds(-1)
Prepare
$r=$mock.receipt
Require ($r.schema -eq 1 -and $r.installed -and $r.platform -eq 'Windows' -and
         $r.guestIp -eq $cfg.guest -and $r.listenIp -eq $cfg.gateway -and
         $r.listenPort -eq $cfg.port -and $r.pairingId -eq $cfg.pairingId) 'receipt schema'
Require ($r.checkedAt -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') 'UTC timestamp'
$stamp=[datetimeoffset]::Parse($r.checkedAt).UtcDateTime
Require ($stamp -ge $before -and $stamp -le [datetime]::UtcNow) 'timestamp outside verification window'
$active=$mock.rules.ActiveStore
$active[$keep].LocalAddress=$cfg.guest+'/32'
$active[$keep].RemoteAddress=$cfg.gateway+'/255.255.255.255'
$active[$keep].Protocol=6
$active['VMGate-Guest-UDP'].Protocol=17
$active['VMGate-Guest-OtherIPv4'].RemoteAddress=@('192.168.163.2 - 255.255.255.255','0.0.0.0-192.168.163.0')
$active['VMGate-Guest-Ports'].RemotePort='18444-65535,1-18442'
$active['VMGate-Guest-IPv6'].RemoteAddress=@('8000:0:0:0:0:0:0:0/1','::/1')
$mock.rules.PersistentStore['VMGate-Guest-IPv6'].RemoteAddress='::/0'
$mock.receipt=$null
Recheck
Require ($mock.receipt.installed -and !$active[$freeze]) 'equivalent filter was rejected'
$mock.edgeBackup=$false
$mock.receipt=$null
$errorText=MustFail {Recheck}
Require (!$mock.receipt -and !$active[$freeze] -and $mock.state.stage -eq 'installed') 'legacy upgrade'
Prepare
Require ($mock.edgeBackup -and $mock.receipt.installed) 'legacy retry'
foreach($port in 1,2,65534,65535){
 $cfg.port=$port
 $mock.state.stage='applying'
 Prepare
 Require ($mock.receipt.listenPort -eq $port) "port $port"
}
'passed'
""")

    def test_drift_locks_then_repair_rechecks_both_stores(self):
        self.run_fixture(r"""
Prepare
foreach($store in 'ActiveStore','PersistentStore'){
 foreach($case in 'profile','extraAllow','address','udp','tcp','v6','alias','service'){
  $rules=$mock.rules[$store]
  switch($case){
   'profile' {$mock.profiles[$store][0].DefaultOutboundAction='Allow'}
   'extraAllow' {$rules['extra']=[pscustomobject]@{Name='extra';Enabled='True';Action='Allow';Direction='Outbound'}}
   'address' {$rules['VMGate-Guest-OtherIPv4'].RemoteAddress='0.0.0.0-192.168.163.0'}
   'udp' {$rules['VMGate-Guest-UDP'].Protocol='TCP'}
   'tcp' {$rules['VMGate-Guest-Ports'].RemotePort='1-1024'}
   'v6' {$rules['VMGate-Guest-IPv6'].RemoteAddress='::/1'}
   'alias' {$rules[$keep].InterfaceAlias='different'}
   'service' {$rules['VMGate-Guest-UDP'].Service='specific'}
  }
  $errorText=MustFail {Recheck}
  AssertLocked "$store/$case"
  if($case -eq 'extraAllow' -and $store -eq 'ActiveStore'){
   # An effective non-local rule cannot be repaired by rewriting the local store.
   $errorText=MustFail {Prepare}
   AssertLocked 'non-local policy still in force'
   $rules.Remove('extra')
  }
  Prepare
  Require ($mock.receipt.installed -and $mock.state.stage -eq 'installed' -and !$rules[$freeze]) "repair $store/$case"
 }
}
'passed'
""")

    def test_adapter_dns_and_failure_after_hold_release(self):
        self.run_fixture(r"""
Prepare
$mock.bypass='<local>'
$errorText=MustFail {Recheck}
AssertLocked 'unexpected proxy bypass'
$mock.bypass=''
Prepare
$mock.dns=@('127.0.0.1','192.168.163.2')
$errorText=MustFail {Prepare}
AssertLocked 'installed Prepare'
Prepare
$mock.adapters+=@([pscustomobject]@{Name='extra';InterfaceGuid='other';Status='Up'})
$errorText=MustFail {Recheck}
AssertLocked 'second NIC'
$errorText=MustFail {Prepare}
AssertLocked 'still two NICs'
$mock.adapters=@($mock.adapters[0])
$mock.afterReleaseFault=$true
$errorText=MustFail {Prepare}
AssertLocked 'post-release verification'
$mock.afterReleaseFault=$false
Prepare
$mock.defaultRoute=$true
$errorText=MustFail {Recheck}
AssertLocked 'route'
$mock.defaultRoute=$false
Prepare
$mock.dns='192.168.163.2'
$mock.profiles.ActiveStore=$mock.profiles.ActiveStore[0..1]
$errorText=MustFail {Recheck}
Require ($errorText.Contains('Disconnect the virtual cable immediately') -and !$mock.receipt) 'unconfirmed hold must warn to disconnect'
'passed'
""")

    def test_export_failure_is_not_a_network_failure(self):
        self.run_fixture(r"""
$mock.readOnly=$true
foreach($action in {Prepare},{Recheck},{Prepare}){
 $errorText=MustFail $action
 Require ($errorText.Contains('receipt export failed') -and !$mock.receipt -and !$mock.rules.ActiveStore[$freeze] -and
          $mock.state.stage -eq 'installed') 'export failure locked healthy guest'
}
$mock.readOnly=$false
Recheck
Require $mock.receipt.installed 'retry export'
$mock.readOnly=$true
$mock.dns='192.168.163.2'
$errorText=MustFail {Recheck}
Require ($mock.rules.ActiveStore[$freeze] -and $mock.state.stage -eq 'applying' -and
         $errorText.Contains('Could not delete the old receipt')) 'read-only receipt prevented emergency hold'
'passed'
""")


FIXTURE = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Require($ok,$reason){if(!$ok){throw $reason}}
function MustFail($action){
 try{& $action}catch{return $_.Exception.Message}
 throw "Unexpected success: $action"
}
function AssertLocked($case){
 Require (!$mock.receipt -and $mock.state.stage -eq 'applying') "stale receipt or stage: $case"
 VerifyHold $true
}
$cfg=@{gateway='192.168.163.1';guest='192.168.163.20';port=18443;prefix=24;pairingId='unit-test'}
$group='VMGate Guest Boundary'
$keep='VMGate-Guest-Gateway'
$freeze='VMGate-Guest-Hold'
$stateFile='test-state'
$edgeFile='test-edge'
$stores='ActiveStore','PersistentStore'
$mock=@{
 state=[pscustomobject]@{stage='held';guid='test-guid';proxyKey='fake-proxy'}
 profiles=@{};rules=@{ActiveStore=@{};PersistentStore=@{}}
 adapters=@([pscustomobject]@{Name='Ethernet 1';InterfaceGuid='test-guid';Status='Up';ifIndex=8})
}
foreach($store in $stores){
 $mock.profiles[$store]=@(foreach($n in 'Private','Public','Domain'){
  [pscustomobject]@{Name=$n;Enabled='True';DefaultOutboundAction='Block';AllowLocalFirewallRules='NotConfigured'}
 })
}
function VmOnly {}
function Snapshot {throw 'The fixture already has a simulated snapshot'}
function LoadState {$mock.state}
function Test-Path($LiteralPath,$PathType){$LiteralPath -eq $stateFile -or ($LiteralPath -eq $edgeFile -and $mock.edgeBackup)}
function Stage($s,$value){$s.stage=$value}
function SaveReceipt($data){if($mock.readOnly){throw 'read only'};$mock.receipt=$data}
function RemoveReceipt {if($mock.readOnly){throw 'read only'};$mock.receipt=$null}
function NotifyProxy {}
function VerifyEdgePolicy {Require $mock.edgeBackup 'Edge policy missing'}
function ApplyEdgePolicy {$mock.edgeBackup=$true}
function Get-ItemProperty {[pscustomobject]@{ProxyEnable=1;ProxyOverride=$mock.bypass;ProxyServer="$($cfg.gateway):$($cfg.port)"}}
function Set-ItemProperty {}
function Remove-ItemProperty {}
function Get-NetAdapter {$mock.adapters}
function Get-NetRoute {if($mock.defaultRoute){[pscustomobject]@{DestinationPrefix='::/0'}}}
function Set-NetIPInterface {}
function Get-NetIPAddress {[pscustomobject]@{IPAddress=$cfg.guest;PrefixLength=$cfg.prefix;PrefixOrigin='Manual';AddressState='Preferred'}}
function Remove-NetIPAddress {process{}}
function New-NetIPAddress {}
function Set-DnsClientServerAddress($ServerAddresses){$mock.dns=$ServerAddresses}
function Get-DnsClientServerAddress($InterfaceIndex,$AddressFamily){
 Require ($InterfaceIndex -eq 8 -and $AddressFamily -eq 'IPv4') 'DNS query on wrong NIC'
 [pscustomobject]@{ServerAddresses=$mock.dns}
}
function Get-NetFirewallProfile($PolicyStore){$mock.profiles[$PolicyStore]}
function Set-NetFirewallProfile($Enabled,$DefaultOutboundAction){
 foreach($st in $stores){
  foreach($profile in $mock.profiles[$st]){
   $profile.Enabled=$Enabled
   $profile.DefaultOutboundAction=$DefaultOutboundAction
  }
 }
}
function New-NetFirewallRule($Name,$Group,$Direction,$Enabled,$Action,$Profile,$Protocol,
   $RemotePort='Any',$RemoteAddress,$LocalAddress='Any',$InterfaceAlias='Any',$PolicyStore){
 Require ($PolicyStore -eq 'PersistentStore') 'wrong policy store'
 foreach($st in $stores){
  $mock.rules[$st][$Name]=[pscustomobject]@{
   Name=$Name;Group=$Group;Direction=$Direction;Enabled=$Enabled;Action=$Action;Profile=$Profile
   Protocol=$Protocol;LocalPort='Any';RemotePort=$RemotePort;LocalAddress=$LocalAddress
   RemoteAddress=$RemoteAddress;InterfaceAlias=$InterfaceAlias;Program='Any';Service='Any'
  }
 }
}
function Get-NetFirewallRule($PolicyStore,$Name,$Action,$Direction,$Enabled){
 @($mock.rules[$PolicyStore].Values) | Where-Object {
  (!$Name -or $_.Name -eq $Name) -and (!$Action -or $_.Action -eq $Action) -and
  (!$Direction -or $_.Direction -eq $Direction) -and (!$Enabled -or $_.Enabled -eq $Enabled)
 }
}
function Remove-NetFirewallRule {process{
 foreach($st in $stores){$mock.rules[$st].Remove($_.Name)}
 if($_.Name -eq $freeze -and $mock.afterReleaseFault){$mock.dns='192.168.163.2'}
}}
function Disable-NetFirewallRule {process{
 foreach($st in $stores){if($mock.rules[$st][$_.Name]){$mock.rules[$st][$_.Name].Enabled='False'}}
}}
function Get-NetFirewallPortFilter {process{$_}}
function Get-NetFirewallAddressFilter {process{$_}}
function Get-NetFirewallInterfaceFilter {process{$_}}
function Get-NetFirewallApplicationFilter {process{$_}}
function Get-NetFirewallServiceFilter {process{$_}}

# Parse individual helpers only. Never execute the installer, elevation, registry or UI entry points.
$src=[IO.File]::ReadAllText($env:VMGATE_TEST_SCRIPT)
$tokens=$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($src,[ref]$tokens,[ref]$errors)
if($errors.Count){throw ($errors -join ' ')}
$helpers='Rule','Hold','AdapterFor','OtherIPv4Ranges','OtherTcpPorts','FilterSet','CheckProfiles',
         'CheckRule','CheckAdapter','Verify','VerifyHold','EnforceHold','DisableOutboundAllows',
         'LockAfterFailure','CheckAndExport','Recheck','Prepare','Bootstrap'
foreach($fn in $helpers){
 $node=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $fn},$true)
 foreach($call in $node.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true)){
  $name=$call.GetCommandName()
  if($name -match '-(Net|Dns|Item)'){
   $stub=Get-Item -LiteralPath ("Function:\"+$name) -ErrorAction SilentlyContinue
   Require ($stub -and !$stub.ModuleName) "missing mock $name"
  }
 }
 . ([scriptblock]::Create($node.Extent.Text))
}
"""


if __name__ == "__main__":
    unittest.main()
