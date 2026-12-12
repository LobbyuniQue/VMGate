param([switch]$Elevated)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
function Tell($s,$title='VMGate'){[void][Windows.Forms.MessageBox]::Show([string]$s,$title,'OK','Information')}
function Agree($s){[Windows.Forms.MessageBox]::Show($s,'VMGate','YesNo','Warning',[Windows.Forms.MessageBoxDefaultButton]::Button2) -eq 'Yes'}
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if(!$principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)){
 if($Elevated){throw 'Run setup as a local administrator in the guest.'}
 Start-Process -FilePath "$PSHOME\powershell.exe" -Verb RunAs -ArgumentList ('-NoProfile -STA -ExecutionPolicy RemoteSigned -File "'+$PSCommandPath+'" -Elevated')
 exit
}
$cfg=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'gateway.json') -Raw -Encoding UTF8|ConvertFrom-Json
function ValidateManifest {
 $p=[int]$cfg.port;$bits=[int]$cfg.prefix
 $ga=[ipaddress]$cfg.gateway;$ca=[ipaddress]$cfg.guest
 if($ga.AddressFamily -ne 'InterNetwork' -or $ca.AddressFamily -ne 'InterNetwork' -or $ga.ToString() -cne $cfg.gateway -or $ca.ToString() -cne $cfg.guest -or $ga.Equals($ca) -or $p -lt 1 -or $p -gt 65535 -or $bits -lt 8 -or $bits -gt 30 -or $cfg.pairingId -notmatch '^[a-zA-Z0-9_-]{1,128}$'){throw 'Invalid address or pairing ID in the guest setup kit.'}
 $a=$ga.GetAddressBytes();$b=$ca.GetAddressBytes()
 if(!($a[0] -eq 10 -or ($a[0] -eq 172 -and $a[1] -ge 16 -and $a[1] -le 31) -or ($a[0] -eq 192 -and $a[1] -eq 168))){throw 'The gateway must have a private IPv4 address (RFC 1918).'}
 [array]::Reverse($a);[array]::Reverse($b);$size=[math]::Pow(2,32-$bits)
 $x=[bitconverter]::ToUInt32($a,0);$y=[bitconverter]::ToUInt32($b,0)
 if([math]::Floor($x/$size) -ne [math]::Floor($y/$size) -or ($x%$size) -in 0,($size-1) -or ($y%$size) -in 0,($size-1)){throw 'Use valid host addresses on the same isolated subnet.'}
}
ValidateManifest
$receipt=Join-Path $PSScriptRoot 'VMGate-Receipt.json'
$stateDir=Join-Path $env:ProgramData 'VMGate-Guest'
$stateFile=Join-Path $stateDir 'state.json'
$stageFile=Join-Path $stateDir 'stages.log'
$edgeFile=Join-Path $stateDir 'edge-ech.json'
$edgePath='SOFTWARE\Policies\Microsoft\Edge'
$edgeValue='EncryptedClientHelloEnabled'
$policy=Join-Path $stateDir 'firewall.wfw'
$group='VMGate Guest Boundary'
$keep='VMGate-Guest-Gateway'
$freeze='VMGate-Guest-Hold'
function VmOnly {
 $pc=Get-CimInstance Win32_ComputerSystem
 if($pc.PartOfDomain){throw 'This installer does not support domain-managed guests.'}
 if(("$($pc.Manufacturer) $($pc.Model)" -notmatch 'VMware|VirtualBox|QEMU|KVM|Microsoft Corporation Virtual Machine|Xen|Parallels|innotek|OpenStack|oVirt|Nutanix') -or @(Get-NetAdapter|Where-Object InterfaceDescription -match '^VMware Virtual Ethernet Adapter for VMnet').Count){throw 'Run this installer only on the desktop of the target virtual machine.'}
 $pc
}
function ProtectDir {
 if(Test-Path -LiteralPath $stateDir){throw 'A previous deployment or recovery record exists. Restore the original settings first.'}
 $null=New-Item -Path $stateDir -ItemType Directory
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetAccessRuleProtection($true,$false)
 foreach($sid in 'S-1-5-32-544','S-1-5-18'){
  $id=New-Object Security.Principal.SecurityIdentifier($sid)
  $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($id,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
 }
 $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
 Set-Acl -LiteralPath $stateDir -AclObject $acl
}
function SaveReceipt($data){
 $tmp=Join-Path $PSScriptRoot ('.vmgate-'+[guid]::NewGuid()+'.tmp')
 try{
  [IO.File]::WriteAllText($tmp,($data|ConvertTo-Json),[Text.UTF8Encoding]::new($false))
  Move-Item -LiteralPath $tmp -Destination $receipt -Force
 }finally{if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
}
function LoadState {
 if(!(Test-Path -LiteralPath $stateFile -PathType Leaf)){throw 'No setup record was found on this guest.'}
 $trusted=@('S-1-5-32-544','S-1-5-18',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
 $files=@($stateDir,$stateFile,$policy)
 foreach($extra in $stageFile,$edgeFile){if(Test-Path -LiteralPath $extra){$files+=@($extra)}}
 foreach($path in $files){
  $item=Get-Item -Force -LiteralPath $path
  if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'The recovery path contains a reparse point.'}
  $acl=Get-Acl -LiteralPath $path
  if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'Could not verify the owner of the recovery record.'}
  if($path -eq $stateDir -and !$acl.AreAccessRulesProtected){throw 'The recovery folder must have inheritance disabled.'}
  foreach($entry in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
   if($entry.AccessControlType -eq 'Allow' -and $entry.IdentityReference.Value -notin $trusted){throw 'An unexpected account has access to the recovery record. Review its permissions on this guest.'}
  }
 }
 $s=Get-Content -LiteralPath $stateFile -Raw -Encoding UTF8|ConvertFrom-Json
 if(Test-Path -LiteralPath $stageFile){
  $records=[regex]::Matches([IO.File]::ReadAllText($stageFile),'(?m)^(held|applying|installed)\r?$')
  if($records.Count){$s.stage=$records[$records.Count-1].Groups[1].Value}
 }
 if($s.pairing -ne $cfg.pairingId -or $s.guest -ne $cfg.guest -or $s.gateway -ne $cfg.gateway -or $s.port -ne $cfg.port){throw 'Use the same setup kit that you used to install VMGate.'}
 $s
}
function Rule($name,$action,$proto='Any',$ports='Any',$addr='Any',$alias='Any'){
 $params=@{Name=$name;DisplayName=$name;Group=$group;Direction='Outbound';Profile='Any';Enabled='True';Action=$action;Protocol=$proto;RemoteAddress=$addr;PolicyStore='PersistentStore'}
 if($proto -in 'TCP','UDP'){$params.RemotePort=$ports}
 if($alias -ne 'Any'){$params.InterfaceAlias=$alias;$params.LocalAddress=$cfg.guest}
 try{New-NetFirewallRule @params|Out-Null}
 catch{throw ("Could not create firewall rule {0}. {1}" -f $name,$_.Exception.Message)}
}
function Hold {
 $r=Get-NetFirewallRule -Name $freeze -PolicyStore PersistentStore -ErrorAction SilentlyContinue
 if(!$r){Rule $freeze Block}
 elseif($r.Group -ne $group){throw 'The temporary isolation rule name is already in use.'}
}
function RemoveReceipt {if(Test-Path -LiteralPath $receipt){Remove-Item -LiteralPath $receipt -Force}}
function AdapterFor($s){
 $n=@(Get-NetAdapter | Where-Object {([string]$_.InterfaceGuid) -eq $s.guid})
 if($n.Count -ne 1){throw 'Could not identify the original guest network adapter.'}
 $n[0]
}
function OtherIPv4Ranges {
 $bytes=([ipaddress]$cfg.gateway).GetAddressBytes();[array]::Reverse($bytes)
 $ipn=[BitConverter]::ToUInt32($bytes,0)
 function Addr([uint32]$n){$b=[BitConverter]::GetBytes($n);[array]::Reverse($b);([ipaddress]::new($b)).ToString()}
 @("0.0.0.0-$(Addr ($ipn-1))","$(Addr ($ipn+1))-255.255.255.255")
}
function OtherTcpPorts {
 $port=[int]$cfg.port
 if($port -eq 2){'1'}elseif($port -gt 2){"1-$($port-1)"}
 if($port -eq 65534){'65535'}elseif($port -lt 65534){"$($port+1)-65535"}
}
function FilterSet($values){
 # NetSecurity may reorder ranges, expand IPv6, or return an exact IPv4 address as a /32.
 $parts=foreach($value in $values){
  foreach($part in ([string]$value -split ',')){
   $v=$part.Trim() -replace '\s*-\s*','-'
   if($v -match '^([0-9a-f:]+)/(0|1)$'){$v=([ipaddress]$Matches[1]).ToString()+'/'+$Matches[2]}
   if($v -match '^([0-9.]+)/(32|255\.255\.255\.255)$'){$v=$Matches[1]}
   if($v -match '^(\d+)-\1$'){$v=$Matches[1]}
   $v
  }
 }
 (@($parts|Sort-Object) -join ',')
}
function CheckProfiles($store){
 $profiles=@(Get-NetFirewallProfile -PolicyStore $store)
 if(($profiles.Name|Sort-Object) -join ',' -ne 'Domain,Private,Public' -or
    @($profiles|Where-Object {$_.Enabled -ne 'True' -or $_.DefaultOutboundAction -ne 'Block' -or $_.AllowLocalFirewallRules -eq 'False'}).Count){
  throw "$store requires all three firewall profiles to be enabled with outbound traffic blocked by default and local rules allowed."
 }
}
function CheckRule($store,$name,$action,$proto='Any',$ports='Any',$addr='Any',$alias='Any'){
 $rules=@(Get-NetFirewallRule -PolicyStore $store -Name $name)
 $r=$rules[0]
 if($rules.Count -ne 1 -or $r.Group -ne $group -or $r.Enabled -ne 'True' -or $r.Direction -ne 'Outbound' -or $r.Action -ne $action -or $r.Profile -ne 'Any'){
  throw "$store has a missing or incorrectly configured outbound rule named $name."
 }
 $p=$r|Get-NetFirewallPortFilter;$ad=$r|Get-NetFirewallAddressFilter;$int=$r|Get-NetFirewallInterfaceFilter
 $app=$r|Get-NetFirewallApplicationFilter;$svc=$r|Get-NetFirewallServiceFilter
 $local=if($alias -eq 'Any'){'Any'}else{$cfg.guest}
 $protocol=[string]$p.Protocol
 $numbers=@{'6'='TCP';'17'='UDP';'256'='Any'}
 if($numbers.ContainsKey($protocol)){$protocol=$numbers[$protocol]}
 $remote=FilterSet $ad.RemoteAddress
 if($name -eq 'VMGate-Guest-IPv6' -and $remote -eq '::/0'){$remote=FilterSet @('::/1','8000::/1')}
 if($protocol -ne $proto -or (FilterSet $p.LocalPort) -ne 'Any' -or (FilterSet $p.RemotePort) -ne (FilterSet $ports) -or
    (FilterSet $ad.LocalAddress) -ne $local -or $remote -ne (FilterSet $addr) -or
    (@($int.InterfaceAlias) -join ',') -ne $alias -or $app.Program -ne 'Any' -or $svc.Service -ne 'Any'){
  throw "$store rule $name has incorrect address, port, protocol, interface or application filters."
 }
}
function CheckAdapter($a){
 if($a.Status -ne 'Up' -or @(Get-NetAdapter|Where-Object Status -eq 'Up').Count -ne 1 -or @(Get-NetAdapter -Physical).Count -ne 1){
  throw 'Use a single network adapter and reconnect the original Host-only adapter.'
 }
 if(@(Get-NetRoute -PolicyStore ActiveStore |Where-Object DestinationPrefix -in '0.0.0.0/0','::/0').Count){throw 'An unexpected default route is active.'}
}
function Verify($s,[bool]$allowHold,[bool]$pendingEdgeUpgrade=$false){
 $a=AdapterFor $s
 CheckAdapter $a
 foreach($store in 'PersistentStore','ActiveStore'){
  CheckProfiles $store
  $allows=@(Get-NetFirewallRule -PolicyStore $store -Enabled True -Direction Outbound -Action Allow)
  if($allows.Count -ne 1 -or $allows[0].Name -ne $keep){throw "$store must have exactly one outbound allow rule for the gateway."}
  CheckRule $store $keep Allow TCP ([string]$cfg.port) $cfg.gateway $a.Name
  CheckRule $store 'VMGate-Guest-OtherIPv4' Block Any Any (OtherIPv4Ranges)
  CheckRule $store 'VMGate-Guest-IPv6' Block Any Any @('::/1','8000::/1')
  CheckRule $store 'VMGate-Guest-UDP' Block UDP
  CheckRule $store 'VMGate-Guest-Ports' Block TCP (OtherTcpPorts) $cfg.gateway
  if($allowHold){CheckRule $store $freeze Block}
  elseif(Get-NetFirewallRule -PolicyStore $store -Name $freeze -ErrorAction SilentlyContinue){throw 'The guest is still under a maintenance block.'}
 }
 $addr=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 |Where-Object {$_.IPAddress -eq $cfg.guest -and $_.PrefixLength -eq $cfg.prefix -and $_.AddressState -eq 'Preferred'})
 if($addr.Count -ne 1){throw 'The static guest IP address did not pass duplicate address detection.'}
 $dns=Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4
 if((@($dns.ServerAddresses) -join ',') -ne '127.0.0.1'){throw 'The isolated adapter must use only 127.0.0.1 for IPv4 DNS.'}
 $proxy=Get-ItemProperty -LiteralPath $s.proxyKey
 if($proxy.ProxyEnable -ne 1 -or $proxy.ProxyServer -ne "$($cfg.gateway):$($cfg.port)" -or $proxy.AutoConfigURL){throw 'The system proxy is not active for the current desktop user.'}
 if(!$pendingEdgeUpgrade){VerifyEdgePolicy}
}
function EdgeHive {
 $view=if([Environment]::Is64BitOperatingSystem){'Registry64'}else{'Registry32'}
 [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$view)
}
function ReadEdgePolicy {
 $base=EdgeHive
 $key=$null
 try{
  $key=$base.OpenSubKey($edgePath)
  $saved=[ordered]@{schema=1;keyPresent=($null -ne $key);kind=$null;data=$null}
  if($null -ne $key -and $key.GetValueNames() -contains $edgeValue){
   $saved.kind=[string]$key.GetValueKind($edgeValue)
   $data=$key.GetValue($edgeValue,$null,'DoNotExpandEnvironmentNames')
   switch($saved.kind){
    {$_ -in 'Binary','None'} {$saved.data=[Convert]::ToBase64String($data)}
    'QWord' {$saved.data=$data.ToString([Globalization.CultureInfo]::InvariantCulture)}
    {$_ -in 'String','ExpandString','MultiString','DWord'} {$saved.data=$data}
    default {throw 'Setup stopped because it could not back up the original Edge policy type.'}
   }
  }
  [pscustomobject]$saved
 }finally{if($null -ne $key){$key.Dispose()};$base.Dispose()}
}
function WriteEdgePolicy($entry){
 $base=EdgeHive
 $key=$null
 try{
  if($null -ne $entry.kind){
   $data=$entry.data
   switch($entry.kind){
    {$_ -in 'Binary','None'} {$data=[Convert]::FromBase64String($data)}
    'MultiString' {$data=[string[]]$data}
    'DWord' {$data=[int]$data}
    'QWord' {$data=[long]::Parse($data,[Globalization.CultureInfo]::InvariantCulture)}
    {$_ -in 'String','ExpandString'} {$data=[string]$data}
    default {throw 'Invalid Edge policy type in the recovery record.'}
   }
   $key=$base.CreateSubKey($edgePath)
   $key.SetValue($edgeValue,$data,[Microsoft.Win32.RegistryValueKind]$entry.kind)
  }else{
   $key=$base.OpenSubKey($edgePath,$true)
   if($null -ne $key){
    $key.DeleteValue($edgeValue,$false)
    if(!$entry.keyPresent -and $key.ValueCount -eq 0 -and $key.SubKeyCount -eq 0){
     $key.Dispose();$key=$null
     $base.DeleteSubKey($edgePath,$false)
    }
   }elseif($entry.keyPresent){$key=$base.CreateSubKey($edgePath)}
  }
 }finally{if($null -ne $key){$key.Dispose()};$base.Dispose()}
}
function ApplyEdgePolicy {
 if(!(Test-Path -LiteralPath $edgeFile -PathType Leaf)){
  # Older releases never wrote this setting. Capture its current state before our first write.
  $saved=ReadEdgePolicy
  $bytes=[Text.Encoding]::UTF8.GetBytes(($saved|ConvertTo-Json -Depth 4))
  $temp=Join-Path $stateDir ([guid]::NewGuid().ToString()+'.tmp')
  try{
   $stream=[IO.FileStream]::new($temp,'CreateNew','Write','None')
   try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
   [IO.File]::Move($temp,$edgeFile)
  }finally{if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
 }
 $null=LoadEdgeBackup
 WriteEdgePolicy ([pscustomobject]@{kind='DWord';data=0})
 VerifyEdgePolicy
}
function LoadEdgeBackup {
 $saved=Get-Content -LiteralPath $edgeFile -Raw -Encoding UTF8|ConvertFrom-Json
 if($saved.schema -ne 1 -or $saved.keyPresent -isnot [bool] -or !$saved.PSObject.Properties['kind'] -or !$saved.PSObject.Properties['data'] -or
    ($null -ne $saved.kind -and (!$saved.keyPresent -or $saved.kind -notin 'String','ExpandString','Binary','None','MultiString','DWord','QWord' -or $null -eq $saved.data))){throw 'Invalid Edge policy recovery record. Keep the backup.'}
 $saved
}
function VerifyEdgePolicy {
 if(!(Test-Path -LiteralPath $edgeFile -PathType Leaf)){throw 'Click 2. Finish setup in this version to back up and apply the Edge ECH policy.'}
 $v=ReadEdgePolicy
 if($v.kind -ne 'DWord' -or $v.data -ne 0){throw 'The Edge ECH policy is not in effect. Click 2. Finish setup to apply it again.'}
}
function RestoreEdgePolicy {
 if(Test-Path -LiteralPath $edgeFile -PathType Leaf){WriteEdgePolicy (LoadEdgeBackup)}
}
function NotifyProxy {
 if(!('VMGateGuest.InternetOptions' -as [type])){
  Add-Type -Namespace VMGateGuest -Name InternetOptions -MemberDefinition '[System.Runtime.InteropServices.DllImport("wininet.dll")] public static extern bool InternetSetOption(System.IntPtr handle,int option,System.IntPtr buffer,int size);'
 }
 foreach($option in 39,37){[void][VMGateGuest.InternetOptions]::InternetSetOption([IntPtr]::Zero,$option,[IntPtr]::Zero,0)}
}
function Snapshot {
 $pc=VmOnly
 if(!$pc.UserName){throw 'Sign in to the local Windows desktop of the target guest.'}
 $nics=@(Get-NetAdapter -Physical)
 if($nics.Count -ne 1 -or @(Get-NetAdapter|Where-Object Status -eq 'Up').Count -or $nics[0].Status -ne 'Disconnected'){throw 'Keep just one network adapter. Disconnect its virtual cable in the VM settings and leave the adapter enabled in Windows. Then click 1. Lock offline.'}
 $a=$nics[0];$idx=$a.ifIndex
 if(@(Get-NetFirewallRule -PolicyStore PersistentStore -Group $group -ErrorAction SilentlyContinue).Count){throw 'Old VMGate firewall rules found. Restore the original settings first.'}
 $sid=([Security.Principal.NTAccount]::new($pc.UserName)).Translate([Security.Principal.SecurityIdentifier]).Value
 $pk="Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
 $old=Get-ItemProperty -LiteralPath $pk
 $proxy=[ordered]@{}
 foreach($name in 'ProxyEnable','ProxyServer','AutoConfigURL','ProxyOverride'){$v=$old.PSObject.Properties[$name];if($v){$proxy[$name]=$v.Value}}
 $nicKey='HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\'+$a.InterfaceGuid
 $orig=Get-ItemProperty -LiteralPath $nicKey
 if($orig.EnableDHCP -notin 0,1){throw 'Could not read the original DHCP setting for this adapter.'}
 $dhcp=if($orig.EnableDHCP -eq 1){'Enabled'}else{'Disabled'}
 $ips=@()
 if($dhcp -eq 'Disabled'){
  if(@($orig.DefaultGateway|Where-Object {$_ -and $_ -ne '0.0.0.0'}).Count){throw 'This adapter has a static default gateway. Set this dedicated guest to obtain an IP address automatically first.'}
  $previous=@($orig.IPAddress);$masks=@($orig.SubnetMask)
  for($i=0;$i -lt $previous.Count;$i++){
   if(!$previous[$i] -or $previous[$i] -eq '0.0.0.0'){continue}
   $maskBits=((([ipaddress]$masks[$i]).GetAddressBytes()|ForEach-Object {[Convert]::ToString($_,2).PadLeft(8,'0')}) -join '')
   if($maskBits -notmatch '^1*0*$'){throw 'The current static subnet mask is not supported.'}
   $ips+=@{IPAddress=$previous[$i];PrefixLength=$maskBits.TrimEnd('0').Length}
  }
 }
 $dns=$orig.NameServer
 if(!$dns){$dns=''}
 $s=[pscustomobject]@{stage='snapshot';guid=[string]$a.InterfaceGuid;dhcp=$dhcp;ips=$ips;dns=$dns;proxyKey=$pk;proxy=$proxy;pairing=$cfg.pairingId;guest=$cfg.guest;gateway=$cfg.gateway;port=$cfg.port}
 ProtectDir
 try{
  & "$env:SystemRoot\System32\netsh.exe" advfirewall export $policy|Out-Null
  if($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $policy)){throw 'Could not save the firewall backup.'}
  $s|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $stateFile -Encoding UTF8
 }catch{
  foreach($f in $policy,$stateFile){if(Test-Path -LiteralPath $f -PathType Leaf){Remove-Item -LiteralPath $f -Force}}
  if(!(Get-ChildItem -LiteralPath $stateDir -Force)){[IO.Directory]::Delete($stateDir)}
  throw
 }
}
function Stage($s,$value){
 if($value -notin 'held','applying','installed'){throw 'Invalid setup state.'}
 $bytes=[Text.Encoding]::ASCII.GetBytes([Environment]::NewLine+$value+[Environment]::NewLine)
 $stream=[IO.FileStream]::new($stageFile,[IO.FileMode]::Append,[IO.FileAccess]::Write,[IO.FileShare]::Read)
 try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
 $s.stage=$value
}
function VerifyHold([bool]$allowExistingRules=$false){
 foreach($store in 'PersistentStore','ActiveStore'){
  CheckProfiles $store
  CheckRule $store $freeze Block
  if(!$allowExistingRules -and @(Get-NetFirewallRule -PolicyStore $store -Enabled True -Direction Outbound -Action Allow -ErrorAction SilentlyContinue).Count){
   throw "Keep the virtual cable disconnected. $store still has outbound allow rules."
  }
 }
}
function EnforceHold {
 Hold
 Set-NetFirewallProfile -Name Domain,Private,Public -Enabled True -DefaultOutboundAction Block -PolicyStore PersistentStore
 VerifyHold $true
}
function DisableOutboundAllows {
 Get-NetFirewallRule -PolicyStore PersistentStore -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue|Disable-NetFirewallRule|Out-Null
 VerifyHold
}
function LockAfterFailure($s,$reason){
 # Do not let a read-only receipt location or a failed journal write prevent the hold.
 $message=try{EnforceHold;'All outbound traffic is blocked. The block has been verified and saved. Fix the issue, then click 2. Finish setup. This disables local outbound allow rules again.'}
 catch{"Could not verify the outbound block. Disconnect the virtual cable immediately. $($_.Exception.Message)"}
 try{Stage $s 'applying'}catch{$message+=" Could not update the setup record. Keep the original setup kit. $($_.Exception.Message)"}
 try{RemoveReceipt}catch{$message+=' Could not delete the old receipt. Do not import it.'}
 throw "$reason`r`n$message`r`nLock the gateway on the host. An old receipt does not reflect the current state."
}
function CheckAndExport($s,[ValidateSet('finish','repair','check')]$mode){
 try{
  $legacy=$mode -eq 'check' -and !(Test-Path -LiteralPath $edgeFile -PathType Leaf)
  if($mode -eq 'repair'){ApplyEdgePolicy}
  if($mode -eq 'finish'){
   Verify $s $true
   Get-NetFirewallRule -PolicyStore PersistentStore -Name $freeze|Remove-NetFirewallRule
  }
  Verify $s $false $legacy
  $checkedAt=[datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture)
  if($s.stage -ne 'installed'){Stage $s 'installed'}
 }catch{LockAfterFailure $s $_.Exception.Message}
 if($legacy){throw 'Network checks passed. Click 2. Finish setup to back up and apply the Edge policy for this older installation. No new receipt was exported.'}
 $data=[ordered]@{schema=1;pairingId=$cfg.pairingId;guestIp=$cfg.guest;listenIp=$cfg.gateway;listenPort=[int]$cfg.port;installed=$true;platform='Windows';checkedAt=$checkedAt}
 try{SaveReceipt $data}
 catch{throw "Checks passed but receipt export failed. Do not use an old receipt. Make sure the setup folder is writable and click Check and export. $($_.Exception.Message)"}
}
function Recheck {
 $null=VmOnly
 $s=LoadState
 if($s.stage -ne 'installed'){throw 'Click 2. Finish setup to complete installation.'}
 CheckAndExport $s check
}
function Bootstrap {
 $null=VmOnly
 if(!(Test-Path -LiteralPath $stateFile)){Snapshot}
 $s=LoadState
 if($s.stage -eq 'installed'){throw 'VMGate is already installed. Click Check and export.'}
 if($s.stage -in 'held','applying'){VerifyHold;return}
 if(@(Get-NetAdapter|Where-Object Status -eq 'Up').Count){throw 'Keep the virtual cable disconnected until step 1 passes.'}
 RemoveReceipt;EnforceHold
 DisableOutboundAllows
 Stage $s 'held'
}
function Prepare {
 $null=VmOnly
 if(!(Test-Path -LiteralPath $stateFile)){throw 'Disconnect the virtual cable and click 1. Lock offline first.'}
 $s=LoadState
 if($s.stage -eq 'installed'){CheckAndExport $s repair;return}
 if($s.stage -notin 'held','applying'){throw 'Offline protection is incomplete. Keep the virtual cable disconnected and click 1. Lock offline.'}
 EnforceHold
 foreach($name in $keep,'VMGate-Guest-OtherIPv4','VMGate-Guest-IPv6','VMGate-Guest-Ports','VMGate-Guest-UDP'){
  $existing=Get-NetFirewallRule -PolicyStore PersistentStore -Name $name -ErrorAction SilentlyContinue
  if($existing){if($existing.Group -ne $group){throw 'The firewall rule name is already in use.'};$existing|Remove-NetFirewallRule}
 }
 DisableOutboundAllows
 $a=AdapterFor $s;$idx=$a.ifIndex;$pk=$s.proxyKey
 CheckAdapter $a
 Stage $s 'applying'
 Rule 'VMGate-Guest-OtherIPv4' Block Any Any (OtherIPv4Ranges)
 # Windows Firewall rejects a zero-length IPv6 prefix. The two /1s cover every IPv6 address.
 Rule 'VMGate-Guest-IPv6' Block Any Any @('::/1','8000::/1')
 Rule 'VMGate-Guest-UDP' Block UDP
 Rule 'VMGate-Guest-Ports' Block TCP (OtherTcpPorts) $cfg.gateway
 Rule $keep Allow TCP ([string]$cfg.port) $cfg.gateway $a.Name
 Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled
 Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue|Where-Object {$_.PrefixOrigin -in 'Manual','Dhcp'}|Remove-NetIPAddress -Confirm:$false
 New-NetIPAddress -InterfaceIndex $idx -IPAddress $cfg.guest -PrefixLength $cfg.prefix|Out-Null
 Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses '127.0.0.1'
 Set-ItemProperty -LiteralPath $pk -Name ProxyServer -Value "$($cfg.gateway):$($cfg.port)"
 Set-ItemProperty -LiteralPath $pk -Name ProxyEnable -Type DWord -Value 1
 Remove-ItemProperty -LiteralPath $pk -Name AutoConfigURL -ErrorAction SilentlyContinue
 Remove-ItemProperty -LiteralPath $pk -Name ProxyOverride -ErrorAction SilentlyContinue
 NotifyProxy
 ApplyEdgePolicy
 for($i=0;$i -lt 15;$i++){
  if(@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue|Where-Object {$_.IPAddress -eq $cfg.guest -and $_.AddressState -eq 'Preferred'}).Count){break}
  Start-Sleep -Seconds 1
 }
 CheckAndExport $s finish
}
function Undo {
 $null=VmOnly;$s=LoadState;$a=AdapterFor $s
 if(!(Test-Path -LiteralPath $policy)){throw 'The firewall backup is missing.'}
 Hold
 if($s.stage -in 'applying','installed'){
 $a|Enable-NetAdapter -Confirm:$false
 Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue|Where-Object PrefixOrigin -in 'Manual','Dhcp'|Remove-NetIPAddress -Confirm:$false
 if($s.dhcp -eq 'Enabled'){Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -Dhcp Enabled}
 else{Set-NetIPInterface -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -Dhcp Disabled;foreach($ip in $s.ips){New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $ip.IPAddress -PrefixLength $ip.PrefixLength|Out-Null}}
 if($s.dns){Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses ($s.dns -split '[,; ]+'|Where-Object {$_})}else{Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses}
 foreach($name in 'ProxyEnable','ProxyServer','AutoConfigURL','ProxyOverride'){
  $v=$s.proxy.PSObject.Properties[$name]
  if($v){Set-ItemProperty -LiteralPath $s.proxyKey -Name $name -Value $v.Value}
  else{Remove-ItemProperty -LiteralPath $s.proxyKey -Name $name -ErrorAction SilentlyContinue}
 }
 NotifyProxy
 RestoreEdgePolicy
 }
 & "$env:SystemRoot\System32\netsh.exe" advfirewall import $policy|Out-Null
 if($LASTEXITCODE -ne 0){Hold;throw 'Firewall restore failed. The outbound block remains in place.'}
 RemoveReceipt
 if(Test-Path -LiteralPath $stageFile){Remove-Item -LiteralPath $stageFile -Force}
 if(Test-Path -LiteralPath $edgeFile){Remove-Item -LiteralPath $edgeFile -Force}
 Remove-Item -LiteralPath $stateFile,$policy -Force
 if(!(Get-ChildItem -LiteralPath $stateDir -Force)){[IO.Directory]::Delete($stateDir)}
}
$form=New-Object Windows.Forms.Form
$form.Text='VMGate - Guest setup';$form.ClientSize=New-Object Drawing.Size(640,288);$form.StartPosition='CenterScreen'
$form.FormBorderStyle='FixedDialog';$form.MaximizeBox=$false
$form.Font=[Drawing.Font]::new('Segoe UI',14,[Drawing.FontStyle]::Regular,[Drawing.GraphicsUnit]::Pixel)
$info=New-Object Windows.Forms.Label;$info.SetBounds(24,20,592,132)
$info.Text="Guest IPv4 address     $($cfg.guest)/$($cfg.prefix)`r`nHTTP system proxy    $($cfg.gateway):$($cfg.port)`r`n`r`nDisconnect the virtual cable in the VM settings before step 1.`r`nKeep the adapter enabled in Windows. Reconnect only after step 1 succeeds."
$form.Controls.Add($info)
$edgeReload='If Edge is open, go to edge://policy and click Reload Policies.'
$edgeRestart='If needed, save your work and enter edge://restart in the address bar.'
$edgeVerify="Setup checked the Edge ECH registry value only.`r`n$edgeReload`r`nCheck that EncryptedClientHelloEnabled is false with status OK.`r`n$edgeRestart"
function Button($title,$x,$width,$fn){$b=New-Object Windows.Forms.Button;$b.Text=$title;$b.SetBounds($x,154,$width,40);$b.Add_Click($fn);$form.Controls.Add($b)}
Button '1. Lock offline' 24 130 {try{if(Agree 'Disconnect the virtual cable in the VM settings first. Setup will back up the firewall and block all outbound traffic. Continue?'){Bootstrap;Tell 'The persistent outbound block is in place and verified. Reconnect the only Host-only adapter, then click 2. Finish setup.'}}catch{Tell $_.Exception.Message 'Offline lock incomplete'}}
Button '2. Finish setup' 164 145 {try{Prepare;Tell "Import VMGate-Receipt.json on the host.`r`n`r`n$edgeVerify"}catch{Tell $_.Exception.Message 'Setup and receipt'}}
Button 'Check and export' 319 166 {try{Recheck;Tell "VMGate-Receipt.json was exported to the setup folder.`r`n`r`n$edgeVerify"}catch{Tell $_.Exception.Message 'Receipt not exported'}}
Button 'Restore' 495 121 {try{if(Agree 'Restore the original firewall, network address, proxy and Edge settings? This restores the original network access and overwrites later local firewall changes.'){Undo;Tell "Original settings restored.`r`n`r`n$edgeReload`r`nEncryptedClientHelloEnabled should return to its original value or be absent.`r`n$edgeRestart"}}catch{Tell $_.Exception.Message 'Restore incomplete'}}
$note=New-Object Windows.Forms.Label;$note.SetBounds(24,205,592,78)
$note.Text="After setup or repair, open edge://policy in Edge and click Reload Policies.`r`nCheck that EncryptedClientHelloEnabled is false with status OK.`r`nKeep this kit. Restore overwrites later local firewall changes."
$form.Controls.Add($note)
[void]$form.ShowDialog()
