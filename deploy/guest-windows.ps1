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
# This counter is shared by preview and stable releases. Never infer it from SemVer.
$guestBuild=4
$kitRoot=$PSScriptRoot
$removalOnly=$false
$cfg=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'gateway.json') -Raw -Encoding UTF8|ConvertFrom-Json
function ValidateManifest {
 if($cfg.guestBuild -ne $guestBuild -or $cfg.guestFormat -ne 2 -or $cfg.removalOnly -isnot [bool] -or $cfg.removalOnly -ne $removalOnly){throw 'Mixed or incomplete package. Extract this entire ZIP to a fresh folder.'}
 $p=[int]$cfg.port;$bits=[int]$cfg.prefix
 $ga=[ipaddress]$cfg.gateway;$ca=[ipaddress]$cfg.guest
 if($ga.AddressFamily -ne 'InterNetwork' -or $ca.AddressFamily -ne 'InterNetwork' -or $ga.ToString() -cne $cfg.gateway -or $ca.ToString() -cne $cfg.guest -or $ga.Equals($ca) -or $p -lt 1 -or $p -gt 65535 -or $bits -lt 8 -or $bits -gt 30 -or $cfg.pairingId -isnot [string] -or $cfg.pairingId -cnotmatch '\A[a-zA-Z0-9_-]{1,128}\z'){throw 'Invalid address or pairing ID in the guest setup kit.'}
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
 if(Test-Path -LiteralPath $stateDir){throw 'An existing recovery folder was found. Use Update / re-pair or review the original kit.'}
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
function ReadProtectedState {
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
 $s
}
function Read-GuestVersion($s){
 if($s.removing -and !$removalOnly){throw 'Removal was interrupted. Keep the cable disconnected and resume with the original removal package.'}
 $keys=@($s.PSObject.Properties.Name)
 if('pairing' -in $keys -and 'guestFormat' -notin $keys -and 'guestBuild' -notin $keys -and 'bindingId' -notin $keys){
  if($s.pairing -isnot [string] -or $s.pairing -cnotmatch '\A[a-zA-Z0-9_-]{1,128}\z'){throw 'Invalid legacy deployment record.'}
  return 0
 }
 if('pairing' -in $keys -or $s.guestFormat -ne 2 -or $s.guestBuild -isnot [int] -and $s.guestBuild -isnot [long] -or $s.guestBuild -lt 1 -or $s.bindingId -isnot [string] -or $s.bindingId -cnotmatch '\A[a-zA-Z0-9_-]{1,128}\z' -or $s.prefix -notin (8..30)){
  throw 'Unrecognized Guest version. Keep the recovery folder and use the correct kit.'
 }
 if($s.guestBuild -gt $guestBuild){throw "Guest G$($s.guestBuild) is newer than this kit (G$guestBuild). Downgrade blocked. Disconnect the virtual cable and use its matching removal package first."}
 [int]$s.guestBuild
}
function Assert-SameEndpoint($s){
 if($s.guest -cne $cfg.guest -or $s.gateway -cne $cfg.gateway -or $s.port -ne $cfg.port -or ($s.guestFormat -and $s.prefix -ne $cfg.prefix)){
  throw 'Address, prefix or port changed. Use the original network settings or the matching removal package while disconnected.'
 }
}
function Assert-GuestOwner($s,$pc){
 if(!$pc.UserName){throw 'Sign in to the original guest desktop.'}
 $sid=([Security.Principal.NTAccount]::new($pc.UserName)).Translate([Security.Principal.SecurityIdentifier]).Value
 if($s.proxyKey -cne "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Internet Settings"){throw 'Sign in to the same desktop account used for the original installation.'}
}
function LoadState($pc=(VmOnly)){
 $s=ReadProtectedState
 $version=Read-GuestVersion $s
 Assert-SameEndpoint $s
 if($version -ne $guestBuild -or $s.bindingId -cne $cfg.pairingId){throw 'An installation already exists. Lock the host and choose Update / re-pair in the current setup kit.'}
 Assert-GuestOwner $s $pc
 $s
}
function Assert-UpgradeTarget($s,$pc){
 $version=Read-GuestVersion $s
 Assert-SameEndpoint $s
 if($s.stage -notin 'installed','held','applying'){throw 'Complete the original offline lock or removal first.'}
 Assert-GuestOwner $s $pc
 $a=AdapterFor $s
 if(@(Get-NetAdapter -Physical).Count -ne 1){throw 'Keep just the original isolated adapter.'}
 if($s.stage -eq 'installed'){CheckAdapter $a}
 $old=if($version){$s.bindingId}else{$s.pairing}
 $prior=Join-Path $kitRoot 'previous-gateway.json'
 if((Test-Path -LiteralPath $prior) -and $old -cne $cfg.pairingId){
  $m=Get-Content -LiteralPath $prior -Raw -Encoding UTF8|ConvertFrom-Json
  if($m.pairingId -cne $old -or $m.guest -cne $s.guest -or $m.gateway -cne $s.gateway -or $m.port -ne $s.port -or $m.prefix -ne $cfg.prefix){throw 'Original kit does not match this guest.'}
 }
}
function Convert-GuestRecord($s){
 # Preserve every original network, proxy and recovery field. Old installers
 # require a nonempty "pairing" and therefore reject this new record even
 # when their manifest was copied from the current host.
 $record=[ordered]@{}
 foreach($p in $s.PSObject.Properties){
  if($p.Name -notin 'pairing','bindingId','guestFormat','guestBuild','prefix'){$record[$p.Name]=$p.Value}
 }
 $record.guestFormat=2;$record.guestBuild=$guestBuild;$record.bindingId=$cfg.pairingId;$record.prefix=[int]$cfg.prefix
 [pscustomobject]$record
}
function Get-GuestDigest([string]$path){
 $hash=[Security.Cryptography.SHA256]::Create()
 try{
  $stream=[IO.File]::OpenRead($path)
  try{[BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','')}
  finally{$stream.Dispose()}
 }finally{$hash.Dispose()}
}
function Write-GuestRecord($s,[string]$expectedHash){
 $temp=Join-Path $stateDir ([guid]::NewGuid().ToString()+'.tmp')
 try{
  $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($s|ConvertTo-Json -Depth 16))
  $stream=[IO.FileStream]::new($temp,'CreateNew','Write','None')
  try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
  if((Get-GuestDigest $stateFile) -cne $expectedHash){throw 'Setup changed during verification. Close other setup tools and retry.'}
  $prior=$temp+'.prior'
  [IO.File]::Replace($temp,$stateFile,$prior)
  if((Get-GuestDigest $prior) -cne $expectedHash){throw 'Recovery record changed. Keep the host locked and review the protected copy.'}
  [IO.File]::Delete($prior)
 }finally{if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
}
function Update-Guest {
 $pc=VmOnly
 $s=ReadProtectedState
 Assert-UpgradeTarget $s $pc
 $before=(Get-GuestDigest $stateFile)
 $fw=(Get-GuestDigest $policy)
 $version=Read-GuestVersion $s
 if($version -ne $guestBuild -or $s.bindingId -cne $cfg.pairingId){
  if($s.stage -eq 'installed'){
   try{Verify $s $false (!(Test-Path -LiteralPath $edgeFile -PathType Leaf))}
   catch{LockAfterFailure $s $_.Exception.Message}
  }else{VerifyHold $true}
  if((Get-GuestDigest $policy) -cne $fw){throw 'Firewall backup changed. Keep the host locked.'}
  RemoveReceipt
  Write-GuestRecord (Convert-GuestRecord $s) $before
 }
 $s=LoadState $pc
 if($s.stage -ne 'installed'){VerifyHold $true;return $false}
 if(!(Test-Path -LiteralPath $edgeFile -PathType Leaf)){CheckAndExport $s repair}
 else{CheckAndExport $s check}
 if((Get-GuestDigest $policy) -cne $fw){LockAfterFailure $s 'Firewall recovery file changed.'}
 return $true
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
 if($proxy.ProxyEnable -ne 1 -or $proxy.ProxyServer -ne "$($cfg.gateway):$($cfg.port)" -or $proxy.AutoConfigURL -or $proxy.ProxyOverride){throw 'The desktop proxy must use only the gateway, without a bypass list or auto-configuration URL.'}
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
 if(@(Get-NetFirewallRule -PolicyStore PersistentStore -Group $group -ErrorAction SilentlyContinue).Count){throw 'Previous VMGate rules exist. Keep the cable disconnected and review your recovery record.'}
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
 $s=[pscustomobject]@{stage='snapshot';guid=[string]$a.InterfaceGuid;dhcp=$dhcp;ips=$ips;dns=$dns;proxyKey=$pk;proxy=$proxy;guestFormat=2;guestBuild=$guestBuild;bindingId=$cfg.pairingId;prefix=[int]$cfg.prefix;guest=$cfg.guest;gateway=$cfg.gateway;port=$cfg.port}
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
 $data=[ordered]@{schema=1;pairingId=$cfg.pairingId;guestIp=$cfg.guest;listenIp=$cfg.gateway;listenPort=[int]$cfg.port;installed=$true;platform='Windows';checkedAt=$checkedAt;guestBuild=$guestBuild}
 try{SaveReceipt $data}
 catch{throw "Checks passed but receipt export failed. Do not use an old receipt. Make sure the setup folder is writable and click Check and export. $($_.Exception.Message)"}
}
function Recheck {
 $s=LoadState
 if($s.stage -ne 'installed'){throw 'Click 2. Finish setup to complete installation.'}
 CheckAndExport $s check
}
function Bootstrap {
 $pc=VmOnly
 if(!(Test-Path -LiteralPath $stateFile)){Snapshot}
 $s=LoadState $pc
 if($s.stage -eq 'installed'){throw 'VMGate is already installed. Click Check and export.'}
 if($s.stage -in 'held','applying'){VerifyHold;return}
 if(@(Get-NetAdapter|Where-Object Status -eq 'Up').Count){throw 'Keep the virtual cable disconnected until step 1 passes.'}
 RemoveReceipt;EnforceHold
 DisableOutboundAllows
 Stage $s 'held'
}
function Prepare {
 $pc=VmOnly
 if(!(Test-Path -LiteralPath $stateFile)){throw 'Disconnect the virtual cable and click 1. Lock offline first.'}
 $s=LoadState $pc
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
function Assert-RemovalTarget($s){
 $version=Read-GuestVersion $s
 Assert-SameEndpoint $s
 if($version -ne $guestBuild -or $s.bindingId -cne $cfg.pairingId){throw 'Use the removal package for the installed Guest build and pairing.'}
 $a=AdapterFor $s
 if($a.Status -ne 'Disconnected' -or @(Get-NetAdapter -Physical).Count -ne 1 -or @(Get-NetAdapter|Where-Object Status -eq 'Up').Count){throw 'Disconnect the virtual cable in VM settings. Leave only the original adapter enabled inside Windows.'}
}
function Restore-GuestNetwork($s,$a){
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
function Restore-GuestFirewall {
 & "$env:SystemRoot\System32\netsh.exe" advfirewall import $policy|Out-Null
 if($LASTEXITCODE -ne 0){throw 'Firewall restore failed. Keep the virtual cable disconnected.'}
}
function Undo {
 if(!$removalOnly){throw 'Use a dedicated removal package.'}
 $s=LoadState;Assert-RemovalTarget $s;$a=AdapterFor $s
 if(!(Test-Path -LiteralPath $policy -PathType Leaf)){throw 'The firewall backup is missing.'}
 if($s.stage -notin 'snapshot','held','applying','installed'){throw 'Unrecognized setup stage. Keep the recovery folder.'}
 if(!$s.removing){
  $hash=Get-GuestDigest $stateFile
  $s|Add-Member -NotePropertyName removing -NotePropertyValue $true
  Write-GuestRecord $s $hash
 }
 EnforceHold
 if($s.stage -in 'applying','installed'){Restore-GuestNetwork $s $a}
 Assert-RemovalTarget $s
 try{Restore-GuestFirewall}
 catch{
  $err=$_.Exception.Message
  EnforceHold
  throw "$err The maintenance block remains active. Retry with this removal package."
 }
 RemoveReceipt
 if(Test-Path -LiteralPath $stageFile){Remove-Item -LiteralPath $stageFile -Force}
 if(Test-Path -LiteralPath $edgeFile){Remove-Item -LiteralPath $edgeFile -Force}
 Remove-Item -LiteralPath $stateFile,$policy -Force
 if(!(Get-ChildItem -LiteralPath $stateDir -Force)){[IO.Directory]::Delete($stateDir)}
}
$mutex=[Threading.Mutex]::new($false,'Global\VMGate-Guest-Setup-V2')
try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
if(!$held){Tell 'Close the other VMGate Guest setup window before continuing.';exit}
if($removalOnly){
 try{
  $pc=VmOnly
  $s=ReadProtectedState
  Assert-RemovalTarget $s
  Assert-GuestOwner $s $pc
  if(Agree "Remove Guest G$guestBuild and restore the original firewall, network, proxy and Edge settings? This overwrites later firewall changes. Keep the virtual cable disconnected throughout."){
   Undo
   Tell "Guest removed. Keep the cable disconnected. Install your chosen version and verify Lock offline before reconnecting."
  }
 }catch{Tell $_.Exception.Message 'Removal stopped'}
 exit
}
$installed='New installation'
function Get-SetupStep($record,$version){
 if(!$record){return 'lock'}
 if($version -ne $guestBuild -or $record.bindingId -cne $cfg.pairingId){return 'update'}
 if($record.stage -eq 'snapshot'){return 'lock'}
 if($record.stage -in 'held','applying'){return 'finish'}
 if($record.stage -eq 'installed'){return 'check'}
 throw 'Unrecognized setup stage. Keep the recovery folder and review the original kit.'
}
function Get-SetupView {
 $record=$null;$version=0
 if(Test-Path -LiteralPath $stateFile){
  $record=ReadProtectedState
  $version=Read-GuestVersion $record
  Assert-SameEndpoint $record
 }
 $step=Get-SetupStep $record $version
 $current=if(!$record){$installed}elseif(!$version){'Legacy Guest'}else{"Guest G$version"}
 $next=switch($step){
  'lock' {"Disconnect the virtual cable before step 1. Leave the adapter enabled.`r`nReconnect only the Host-only adapter after step 1 succeeds."}
  'finish' {"Keep the host gateway locked. Use only the original Host-only adapter.`r`nReconnect that adapter, then click 2. Finish setup to verify protection."}
  'update' {"Lock the host gateway. Use the original desktop account and Host-only adapter.`r`nClick Update / re-pair. Your firewall recovery record will be kept."}
  'check' {"Click Check and export for a fresh VMGate-Receipt.json.`r`nImport that file into the matching host profile before starting the gateway."}
 }
 $status=switch($step){
  'lock' {'Offline lock required'}
  'finish' {'Setup incomplete'}
  'update' {'Update or re-pair required'}
  'check' {'Paired'}
 }
 [pscustomobject]@{step=$step;title="$current   /   $status   /   Kit G$guestBuild";next=$next}
}
try{$view=Get-SetupView}catch{Tell $_.Exception.Message 'Setup stopped';exit}
$form=New-Object Windows.Forms.Form
$form.Text="VMGate - Guest setup G$guestBuild";$form.ClientSize=New-Object Drawing.Size(670,334);$form.StartPosition='CenterScreen'
$form.FormBorderStyle='FixedDialog';$form.MaximizeBox=$false
$form.Font=[Drawing.Font]::new('Segoe UI',14,[Drawing.FontStyle]::Regular,[Drawing.GraphicsUnit]::Pixel)
$info=New-Object Windows.Forms.Label;$info.SetBounds(24,18,622,146)

$form.Controls.Add($info)
$edgeReload='If Edge is open, go to edge://policy and click Reload Policies.'
$edgeRestart='If needed, save your work and enter edge://restart in the address bar.'
$edgeVerify="Setup checked the Edge ECH registry value only.`r`n$edgeReload`r`nCheck that EncryptedClientHelloEnabled is false with status OK.`r`n$edgeRestart"
$actions=@{}
function Set-SetupView($view){
 $info.Text="$($view.title)`r`nGuest   $($cfg.guest)/$($cfg.prefix)          HTTP proxy   $($cfg.gateway):$($cfg.port)`r`n`r`n$($view.next)"
 $form.ActiveControl=$actions[$view.step]
}
function Show-Paired {Set-SetupView (Get-SetupView)}
function Button($title,$x,$width,$fn){
 $b=New-Object Windows.Forms.Button
 $b.Text=$title;$b.SetBounds($x,167,$width,40);$b.Add_Click($fn)
 $actions[@('lock','finish','check','update')[$actions.Count]]=$b
 $form.Controls.Add($b)
}
Button '1. Lock offline' 24 130 {try{if(Agree 'Disconnect the virtual cable in the VM settings first. Setup will back up the firewall and block all outbound traffic. Continue?'){Bootstrap;Show-Paired;Tell 'The persistent outbound block is in place and verified. Reconnect the only Host-only adapter, then click 2. Finish setup.'}}catch{Tell $_.Exception.Message 'Offline lock incomplete'}}
Button '2. Finish setup' 164 145 {try{Prepare;Show-Paired;Tell "Import VMGate-Receipt.json on the host.`r`n`r`n$edgeVerify"}catch{Tell $_.Exception.Message 'Setup and receipt'}}
Button 'Check and export' 319 166 {try{Recheck;Show-Paired;Tell "VMGate-Receipt.json was exported to the setup folder.`r`n`r`n$edgeVerify"}catch{Tell $_.Exception.Message 'Receipt not exported'}}
Button 'Update / re-pair' 495 151 {try{if(Agree "Host locked? Use this kit to update Guest and its pairing on the original isolated network? The recovery record and firewall protection are kept."){if(Update-Guest){Show-Paired;Tell "Update complete. Import the new VMGate-Receipt.json on the host.`r`n`r`n$edgeVerify"}else{Show-Paired;Tell 'Pairing updated under the maintenance block. Reconnect the Host-only adapter and click 2. Finish setup.'}}}catch{Tell $_.Exception.Message 'Update stopped'}}
$note=New-Object Windows.Forms.Label;$note.SetBounds(24,225,622,99)
$note.Text="After setup or repair, open edge://policy in Edge and click Reload Policies.`r`nCheck that EncryptedClientHelloEnabled is false with status OK.`r`nKeep the matching removal ZIP. Older kits cannot replace a newer Guest."
$form.Controls.Add($note)
Set-SetupView $view
[void]$form.ShowDialog()
