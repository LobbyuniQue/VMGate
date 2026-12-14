param([ValidateSet('Inventory','Audit','Harden','Undo')][string]$Mode='Inventory')
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
$c=$env:VMGATE_LOCAL_REQUEST | ConvertFrom-Json
$checks=New-Object Collections.Generic.List[object]
function Check($id,$label,[bool]$ok,$detail){$checks.Add([ordered]@{id=$id;label=$label;ok=$ok;detail=[string]$detail})}
function Result($obj){$obj|ConvertTo-Json -Depth 8 -Compress}
function Rows($a,$vm,[bool]$isHost,$platform){
 $guid=[guid]::Empty
 if(![guid]::TryParse([string]$a.InterfaceGuid,[ref]$guid) -or $guid -eq [guid]::Empty){return}
 foreach($ip in @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object AddressState -eq Preferred)){
  [pscustomobject]@{alias=$a.Name; ip=$ip.IPAddress; prefix=[int]$ip.PrefixLength; prefixLength=[int]$ip.PrefixLength; hostOnly=$isHost; up=($a.Status -eq 'Up'); guid=$guid.ToString('D'); index=[int]$a.ifIndex; device=$vm;platform=$platform}
 }
}
function Inventory {
 $all=@(Get-NetAdapter)
 $map=Get-Content -LiteralPath (Join-Path $env:ProgramData 'VMware/netmap.conf') -Raw -ErrorAction SilentlyContinue
 $nat=Get-Content -LiteralPath (Join-Path $env:ProgramData 'VMware/vmnetnat.conf') -Raw -ErrorAction SilentlyContinue
 $devices=@($all | Where-Object {$_.InterfaceDescription -match '^VMware Virtual Ethernet Adapter for VMnet\d+$'})
 foreach($a in $devices){
  $vm='vmnet'+[regex]::Match($a.InterfaceDescription,'\d+$').Value
  $entry=[regex]::Match([string]$map,'(?im)^\s*network(\d+)\.device\s*=\s*"'+$vm+'"\s*$')
  $rk=Get-Item -LiteralPath ("HKLM:\SOFTWARE\VMware, Inc.\VMnetLib\VMnetConfig\"+$vm) -ErrorAction SilentlyContinue
  if(!$rk){$rk=Get-Item -LiteralPath ("HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib\VMnetConfig\"+$vm) -ErrorAction SilentlyContinue}
  $useAdapter=$false;$useNAT=$true;$noBridge=$false;$hasSubnet=$false
  if($rk){
   $sk=$rk.OpenSubKey('Adapter');$nk=$rk.OpenSubKey('NAT')
   try{
    $useAdapter=$sk -and $sk.GetValue('UseAdapter',0) -eq 1
    $useNAT=$nk -and $nk.GetValue('UseNAT',1) -ne 0
    $noBridge=!(@($rk.GetSubKeyNames()+$rk.GetValueNames()|Where-Object {$_ -match 'bridge'}).Count)
    $hasSubnet=([string]$rk.GetValue('IPSubnetAddress','')) -match '^\d+\.\d+\.\d+\.\d+$'
   }finally{if($sk){$sk.Close()};if($nk){$nk.Close()}}
  }
  $namedDefault=$entry.Success -and $map -match ('(?im)^\s*network'+$entry.Groups[1].Value+'\.name\s*=\s*"HostOnly"\s*$')
  # For non-default VMnets, require VMware's private adapter/subnet records and no
  # custom physical bridge mappings. Unknown physical mappings are never guessed.
  $bridgeKey=Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\VMnetBridge\Parameters\Adapters' -ErrorAction SilentlyContinue
  $defaultBridgeOnly=$bridgeKey -and $bridgeKey.SubKeyCount -eq 0 -and !(@($bridgeKey.GetValueNames()|Where-Object {$_ -ne 'Test'}).Count)
  $isHost=$entry.Success -and $vm -ne 'vmnet0' -and $useAdapter -and !$useNAT -and $noBridge -and $hasSubnet -and ($namedDefault -or $defaultBridgeOnly) -and $nat -match '(?im)^\s*device\s*=\s*vmnet\d+\s*$' -and $nat -notmatch ('(?im)^\s*device\s*=\s*'+$vm+'\s*$')
  Rows $a $vm $isHost 'VMware'
 }
 if(Get-Command Get-VMSwitch -ErrorAction SilentlyContinue){
  foreach($sw in @(Get-VMSwitch -SwitchType Internal -ErrorAction SilentlyContinue)){
   if(([string]$sw.Id) -eq 'c08cb7b8-9b3c-408e-8e30-5e16a3aeb444'){continue}
   foreach($port in @(Get-VMNetworkAdapter -ManagementOS -SwitchName $sw.Name -ErrorAction SilentlyContinue)){
    $matchesMac=@($all|Where-Object {$_.InterfaceDescription -like 'Hyper-V Virtual Ethernet Adapter*' -and ($_.MacAddress -replace '-','') -eq $port.MacAddress})
    if($matchesMac.Count -eq 1){Rows $matchesMac[0] $sw.Name $true 'Hyper-V'}
   }
  }
 }
 $vbox=(Get-ItemProperty -Path 'HKLM:\SOFTWARE\Oracle\VirtualBox' -ErrorAction SilentlyContinue).InstallDir
 if($vbox -and (Test-Path -LiteralPath (Join-Path $vbox 'VBoxManage.exe') -PathType Leaf)){
  $vtext=(& (Join-Path $vbox 'VBoxManage.exe') list hostonlyifs 2>$null) -join "`n"
  if($LASTEXITCODE -eq 0){
   foreach($rec in ($vtext -split '(?m)^\s*$')){
    $gid=[regex]::Match($rec,'(?im)^GUID:\s*([a-f0-9-]{36})\s*$')
    if($gid.Success){
     $matchGuid=@($all|Where-Object {$_.InterfaceDescription -match 'VirtualBox.*Host.Only' -and ([string]$_.InterfaceGuid).Trim('{}') -eq $gid.Groups[1].Value})
     if($matchGuid.Count -eq 1){Rows $matchGuid[0] $matchGuid[0].InterfaceDescription $true 'VirtualBox'}
    }
   }
  }
 }
}
function NumberFor($value){
 $bytes=([ipaddress]$value).GetAddressBytes()
 if($bytes.Length -ne 4){throw 'Unexpected IPv6 address'}
 [array]::Reverse($bytes)
 [BitConverter]::ToUInt32($bytes,0)
}
function RangeFor($cidr){
 $bits=$cidr -split '/'
 if($bits.Length -ne 2){throw 'Unknown NAT prefix'}
 $size=[math]::Pow(2,32-[int]$bits[1])
 $a=[math]::Floor((NumberFor $bits[0])/$size)*$size
 @($a,($a+$size-1))
}
function LeaseAddress($value){
 if(([ipaddress]$value).ToString() -ne $value){throw 'Invalid DHCP address'}
 NumberFor $value
}
function LeaseResult($reason,$ranges='',$stage=''){
 $checks.Add([ordered]@{
  id='staticLease';label='Static address outside DHCP pool';ok=($reason -in 'outsidePool','disabled')
  reason=$reason;ranges=$ranges;stage=$stage;detail="Guest $($c.guest) / DHCP $reason $stage $ranges".Trim()
 })
}
function CheckLease($a){
 $stage='settings'
 try{
  $rk=Get-Item -LiteralPath ("HKLM:\SOFTWARE\VMware, Inc.\VMnetLib\VMnetConfig\"+$a.device) -ErrorAction SilentlyContinue
  if(!$rk){$rk=Get-Item -LiteralPath ("HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib\VMnetConfig\"+$a.device)}
  $dh=$rk.OpenSubKey('DHCP')
  if(!$dh){throw 'Missing DHCP settings'}
  try{$enabled=[string]$dh.GetValue('UseDHCP',$null)}finally{$dh.Close()}
  if($enabled -eq '0'){LeaseResult disabled;return}
  if($enabled -ne '1'){throw 'Unknown DHCP state'}

  $stage='file'
  $dhcp=(Get-Content -LiteralPath (Join-Path $env:ProgramData 'VMware/vmnetdhcp.conf') -Raw) -replace '(?m)#.*$',''
  $stage='subnet'
  $netIp=($c.network -split '/')[0]
  $pool=[regex]::Matches($dhcp,'(?is)\bsubnet\s+'+[regex]::Escape($netIp)+'\s+netmask\s+([0-9.]+)\s*\{([^{}]*)\}')
  $bounds=RangeFor $c.network
  if($pool.Count -ne 1 -or (LeaseAddress $pool[0].Groups[1].Value) -ne ([uint32]::MaxValue-($bounds[1]-$bounds[0]))){
   throw 'Unknown DHCP scope'
  }
  $stage='ranges'
  $body=$pool[0].Groups[2].Value
  $ranges=[regex]::Matches($body,'(?i)\brange\s+(?:dynamic-bootp\s+)?([0-9.]+)\s+([0-9.]+)\s*;')
  if(!$ranges.Count -or $ranges.Count -ne [regex]::Matches($body,'(?i)\brange\b').Count){throw 'Incomplete DHCP ranges'}
  $n=NumberFor $c.guest
  $inPool=$false
  $text=foreach($r in $ranges){
   $first=LeaseAddress $r.Groups[1].Value
   $last=LeaseAddress $r.Groups[2].Value
   if($first -gt $last -or $first -le $bounds[0] -or $last -ge $bounds[1]){throw 'Invalid DHCP range'}
   if($n -ge $first -and $n -le $last){$inPool=$true}
   "$($r.Groups[1].Value)-$($r.Groups[2].Value)"
  }
  # Reservations can be declared outside a subnet block, including comma-separated lists.
  $stage='reservations'
  $reserved=$false
  $entries=[regex]::Matches($dhcp,'(?i)\bfixed-address\s+([^;{}]+);')
  if($entries.Count -ne [regex]::Matches($dhcp,'(?i)\bfixed-address\b').Count){throw 'Incomplete reservation'}
  foreach($entry in $entries){
   foreach($address in ($entry.Groups[1].Value -split ',')){
    if((LeaseAddress $address.Trim()) -eq $n){$reserved=$true}
   }
  }
  $reason=if($reserved -and $inPool){'inPoolAndReserved'}elseif($reserved){'reserved'}elseif($inPool){'inPool'}else{'outsidePool'}
  LeaseResult $reason ($text -join ', ')
 }catch{LeaseResult readFailed '' $stage}
}
function Baseline($a){
 Check adapter 'Dedicated host adapter' ($a.hostOnly -and $a.up -and $a.ip -eq $c.gateway -and $a.prefix -eq $c.prefix) "$($a.platform) / $($a.device) / $($a.ip)/$($a.prefix)"
 try{
  $ports=if($c.webGuest){@(53,80,443)}else{@($c.port)}
  $other=@(Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -in $ports -and $_.LocalAddress -in '0.0.0.0','::',$c.gateway -and $_.OwningProcess -ne $c.ownerPid})
  if($c.webGuest){
   $other+=@(Get-NetUDPEndpoint | Where-Object {$_.LocalPort -eq 53 -and $_.LocalAddress -in '0.0.0.0','::',$c.gateway -and $_.OwningProcess -ne $c.ownerPid})
  }
  Check listener 'Gateway port ownership' ($other.Count -eq 0) ("Unexpected listeners: "+$other.Count)
 }catch{Check listener 'Gateway port ownership' $false $_.Exception.Message}
 if($a.platform -eq 'VMware'){CheckLease $a}
 try{
  $sharing=New-Object -ComObject HNetCfg.HNetShare
  $seen=$false;$shared=$true
  foreach($conn in @($sharing.EnumEveryConnection)){
   $prop=$sharing.NetConnectionProps($conn)
   if(([guid]$prop.Guid) -eq ([guid]$a.guid)){$seen=$true;$shared=[bool]$sharing.INetSharingConfigurationForINetConnection($conn).SharingEnabled;break}
  }
  Check ics 'Internet Connection Sharing' ($seen -and !$shared) "Interface found=$seen; sharing=$shared"
 }catch{Check ics 'Internet Connection Sharing' $false $_.Exception.Message}
 try{
  $bindings=@(Get-NetAdapterBinding -Name $a.alias -AllBindings | Where-Object {$_.Enabled -and $_.ComponentID -in 'ms_bridge','vmware_bridge','vms_pp'})
  Check bridge 'Network bridge' ($bindings.Count -eq 0) (($bindings|ForEach-Object ComponentID) -join ',')
 }catch{Check bridge 'Network bridge' $false $_.Exception.Message}
 try{
  $local=RangeFor $c.network
  $overlap=@(Get-NetNat | Where-Object {$n=RangeFor $_.InternalIPInterfaceAddressPrefix; $n[0] -le $local[1] -and $local[0] -le $n[1]})
  Check nat 'Overlapping Windows NAT' ($overlap.Count -eq 0) ("Overlapping NATs: "+$overlap.Count)
 }catch{Check nat 'Overlapping Windows NAT' $false $_.Exception.Message}
 if($a.platform -eq 'Hyper-V'){
  try{
   $hns=Get-Service -Name hns -ErrorAction SilentlyContinue
   $conflicts=@()
   if($hns -and $hns.Status -eq 'Running'){
    $conflicts=@(Get-HnsNetwork | Where-Object {$net=$_;@($net.Subnets|Where-Object {$n=RangeFor $_.AddressPrefix; $n[0] -le $local[1] -and $local[0] -le $n[1]}).Count -or $net.Name -eq $a.device})
   }
   Check hns 'Hyper-V managed NAT / ICS' ($conflicts.Count -eq 0) ("Overlapping HNS networks: "+$conflicts.Count)
  }catch{Check hns 'Hyper-V managed NAT / ICS' $false $_.Exception.Message}
 }
 try{
  $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore)
  $bad=@($profiles|Where-Object {$_.Enabled -ne 'True' -or $_.DefaultInboundAction -ne 'Block' -or $_.AllowLocalFirewallRules -eq 'False' -or $_.AllowInboundRules -eq 'False'})
  Check firewall 'Windows Firewall profiles' ($profiles.Count -eq 3 -and $bad.Count -eq 0) (($bad | ForEach-Object Name) -join ',')
 }catch{Check firewall 'Windows Firewall profiles' $false $_.Exception.Message}
}
function Forwarding($a){
 $disabled=$true
 $detail=foreach($store in 'ActiveStore','PersistentStore'){
  try{
   $interfaces=@(Get-NetIPInterface -InterfaceIndex $a.index -PolicyStore $store)
   # An address family without an explicit persistent override may be absent.
   if($interfaces | Where-Object {$_.Forwarding -ne 'Disabled'}){$disabled=$false}
   $values=if($interfaces.Count){($interfaces|ForEach-Object {"$($_.AddressFamily)=$($_.Forwarding)"}) -join ' '}else{'no entries'}
   if($store -eq 'ActiveStore' -and !($interfaces | Where-Object AddressFamily -eq IPv4)){
    $disabled=$false
    $values+=' IPv4=missing'
   }
   "$store = $values"
  }catch{$disabled=$false;"$store = $($_.Exception.Message)"}
 }
 Check forwarding 'IPv4/IPv6 forwarding' $disabled ($detail -join ' / ')
}
function Definitions{
 if($c.webGuest){
  return @(
   [pscustomobject]@{tag='TCP';protocol='TCP';ports=@('1-52','54-79','81-442','444-65535');action='Block';address='Any'}
   [pscustomobject]@{tag='UDP';protocol='UDP';ports=@('1-52','54-65535');action='Block';address='Any'}
   [pscustomobject]@{tag='Gateway';protocol='TCP';ports=@('53','80','443');action='Allow';address=$c.gateway}
   [pscustomobject]@{tag='DNS';protocol='UDP';ports=@('53');action='Allow';address=$c.gateway}
  )
 }
 $ports=@()
 if([int]$c.port -gt 1){$ports+=if([int]$c.port -eq 2){'1'}else{"1-$([int]$c.port-1)"}}
 if([int]$c.port -lt 65535){$ports+=if([int]$c.port -eq 65534){'65535'}else{"$([int]$c.port+1)-65535"}}
 @(
 [pscustomobject]@{tag='TCP';protocol='TCP';ports=$ports;action='Block';address='Any'}
 [pscustomobject]@{tag='UDP';protocol='UDP';ports=@('Any');action='Block';address='Any'}
 [pscustomobject]@{tag='Gateway';protocol='TCP';ports=@([string]$c.port);action='Allow';address=$c.gateway}
 )
}
function FilterSet($values){
 # NetSecurity can return a comma-separated port list and exact IPv4 masks.
 $parts=foreach($value in $values){
  foreach($part in ([string]$value -split ',')){
   $v=$part.Trim() -replace '\s*-\s*','-'
   if($v -match '^([0-9.]+)/(32|255\.255\.255\.255)$'){$v=$Matches[1]}
   if($v -match '^(\d+)-\1$'){$v=$Matches[1]}
   $v
  }
 }
 (@($parts|Sort-Object) -join ',')
}
function RuleOwner($tag,$rules){
 if(!$rules.Count){return 'absent'}
 if($rules.Count -ne 1 -or $rules[0].Name -ne ($base+$tag)){return 'unknown'}
 $source=[string]$rules[0].PolicyStoreSourceType
 if($rules[0].Group -ne $group -or $source -in 'GroupPolicy','Dynamic','Generated','Hardcoded'){return 'foreign'}
 if($source -and $source -ne 'Local'){return 'unknown'}
 return 'managed'
}
function ReadRule($tag,$store){
 $key="$tag/$store"
 if($null -ne $ruleOwners){$ruleOwners[$key]='unknown'}
 $rules=@()
 if($null -ne $webAudit -and $tag -ne 'Guard'){
  if(!$webAudit.ContainsKey($store)){throw 'Could not verify the complete G7 firewall rule set.'}
  $rules=@($webAudit[$store] | Where-Object {$_.Name -eq ($base+$tag)})
 }else{
  try{$rules=@(Get-NetFirewallRule -PolicyStore $store -Name ($base+$tag) -ErrorAction Stop)}
  catch{if($_.CategoryInfo.Category -ne 'ObjectNotFound'){throw}}
 }
 if($null -ne $ruleOwners){
  try{$ruleOwners[$key]=RuleOwner $tag $rules}catch{$ruleOwners[$key]='unknown'}
 }
 $rules
}
function HostResult($obj){
 if($Mode -in 'Audit','Harden','Undo' -and ($checks|Where-Object {$_.id -eq 'adapter' -and $_.ok})){
  $obj.adapterIdentity=[ordered]@{platform=$a.platform;device=$a.device;guid=$a.guid;index=$a.index}
  # Audit/Harden reuse the final readback. Undo starts a fresh read of both stores.
  if($null -eq $ruleOwners){$ruleOwners=@{}}
  $tags=@('TCP','UDP','Gateway','Guard')
  if($c.webGuest){$tags+='DNS'}
  $records=foreach($tag in $tags){
   foreach($store in 'ActiveStore','PersistentStore'){
    if(!$ruleOwners.ContainsKey("$tag/$store")){
     try{$null=ReadRule $tag $store}catch{$ruleOwners["$tag/$store"]='unknown'}
    }
   }
   $active=$ruleOwners["$tag/ActiveStore"]
   $persistent=$ruleOwners["$tag/PersistentStore"]
   $owner=if('unknown' -in $active,$persistent){'unknown'}
          elseif('foreign' -in $active,$persistent){'foreign'}
          elseif($active -eq $persistent){$active}
          else{'unknown'}
   [ordered]@{name=$base+$tag;owner=$owner}
  }
  $obj.deployment=[ordered]@{
   guid=$a.guid;alias=$a.alias;gateway=$a.ip;guest=$c.guest
   port=[int]$c.port;prefix=[int]$a.prefix;id=$c.id;rules=@($records)
  }
 }
 if($Mode -eq 'Undo'){
  $obj.operation='undo-host'
  if($obj.ok -and (!$obj.deployment -or @($obj.deployment.rules|Where-Object owner -ne 'absent').Count)){
   $obj.ok=$false
   $obj.message='Guest firewall removal could not be verified in both policy stores.'
  }
 }
 Result $obj
}
function RuleOK($def,$store,$explain=$null){
 $rules=@(ReadRule $def.tag $store)
 $r=$rules[0]
 if((RuleOwner $def.tag $rules) -ne 'managed' -or $r.Enabled -ne 'True' -or $r.Direction -ne 'Inbound' -or $r.Action -ne $def.action -or $r.Profile -ne 'Any'){return $false}
 $port=$r|Get-NetFirewallPortFilter
 $addr=$r|Get-NetFirewallAddressFilter
 $int=$r|Get-NetFirewallInterfaceFilter
 $app=$r|Get-NetFirewallApplicationFilter
 $svc=$r|Get-NetFirewallServiceFilter
 $exe=if($def.action -eq 'Allow'){$c.program}else{'Any'}
 $programMatches=[Environment]::ExpandEnvironmentVariables([string]$app.Program) -eq $exe
 if(!$programMatches -and $def.action -eq 'Allow' -and $null -ne $explain){$explain.programMismatch=$true}
 $protocol=[string]$port.Protocol
 if($protocol -eq '256'){$protocol='Any'}
 if($protocol -eq '6'){$protocol='TCP'}elseif($protocol -eq '17'){$protocol='UDP'}
 return ($protocol -eq $def.protocol -and (FilterSet $port.LocalPort) -eq (FilterSet $def.ports) -and (FilterSet $port.RemotePort) -eq 'Any' -and
  (FilterSet $addr.LocalAddress) -eq $def.address -and (FilterSet $addr.RemoteAddress) -eq $c.guest -and
  @($int.InterfaceAlias).Count -eq 1 -and [string]$int.InterfaceAlias -eq $c.alias -and
  $programMatches -and $svc.Service -eq 'Any')
}
function RuleIssues($def,$explain=$null){
 foreach($store in 'ActiveStore','PersistentStore'){
  try{if(!(RuleOK $def $store $explain)){$store}}
  catch{
   if($null -ne $ruleOwners){$ruleOwners["$($def.tag)/$store"]='unknown'}
   throw "$($def.tag) / $store / $($_.Exception.Message)"
  }
 }
}
function AssertUndoTarget($def,$rules){
 # The historical rule ID includes only alias + guest. A different gateway/port
 # can reuse the same names. Check the live scope, never authorize from history.
 if(!$rules.Count){return}
 if((RuleOwner $def.tag $rules) -ne 'managed'){throw 'Firewall rule ownership could not be confirmed.'}
 $r=$rules[0]
 $port=$r|Get-NetFirewallPortFilter
 $addr=$r|Get-NetFirewallAddressFilter
 $int=$r|Get-NetFirewallInterfaceFilter
 $protocol=[string]$port.Protocol
 if($protocol -eq '6'){$protocol='TCP'}elseif($protocol -eq '17'){$protocol='UDP'}
 if($protocol -eq '256'){$protocol='Any'}
 if($r.Direction -ne 'Inbound' -or $r.Action -ne $def.action -or $protocol -ne $def.protocol -or
    (FilterSet $port.LocalPort) -ne (FilterSet $def.ports) -or (FilterSet $port.RemotePort) -ne 'Any' -or
    (FilterSet $addr.LocalAddress) -ne $def.address -or (FilterSet $addr.RemoteAddress) -ne $c.guest -or
    @($int.InterfaceAlias).Count -ne 1 -or [string]$int.InterfaceAlias -ne $c.alias){
  throw 'Firewall rule scope does not match the selected deployment.'
 }
}
function RemoveOwned($tag,$undoDef=$null){
 $rules=@(ReadRule $tag PersistentStore)
 if(!$rules.Count){return}
 if((RuleOwner $tag $rules) -ne 'managed'){throw 'Firewall rule ownership could not be confirmed.'}
 if($undoDef){AssertUndoTarget $undoDef $rules}
 $rules[0]|Remove-NetFirewallRule
}
function AddRule($d){
 $exe=if($d.action -eq 'Allow'){$c.program}else{'Any'}
 New-NetFirewallRule -Name ($base+$d.tag) -DisplayName ($base+$d.tag) -Group $group -Direction Inbound -Enabled True -Profile Any -InterfaceAlias $c.alias -Protocol $d.protocol -LocalPort $d.ports -LocalAddress $d.address -RemoteAddress $c.guest -Program $exe -Action $d.action -PolicyStore PersistentStore | Out-Null
}
$ruleOwners=$null
$webAudit=$null
try{
 $rows=@(Inventory)
 if($Mode -eq 'Inventory'){Result @{ok=$true;supported=$true;interfaces=$rows;message='Windows isolated virtual networks'};exit}
 $sel=@($rows|Where-Object {$_.alias -ceq $c.alias -and $_.ip -eq $c.gateway})
 if($sel.Count -ne 1){throw 'The selected address must belong to exactly one verified host virtual adapter'}
 $a=$sel[0]
 if($c.expectedAdapterGuid -and $a.guid -ne $c.expectedAdapterGuid){throw 'Selected adapter identity changed before maintenance.'}
 $base='VMGate-'+$c.id+'-';$group='VMGate managed guest boundary'
 if($c.webGuest){
  if($a.platform -ne 'VMware' -or $a.device -ne 'vmnet1' -or !$c.expectedAdapterGuid){throw 'Expected a pinned VMware VMnet1 adapter'}
  $base='VMGate-G7-'+$c.id+'-'
  $group='VMGate G7 web guest boundary'
 }
 $defs=@(Definitions)
 $guardDef=[pscustomobject]@{tag='Guard';protocol='TCP';ports=@('Any');action='Block';address='Any'}
 if($c.webGuest){$guardDef.protocol='Any'}
 Baseline $a
 if($Mode -eq 'Undo'){
  if(!($checks|Where-Object {$_.id -eq 'adapter' -and $_.ok})){throw 'Select the original Host-only adapter before restoring'}
  # Validate all names before the first removal. Remove the gateway allow first.
  $allDefs=@($defs[2],$defs[0],$defs[1],$guardDef)
  if($c.webGuest){$allDefs=@($defs[3])+$allDefs}
  foreach($d in $allDefs){
   foreach($store in 'ActiveStore','PersistentStore'){
    AssertUndoTarget $d @(ReadRule $d.tag $store)
   }
  }
  foreach($d in $allDefs){RemoveOwned $d.tag $d}
  HostResult @{ok=$true;supported=$true;checks=@();message='Guest firewall removal verified in both policy stores.'};exit
 }
 $failure=''
 if($Mode -eq 'Harden'){
  if(@($checks|Where-Object {!$_.ok}).Count){throw 'Fix the failed Host-only, sharing or firewall checks before applying'}
  # Hold this guest closed during replacement. On errors Guard stays in place until retry or explicit Undo.
  try{
   $guard=ReadRule Guard PersistentStore
   if(!$guard){AddRule $guardDef}
   elseif($guard.Group -ne $group){throw 'A firewall rule name is already in use'}
   $issues=@(RuleIssues $guardDef)
   if($issues.Count){throw ('Guard verification failed in '+($issues -join ', '))}
   foreach($iface in @(Get-NetIPInterface -InterfaceIndex $a.index -PolicyStore ActiveStore)){
    Set-NetIPInterface -InterfaceIndex $a.index -AddressFamily $iface.AddressFamily -Forwarding Disabled
   }
   foreach($d in $defs){if(RuleIssues $d){RemoveOwned $d.tag;AddRule $d}}
  }catch{$failure=$_.Exception.Message}
 }
 # Report all post-write checks, even after a partial update. Never release on a failed write or readback.
 $ruleOwners=@{}
 Forwarding $a
 if($Mode -eq 'Audit' -and $c.webGuest){
  # One exact-name read per store for this audit only. RuleOK still checks each
  # rule and its associated filters. Guard is always read afresh at the end.
  $webAudit=@{}
  $names=[string[]]@($defs | ForEach-Object {$base+$_.tag})
  foreach($store in 'ActiveStore','PersistentStore'){
   try{
    $found=@(Get-NetFirewallRule -PolicyStore $store -Name $names -ErrorAction Stop)
    if($found.Count -eq $names.Count -and @(Compare-Object $names @($found.Name)).Count -eq 0){
     $webAudit[$store]=$found
    }
   }catch{
    # Missing, partial or ambiguous sets stay unknown and cannot pass ReadRule.
   }
  }
 }
 foreach($d in $defs){
  $detail="$($c.guest) / $($a.alias) / "+($d.ports -join ',')
  $explain=@{}
  try{$issues=@(RuleIssues $d $explain)}catch{$issues=@($_.Exception.Message)}
  if($issues.Count){$detail+=' / failed: '+($issues -join ', ')}
  Check ('rule'+$d.tag) ('Guest ingress / '+$d.tag) (!$issues.Count) $detail
  if($explain.programMismatch){$checks[$checks.Count-1]['reason']='programMismatch'}
 }
 if($Mode -eq 'Harden' -and !$failure -and !($checks|Where-Object {!$_.ok})){
  try{RemoveOwned 'Guard'}catch{$failure=$_.Exception.Message}
 }
 $held=@(foreach($store in 'ActiveStore','PersistentStore'){
  try{if(ReadRule Guard $store){$store}}catch{"$store = $($_.Exception.Message)"}
 })
 Check ready 'Maintenance block released' (!$held.Count) ($held -join ', ')
 if($failure){throw $failure}
 $ok=(@($checks|Where-Object {!$_.ok}).Count -eq 0)
 HostResult @{ok=$ok;supported=$true;checks=$checks;message=$(if($ok){'Host isolation verified'}else{'Host isolation incomplete'})}
}catch{HostResult @{ok=$false;supported=$true;interfaces=@();checks=$checks;message=$_.Exception.Message}}
