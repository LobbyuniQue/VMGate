# G7 Windows extension. Compiled with the pinned recovery functions by g7.py.
if($cfg.mode -cne 'web-dns-v1' -or $cfg.mac -cnotmatch '\A[a-f0-9]{12}\z' -or $cfg.port -ne 443 -or $cfg.pairingId -cnotmatch '\A[a-f0-9]{48}\z'){throw 'Invalid G7 web manifest.'}
function TargetAdapter {
 $pc=VmOnly
 $nics=@(Get-NetAdapter -Physical)
 if($pc.Manufacturer -notmatch 'VMware' -or $nics.Count -ne 1 -or ($nics[0].MacAddress -replace '[:-]','').ToLowerInvariant() -cne $cfg.mac){
  throw 'This package belongs to a different VMware adapter.'
 }
 $nics[0]
}
$null=TargetAdapter
function Confirm-G7State($s){
 if($s.mode -cne $cfg.mode -or $s.mac -cne $cfg.mac -or (Get-GuestDigest $policy) -cne $s.recoveryDigest){
  throw 'G7 identity or the original firewall recovery file changed. Keep the virtual cable disconnected.'
 }
}
# INSTALL-ONLY
$dnsRule='VMGate-Guest-WebDNS'
$tcpOpen=@('53','80','443')
$tcpDeny=@('1-52','54-79','81-442','444-65535')
$udpDeny=@('1-52','54-65535')

function Set-G7Recovery($record,$digest){
 $record|Add-Member -Force -NotePropertyName mode -NotePropertyValue $cfg.mode
 $record|Add-Member -Force -NotePropertyName mac -NotePropertyValue $cfg.mac
 $record|Add-Member -Force -NotePropertyName recoveryDigest -NotePropertyValue $digest
}
function Install-Offline {
 $pc=VmOnly
 $a=TargetAdapter
 if($a.Status -ne 'Disconnected' -or @(Get-NetAdapter|Where-Object Status -eq 'Up').Count){throw 'Disconnect the virtual cable before installing or upgrading.'}
 if(!(Test-Path -LiteralPath $stateFile)){Snapshot}
 $s=ReadProtectedState
 $v=Read-GuestVersion $s
 Assert-GuestOwner $s $pc
 $null=AdapterFor $s
 if($s.guid -ne [string]$a.InterfaceGuid -or $s.gateway -ne $cfg.gateway -or ($v -and $s.prefix -ne $cfg.prefix)){throw 'Use the original isolated adapter, host and subnet.'}
 if($s.stage -notin 'installed','held','snapshot','applying'){throw 'Review the original installation before continuing.'}
 if($v -eq 7){
  # A pre-release first install could stop between Snapshot and conversion.
  $legacyPartial=$s.stage -in 'snapshot','applying' -and
   !@($s.PSObject.Properties.Name|Where-Object {$_ -in 'mode','mac','recoveryDigest'}).Count
  if(!$legacyPartial){Confirm-G7State $s}
 }
 $digest=Get-GuestDigest $policy
 $before=Get-GuestDigest $stateFile
 RemoveReceipt
 EnforceHold
 DisableOutboundAllows
 # Mark applying before conversion so interrupted upgrades remain recoverable.
 Stage $s 'applying'
 $new=Convert-GuestRecord $s
 $new.guest=$cfg.guest
 $new.port=[int]$cfg.port
 Set-G7Recovery $new $digest
 Write-GuestRecord $new $before
 $s=LoadState $pc
 Confirm-G7State $s
 VerifyHold
 'G7 OFFLINE LOCK VERIFIED'
}
function Assert-WebRules($s,[bool]$held){
 $a=AdapterFor $s
 CheckAdapter $a
 Confirm-G7State $s
 foreach($store in 'PersistentStore','ActiveStore'){
  CheckProfiles $store
  $allow=@(Get-NetFirewallRule -PolicyStore $store -Enabled True -Direction Outbound -Action Allow)
  if($allow.Count -ne 2 -or $keep -notin $allow.Name -or $dnsRule -notin $allow.Name){throw "Unexpected outbound allow rule in $store."}
  CheckRule $store $keep Allow TCP $tcpOpen $cfg.gateway $a.Name
  CheckRule $store $dnsRule Allow UDP '53' $cfg.gateway $a.Name
  CheckRule $store 'VMGate-Guest-OtherIPv4' Block Any Any (OtherIPv4Ranges)
  CheckRule $store 'VMGate-Guest-IPv6' Block Any Any @('::/1','8000::/1')
  CheckRule $store 'VMGate-Guest-UDP' Block UDP $udpDeny
  CheckRule $store 'VMGate-Guest-Ports' Block TCP $tcpDeny $cfg.gateway
  if($held){CheckRule $store $freeze Block}
  elseif(Get-NetFirewallRule -Name $freeze -PolicyStore $store -ErrorAction SilentlyContinue){throw 'Maintenance lock is still active.'}
 }
 $ip=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4)
 if($ip.Count -ne 1 -or $ip[0].IPAddress -ne $cfg.guest -or $ip[0].PrefixLength -ne $cfg.prefix -or $ip[0].AddressState -ne 'Preferred'){throw 'Guest IP or subnet is not ready.'}
 $dns=Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4
 if(($dns.ServerAddresses -join ',') -ne $cfg.gateway){throw 'The gateway must be the sole IPv4 DNS server.'}
 $proxy=Get-ItemProperty -LiteralPath $s.proxyKey
 if($proxy.ProxyEnable -ne 0 -or $proxy.ProxyServer -or $proxy.AutoConfigURL -or $proxy.ProxyOverride){throw 'Explicit proxy settings are still active.'}
}
function Set-WebNetwork($s){
 $a=AdapterFor $s
 CheckAdapter $a
 EnforceHold
 Stage $s 'applying'
 foreach($name in $keep,$dnsRule,'VMGate-Guest-OtherIPv4','VMGate-Guest-IPv6','VMGate-Guest-Ports','VMGate-Guest-UDP'){
  $old=Get-NetFirewallRule -Name $name -PolicyStore PersistentStore -ErrorAction SilentlyContinue
  if($old){
   if($old.Group -ne $group){throw 'Rule belongs to another application.'}
   $old|Remove-NetFirewallRule
  }
 }
 DisableOutboundAllows
 Rule 'VMGate-Guest-OtherIPv4' Block Any Any (OtherIPv4Ranges)
 Rule 'VMGate-Guest-IPv6' Block Any Any @('::/1','8000::/1')
 Rule 'VMGate-Guest-UDP' Block UDP $udpDeny
 Rule 'VMGate-Guest-Ports' Block TCP $tcpDeny $cfg.gateway
 Rule $keep Allow TCP $tcpOpen $cfg.gateway $a.Name
 Rule $dnsRule Allow UDP '53' $cfg.gateway $a.Name
 $idx=$a.ifIndex
 Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled
 $all=@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue|Where-Object PrefixOrigin -in 'Manual','Dhcp')
 if($all.Count -ne 1 -or $all[0].IPAddress -ne $cfg.guest -or $all[0].PrefixLength -ne $cfg.prefix){
  $all|Remove-NetIPAddress -Confirm:$false
  New-NetIPAddress -InterfaceIndex $idx -IPAddress $cfg.guest -PrefixLength $cfg.prefix|Out-Null
 }
 Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $cfg.gateway
 Set-ItemProperty -LiteralPath $s.proxyKey -Name ProxyEnable -Type DWord -Value 0
 foreach($name in 'ProxyServer','AutoConfigURL','ProxyOverride'){
  Remove-ItemProperty -LiteralPath $s.proxyKey -Name $name -ErrorAction SilentlyContinue
 }
 NotifyProxy
 Clear-DnsClientCache
 for($i=0;$i -lt 16;$i++){
  if(@(Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue|Where-Object {$_.IPAddress -eq $cfg.guest -and $_.AddressState -eq 'Preferred'}).Count){break}
  Start-Sleep -Seconds 1
 }
 Assert-WebRules $s $true
 Get-NetFirewallRule -PolicyStore PersistentStore -Name $freeze|Remove-NetFirewallRule
}
function Invoke-G7($step){
 $null=TargetAdapter
 if($step -eq 'Offline'){Install-Offline;return}
 $s=LoadState
 if($step -eq 'Seal'){
  EnforceHold
  Stage $s 'applying'
  RemoveReceipt
  'G7 SEALED'
  return
 }
 try{
  Confirm-G7State $s
  RemoveReceipt
  if($step -eq 'Finish' -and $s.stage -eq 'applying'){
   VerifyHold $true
   Set-WebNetwork $s
  }elseif($s.stage -ne 'installed'){throw 'Complete the offline lock and setup first.'}
  Assert-WebRules $s $false
  if($s.stage -ne 'installed'){Stage $s 'installed'}
  $now=[datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ',[Globalization.CultureInfo]::InvariantCulture)
  SaveReceipt ([ordered]@{schema=2;mode=$cfg.mode;pairingId=$cfg.pairingId;guestIp=$cfg.guest;listenIp=$cfg.gateway;prefix=[int]$cfg.prefix;mac=$cfg.mac;installed=$true;platform='Windows';checkedAt=$now;guestBuild=7;proxyEnabled=$false;defaultRoute=$false;dns=$cfg.gateway;tcp=@(53,80,443);udp=@(53)})
  "G7 VERIFIED $now / TCP 53,80,443 + UDP 53 / proxy off / no default route"
 }catch{LockAfterFailure $s $_.Exception.Message}
}
if($Action -ne 'Panel'){
 try{Invoke-G7 $Action}
 catch{Write-Host $_.Exception.Message -ForegroundColor Red;Write-Host $_.ScriptStackTrace;exit 1}
 exit 0
}
$form=New-Object Windows.Forms.Form
$form.Text='VMGate | G7 Web Gateway'
$form.ClientSize=New-Object Drawing.Size(660,295)
$form.Font=[Drawing.Font]::new('Segoe UI',10)
$form.StartPosition='CenterScreen'
$form.MaximizeBox=$false
$form.FormBorderStyle='FixedDialog'
$label=New-Object Windows.Forms.Label
$label.SetBounds(20,16,620,117)
$label.Text="G7   /   Transparent web and system proxy   /   Windows guest"+[Environment]::NewLine+"Guest $($cfg.guest)    DNS and web $($cfg.gateway)"+[Environment]::NewLine+"1. Disconnect the virtual cable. Lock offline to install or upgrade."+[Environment]::NewLine+"2. Reconnect only the verified host-only network, then finish setup."
$form.Controls.Add($label)
$result=New-Object Windows.Forms.Label
$result.SetBounds(20,204,620,78)
$result.Text='Keep the matching G7 removal package. Use Check / export to renew your 15-minute receipt.'
$form.Controls.Add($result)
$i=0
foreach($item in 'Offline','Finish','Check','Seal'){
 $b=New-Object Windows.Forms.Button
 $b.SetBounds((20+156*$i),141,150,42)
 $b.Text=@('1. Offline lock','2. Finish setup','Check / export','Lock all traffic')[$i]
 $b.Tag=$item
 $b.Add_Click({
  $step=$this.Tag
  if($step -in 'Offline','Finish' -and !(Agree 'Apply the G7 firewall and network protection to this guest?')){return}
  try{$form.Enabled=$false;$result.Text=(Invoke-G7 $step|Out-String)}
  catch{Tell $_.Exception.Message 'G7 stopped'}
  finally{$form.Enabled=$true}
 })
 $form.Controls.Add($b)
 $i++
}
[void]$form.ShowDialog()
