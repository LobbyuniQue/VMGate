# Read-only. This program never installs, enables or repairs network settings.
$ErrorActionPreference='Stop'
$cfg=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'check.json') -Encoding UTF8 -Raw | ConvertFrom-Json
if($cfg.schema -ne 1 -or $cfg.challenge -cnotmatch '^[0-9a-f]{32}$' -or
   ($cfg.port -isnot [int] -and $cfg.port -isnot [long]) -or
   $cfg.online -isnot [bool] -or $cfg.regional -isnot [bool] -or
   $cfg.port -lt 1024 -or $cfg.port -gt 65535 -or $cfg.prefix -lt 8 -or $cfg.prefix -gt 30 -or
   [string]([ipaddress]$cfg.gateway) -ne $cfg.gateway -or [string]([ipaddress]$cfg.guest) -ne $cfg.guest -or
   $cfg.gateway -notmatch '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'){
 throw 'Invalid diagnostic input.'
}
$group='VMGate Guest Boundary'
$keep='VMGate-Guest-Gateway'
# VMGATE_SHARED_READONLY_CHECKS
function WebHead([string]$url,[int]$seconds){
 $p="http://$($cfg.gateway):$($cfg.port)"
 $lines=@(& "$env:SystemRoot\System32\curl.exe" -q -s -o NUL --head --max-time $seconds --proxy $p --noproxy invalid.invalid -w '%{http_connect}:%{http_code}' $url)
 $exitCode=$LASTEXITCODE
 if($lines.Count -ne 1 -or $lines[0] -notmatch '^(\d{3}):(\d{3})$'){return $null}
 return @{connect=[int]$Matches[1];https=[int]$Matches[2];code=[int]$exitCode}
}
function Test-LockedEntry([ipaddress]$address,[int]$port){
 # A proxy can accept TCP and stall during CONNECT. HTTP timeouts alone cannot prove a lock.
 $client=[Net.Sockets.TcpClient]::new($address.AddressFamily)
 $wait=$null
 try {
  $op=$client.BeginConnect($address,$port,$null,$null)
  $wait=$op.AsyncWaitHandle
  if(!$wait.WaitOne(4000)){return @{tcp='timeout'}}
  $client.EndConnect($op)
  return @{tcp='connected'}
 }catch{
  $reason=$_.Exception.GetBaseException()
  if($reason -is [Net.Sockets.SocketException]){
   if($reason.SocketErrorCode -eq [Net.Sockets.SocketError]::ConnectionRefused){return @{tcp='refused'}}
   if($reason.SocketErrorCode -eq [Net.Sockets.SocketError]::TimedOut){return @{tcp='timeout'}}
  }
  # A local permission error or invalid route is inconclusive.
  throw
 }finally{
  $client.Dispose()
  if($wait){$wait.Dispose()}
 }
}
function ReviewPolicy {
 $adapters=@(Get-NetAdapter | Where-Object Status -eq 'Up')
 if($adapters.Count -ne 1){ throw 'Expected exactly one active network adapter.' }
 $a=$adapters[0]
 CheckAdapter $a
 $ips=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 | Where-Object {$_.AddressState -eq 'Preferred'})
 if($ips.Count -ne 1 -or $ips[0].IPAddress -ne $cfg.guest -or $ips[0].PrefixLength -ne $cfg.prefix){
  throw 'Guest address or network prefix mismatch.'
 }
 $report.adapter=$true
 foreach($store in 'ActiveStore','PersistentStore'){
  CheckProfiles $store
  $rules=@(Get-NetFirewallRule -PolicyStore $store -Enabled True -Direction Outbound -Action Allow)
  if($rules.Count -ne 1 -or $rules[0].Name -ne $keep){throw 'Unexpected outbound allow rules.'}
  CheckRule $store $keep Allow TCP ([string]$cfg.port) $cfg.gateway $a.Name
  CheckRule $store 'VMGate-Guest-OtherIPv4' Block Any Any (OtherIPv4Ranges)
  CheckRule $store 'VMGate-Guest-Ports' Block TCP (OtherTcpPorts) $cfg.gateway
  CheckRule $store 'VMGate-Guest-IPv6' Block Any Any @('::/1','8000::/1')
  CheckRule $store 'VMGate-Guest-UDP' Block UDP
  if(Get-NetFirewallRule -PolicyStore $store -Name 'VMGate-Guest-Hold' -ErrorAction SilentlyContinue){
   throw 'The guest is still under a maintenance block.'
  }
 }
 $report.boundary=$true
 $dns=Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4
 $report.dns=(@($dns.ServerAddresses) -join ',') -eq '127.0.0.1'
 $proxy=Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
 $report.proxy=$proxy.ProxyEnable -eq 1 -and $proxy.ProxyServer -eq "$($cfg.gateway):$($cfg.port)" -and !$proxy.AutoConfigURL -and !$proxy.ProxyOverride
 if(!$report.proxy -or !$report.dns){throw 'System proxy or DNS differs from the expected policy.'}
}
$report=[ordered]@{schema=1;challenge=$cfg.challenge;adapter=$null;boundary=$null;dns=$null;proxy=$null;
 gateway=$null;cn=$null;hk=$null;mo=$null;checkedAt=$null}
try {
 Write-Host 'Checking this guest and both firewall stores...'
 ReviewPolicy
 if($cfg.online){
  Write-Host 'Checking HTTPS using only the configured gateway...'
  $report.gateway=WebHead 'https://example.com/' 45
 }else{
  Write-Host 'Checking that the locked gateway refuses TCP or times out (up to 4 seconds)...'
  $report.gateway=Test-LockedEntry $cfg.gateway $cfg.port
  Write-Host ('Gateway TCP: '+$report.gateway.tcp)
 }
 if($cfg.regional -and $cfg.online -and $report.gateway.connect -eq 200 -and $report.gateway.https -eq 200){
  Write-Host 'Checking the three regional restrictions...'
  $report.cn=WebHead 'https://www.baidu.com/' 10
  $report.hk=WebHead 'https://www.gov.hk/' 10
  $report.mo=WebHead 'https://www.gov.mo/' 10
 }
}catch{
 Write-Host ('Incomplete check. '+$_.Exception.Message) -ForegroundColor Yellow
}
$report.checkedAt=[DateTime]::UtcNow.ToString('o')
$file=Join-Path $PSScriptRoot ('VMGate-Check-'+$cfg.challenge.Substring(0,8)+'.json')
[IO.File]::WriteAllText($file,($report | ConvertTo-Json -Depth 4),[Text.UTF8Encoding]::new($false))
Write-Host 'Import this result in the host console. Keep it private.'
Write-Host $file
if(!$report.boundary -or !$report.dns -or !$report.proxy){exit 1}
