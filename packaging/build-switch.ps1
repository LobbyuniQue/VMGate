# Build only the offline v1.2 to v1.2-rc.1 switch for this release pair.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$output = Join-Path $root 'release\candidate-v1.2-rc.1\VMGate-版本切换.exe'
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source = Join-Path $PSScriptRoot 'VersionSwitch.cs'
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 /r:System.Windows.Forms.dll /r:System.IO.Compression.dll "/out:$output" $source
if ($LASTEXITCODE -ne 0) { throw 'Cannot build the offline version switcher.' }
Write-Output $output
