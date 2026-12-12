# Build only the offline v1.2 to v1.2-rc.3 switch for an audited local pair.
param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[a-fA-F0-9]{64}$')]
    [string]$CandidateSha256
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$release = Join-Path $root '工作区\04-发布\v1.2-rc.3'
$stage = Join-Path $root '工作区\02-构建\v1.2-rc.3\切换工具'
$output = Join-Path $release 'VMGate-版本切换.exe'
if (Test-Path -LiteralPath $output) { throw 'A switcher already exists. Keep the existing release pair intact.' }
function Get-BundleSha256([string]$Path) {
    $digest = [Security.Cryptography.SHA256]::Create()
    try {
        $file = [IO.File]::OpenRead($Path)
        try { [BitConverter]::ToString($digest.ComputeHash($file)).Replace('-','') }
        finally { $file.Dispose() }
    } finally { $digest.Dispose() }
}
if ((Get-BundleSha256 (Join-Path $release 'VMGate-Windows-x64.zip')) -ne $CandidateSha256 -or
    (Get-BundleSha256 (Join-Path $root 'release\VMGate-Windows-x64.zip')) -ne '715F3901B8E56E3CE71B5474216F56336DF459E94C90BECFBD983A599FC2CB34') {
    throw 'Release pair mismatch.'
}
[void][IO.Directory]::CreateDirectory($stage)
$pin = Join-Path $stage ('ReleasePin-' + $CandidateSha256 + '.cs')
$code = 'static class ReleasePin {internal const string Candidate = "' + $CandidateSha256.ToUpperInvariant() + '";}'
[IO.File]::WriteAllText($pin, $code, [Text.Encoding]::ASCII)
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$source = Join-Path $PSScriptRoot 'VersionSwitch.cs'
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /codepage:65001 /r:System.Windows.Forms.dll /r:System.IO.Compression.dll "/out:$output" $source $pin
if ($LASTEXITCODE -ne 0) { throw 'Cannot build the offline version switcher.' }
Write-Output $output
