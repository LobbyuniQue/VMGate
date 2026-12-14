@echo off
setlocal
pushd "%~dp0"
if not exist "%LOCALAPPDATA%\VMGate-Lab\G7-Web-03\g7.json" (
 echo No enrolled G7 profile for this Windows user.
 pause
 exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; $dir=(Get-Location).Path; $p=Start-Process -WindowStyle Hidden -FilePath (Join-Path $dir 'runtime\python.exe') -WorkingDirectory $dir -ArgumentList ('-B -X utf8 -m app --g7 --state-dir '+[char]34+$env:LOCALAPPDATA+'\VMGate-Lab\G7-Web-03'+[char]34) -PassThru; if($p.WaitForExit(3500) -and $p.ExitCode){exit 1}"
if errorlevel 1 (
 echo Could not open G7. Check the paired profile and run this launcher as administrator.
 pause
)
popd
