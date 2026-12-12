@echo off
setlocal
pushd "%~dp0" || exit /b 1
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
if not exist "%CSC%" (
  echo Microsoft .NET Framework 4.x is required.
  goto error
)
echo VMGate - building the optional Windows tray observer...
"%CSC%" /nologo /target:winexe /platform:anycpu /utf8output /codepage:65001 /optimize+ /out:VMGate-Observer.exe /reference:System.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll Observer.cs
if errorlevel 1 goto error
start "" "%~dp0VMGate-Observer.exe"
popd
exit /b 0
:error
echo If the observer is already running, exit it from the system tray first.
pause
popd
exit /b 1
