@echo off
setlocal
cd /d "%~dp0"
title VMGate RC.3 - Local lab
echo Running VMGate local checks. No VM or external network is used.
"runtime\python.exe" -I -B -X utf8 "app\experimental\report.py" "VMGate-Lab.html" --view
if errorlevel 1 (
  echo Some checks did not complete. Review the report timestamp and output above.
  pause
  exit /b 1
)
endlocal