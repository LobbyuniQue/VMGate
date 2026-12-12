#!/usr/bin/env python3
"""Open the Linux control panel in the current user's browser."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import webbrowser

base = Path(__file__).resolve().parent
app = base / "app" / "app.py"
if not app.is_file():
    app = base.parent / "app.py"
if sys.version_info < (3, 11):
    sys.exit("VMGate requires system Python 3.11 or newer.")
args = [sys.executable, "-E", "-s", "-B", str(app), "--no-browser", "--emit-entry"]
if os.geteuid() == 0:
    os.execv(sys.executable, args)
pkexec = shutil.which("pkexec")
if not pkexec:
    sys.exit("Run sudo python3 app/app.py --no-browser --emit-entry and open its local URL.")
p = subprocess.Popen([pkexec, *args], stdout=subprocess.PIPE, text=True, start_new_session=True)
url = p.stdout.readline().strip()
p.stdout.close()
if not re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/open\?key=[A-Za-z0-9_-]{40,50}", url):
    sys.exit("VMGate could not start or local authentication was cancelled.")
if not webbrowser.open(url):
    print(url)
