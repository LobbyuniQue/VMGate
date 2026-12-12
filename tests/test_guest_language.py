"""Inspect the exported Windows kit without starting its installer."""
import io
import os
from pathlib import Path
import subprocess
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy.kit import build_kit


class GuestLanguageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cfg = dict(guestIp="192.168.163.20", listenIp="192.168.163.1",
                   listenPort=18443, pairingId="offline-guest-ui")
        with zipfile.ZipFile(io.BytesIO(build_kit(cfg))) as kit:
            cls.installer = kit.read("guest-windows.ps1").decode("utf-8-sig")
            cls.launcher = kit.read("Windows-Setup.cmd").decode("ascii")
            cls.instructions = kit.read("README.txt").decode("utf-8-sig")

    def test_english_guest_needs_no_optional_fonts(self):
        self.assertTrue(self.installer.isascii(), "Guest script contains non-ASCII text")
        self.assertIn("Segoe UI", self.installer)
        self.assertIn("guest-windows.ps1", self.launcher)
        first_section = self.instructions.split("Chinese instructions", 1)[0]
        self.assertTrue(first_section.isascii(), "Start README with English instructions")
        for term in ("Windows-Setup.cmd", "Lock offline", "Finish setup",
                     "Check and export", "VMGate-Receipt.json", "Restore"):
            self.assertIn(term, first_section)

    def test_policy_refresh_guidance_stays_visible(self):
        note = next(line for line in self.installer.splitlines() if line.startswith("$note.Text="))
        english = self.instructions.split("Chinese instructions", 1)[0]
        for term in ("edge://policy", "Reload Policies", "EncryptedClientHelloEnabled", "false"):
            self.assertIn(term, note)
            self.assertIn(term, english)
        self.assertIn("edge://restart", english)

    @unittest.skipUnless(os.name == "nt", "Windows PowerShell button callbacks")
    def test_offline_button_confirmations_and_feedback(self):
        # Load only the UI strings and buttons. Every action uses an in-memory stand-in.
        messages = "\n".join(line for line in self.installer.splitlines()
                             if line.startswith(("$edgeReload=", "$edgeRestart=", "$edgeVerify=")))
        declarations = "\n".join(line for line in self.installer.splitlines()
                                 if line.startswith("Button '"))
        self.assertEqual(len(declarations.splitlines()), 4)
        fixture = r"""
$ErrorActionPreference='Stop'
$buttons=@{}
$ui=@{confirm=$false; calls=''; notice=''}
function Button($title,$x,$width,$fn){$buttons[$title]=$fn}
function Agree($s){return $ui.confirm}
function Tell($s,$title){$ui.notice="$title $s"}
function Bootstrap {$ui.calls+='L'}
function Prepare {$ui.calls+='F'}
function Recheck {$ui.calls+='C'}
function Undo {$ui.calls+='R'}
function VerifyEdgeNotice([switch]$Restored) {
 foreach($term in 'edge://policy','Reload Policies','edge://restart'){
  if(!$ui.notice.Contains($term)){throw "Missing policy refresh guidance: $term"}
 }
 if($Restored){
  if($ui.notice.Contains('false')){throw 'Restore must respect the original value'}
 }else{
  foreach($term in 'registry','EncryptedClientHelloEnabled','false','OK'){
   if(!$ui.notice.Contains($term)){throw "Missing registry check guidance: $term"}
  }
 }
}
""" + messages + "\n" + declarations + r"""
& $buttons['1. Lock offline']
& $buttons['Restore']
if($ui.calls){throw 'Cancel changed the guest'}
$ui.confirm=$true
& $buttons['1. Lock offline']
if($ui.notice -notmatch 'Host-only'){throw 'Missing cable guidance'}
& $buttons['2. Finish setup']
if($ui.notice -notmatch 'VMGate-Receipt.json'){throw 'Missing handoff guidance'}
VerifyEdgeNotice
& $buttons['Check and export']
VerifyEdgeNotice
& $buttons['Restore']
VerifyEdgeNotice -Restored
if($ui.calls -cne 'LFCR'){throw 'Wrong button action'}
function Recheck {throw 'simulated failure'}
& $buttons['Check and export']
if($ui.notice -notmatch 'simulated failure'){throw 'Lost failure reason'}
'passed'
"""
        ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
        result = subprocess.run([str(ps), "-NoProfile", "-NonInteractive", "-Command", fixture],
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        self.assertIn(b"passed", result.stdout)
