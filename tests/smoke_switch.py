"""Exercise the pinned Windows switcher with a private copy of both releases."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = "v1.3.1"
FOLDER = Path("工作区", "04-发布", VERSION)
PORTABLE = "VMGate-Windows-x64"


PROBE = r"""
using System;
using System.IO;

class SwitchProbe {
    static void Main(string[] args) {
        try {Run(args[0]);}
        catch (Exception e) {Console.WriteLine(e.Message); Environment.ExitCode=5;}
    }
    static void Run(string mode) {
        var folder = AppDomain.CurrentDomain.BaseDirectory;
        var profile = Path.Combine(folder, "fixture");
        int moves = 0;
        var swap = new ReleaseSwitch(folder, profile, delegate(string from, string to) {
            if (++moves == 2 && mode == "rename-fails") throw new IOException("fixture");
            Directory.Move(from, to);
        });
        Console.WriteLine(swap.Current());
        if (mode == "busy") {
            using (File.Open(Path.Combine(profile, "instance.lock"), FileMode.Open, FileAccess.ReadWrite, FileShare.None))
                swap.Apply("v1.2");
        } else if (mode != "check") {
            swap.Apply(mode == "rename-fails" ? "v1.2" : mode);
            Console.WriteLine(swap.Current());
        }
    }
}
"""


def contents(path):
    return {p.relative_to(path).as_posix(): hashlib.sha256(p.read_bytes()).digest()
            for p in path.rglob("*") if p.is_file()}


def smoke():
    csc = Path(os.environ["WINDIR"], "Microsoft.NET/Framework64/v4.0.30319/csc.exe")
    with tempfile.TemporaryDirectory(prefix="vmgs-") as scratch:
        base = Path(scratch) / "release"
        base.mkdir()
        work = Path(scratch) / FOLDER
        backups = Path(scratch) / "备份区" / "05-切换前副本" / VERSION
        target = base / PORTABLE
        profile = work / "fixture"
        profile.mkdir(parents=True)
        for name in ("instance.lock", "config.json", "receipt.json", "deployments.json", "profiles.json",
                     "vmware-binding.json", "diagnostic-hold.json", "receipt-recheck.json"):
            (profile / name).write_bytes(b"untouched")
        old_state = contents(profile)
        for area, dest in ((Path("release"),base),(FOLDER,work)):
            name = PORTABLE + ".zip"
            shutil.copyfile(ROOT / area / name, dest / name)
        assert hashlib.sha256((base / (PORTABLE + ".zip")).read_bytes()).hexdigest().upper() == (
            "715F3901B8E56E3CE71B5474216F56336DF459E94C90BECFBD983A599FC2CB34")
        digest = hashlib.sha256((work / (PORTABLE + ".zip")).read_bytes()).hexdigest().upper()
        with zipfile.ZipFile(base / (PORTABLE + ".zip")) as stable:
            stable.extractall(base)
        original = contents(target)
        cache = target / "app" / "__pycache__"
        cache.mkdir()
        (cache / "core.cpython-314.pyc").write_bytes(b"cache")
        source = work / "probe.cs"
        pin = 'static class ReleasePin {internal const string Candidate = "' + digest + '";}'
        source.write_text(PROBE + pin, encoding="utf-8-sig")
        probe = work / "probe.exe"
        subprocess.run([str(csc), "/nologo", "/target:exe", "/main:SwitchProbe", "/codepage:65001",
                        "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll", "/r:System.IO.Compression.dll",
                        "/out:" + str(probe), str(ROOT / "packaging/VersionSwitch.cs"), str(source)], check=True)

        def run(mode, *, ok=True):
            p = subprocess.run([str(probe), mode], cwd=scratch, capture_output=True, timeout=45)
            assert p.returncode == (0 if ok else 5), (mode, p.returncode, p.stdout, p.stderr)
            return p.stdout.decode("ascii", errors="replace").splitlines()

        assert run("check") == ["v1.2"]
        before = contents(target)
        for mode in ("busy", "rename-fails", VERSION):
            run(mode, ok=False)
            assert contents(target) == before
        ticket = profile / "console.url.txt"
        ticket.write_bytes(b"dummy")
        run("v1.2", ok=False)
        ticket.rename(profile.parent / "expired-ticket.txt")
        extra = target / "user-note"
        extra.write_bytes(b"keep")
        run("v1.2", ok=False)
        assert extra.read_bytes() == b"keep"
        extra.rename(work / "saved-note")
        app = target / "app" / "core.py"
        old = app.read_bytes()
        app.write_bytes(old + b" ")
        run("v1.2", ok=False)
        app.write_bytes(old)
        bundle = work / (PORTABLE + ".zip")
        old = bundle.read_bytes()
        bundle.write_bytes(old + b" ")
        run("v1.2", ok=False)
        bundle.write_bytes(old)
        assert contents(target) == before and old_state == contents(profile)
        assert run("v1.2") == ["v1.2", VERSION]
        assert len(list(backups.glob("backup-v1.2-*"))) == 1
        assert not list(work.glob("backup-*")) and not list(work.glob("stage-*"))
        assert not cache.exists()
        with zipfile.ZipFile(bundle) as rc:
            assert contents(target) == {s.split("/", 1)[1]: hashlib.sha256(rc.read(s)).digest()
                                        for s in rc.namelist()}
        assert run(VERSION) == [VERSION, "v1.2"]
        assert original == contents(target) and old_state == contents(profile)
        # A clean rollback can also be interrupted with just a v1.3.1 backup present.
        assert run("v1.2") == ["v1.2", VERSION]
        rollback_source = contents(target)
        for path in list(backups.glob("backup-*")):
            path.rename(work / ("saved-" + path.name))
        parked_new = backups / ("backup-" + VERSION + "-interrupted")
        target.rename(parked_new)
        assert run("check") == ["missing"]
        assert run("missing") == ["missing", "v1.2"]
        assert contents(target) == original and contents(parked_new) == rollback_source
        parked_new.rename(work / "saved-rollback")
        # Simulate a power loss after parking the old folder and before publishing the new one.
        parked = backups / "backup-v1.2-simulated-power-loss"
        target.rename(parked)
        assert run("check") == ["missing"]
        assert run("missing") == ["missing", "v1.2"]
        assert contents(target) == original == contents(parked)
        assert old_state == contents(profile)
        print("PASS verified upgrade and restore, clean payloads, profile unchanged")
        print("PASS lock, session, stale choice, extra file, edited source, damaged archive, failed rename")
        print("PASS recovery after interrupted directory swap, old directory retained")


if __name__ == "__main__":
    smoke()
