"""Exercise the pinned Windows switcher with a private copy of both releases."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FOLDER = "candidate-v1.2-rc.1"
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
        work = base / FOLDER
        target = base / PORTABLE
        profile = work / "fixture"
        profile.mkdir(parents=True)
        for name in ("instance.lock", "config.json", "receipt.json", "deployments.json"):
            (profile / name).write_bytes(b"untouched")
        old_state = contents(profile)
        for area in (Path(), Path(FOLDER)):
            name = area / (PORTABLE + ".zip")
            shutil.copyfile(ROOT / "release" / name, base / name)
        with zipfile.ZipFile(base / (PORTABLE + ".zip")) as stable:
            stable.extractall(base)
        original = contents(target)
        cache = target / "app" / "__pycache__"
        cache.mkdir()
        (cache / "core.cpython-314.pyc").write_bytes(b"cache")
        source = work / "probe.cs"
        source.write_text(PROBE, encoding="utf-8-sig")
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
        for mode in ("busy", "rename-fails", "v1.2-rc.1"):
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
        assert run("v1.2") == ["v1.2", "v1.2-rc.1"]
        assert not cache.exists()
        with zipfile.ZipFile(bundle) as rc:
            assert contents(target) == {s.split("/", 1)[1]: hashlib.sha256(rc.read(s)).digest()
                                        for s in rc.namelist()}
        assert run("v1.2-rc.1") == ["v1.2-rc.1", "v1.2"]
        assert original == contents(target) and old_state == contents(profile)
        # Simulate a power loss after parking the old folder and before publishing the new one.
        parked = work / "backup-v1.2-simulated-power-loss"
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
