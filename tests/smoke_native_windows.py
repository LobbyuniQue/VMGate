"""Render and operate WinForms without VMware, networking, UAC or changing displays.

python -B tests/smoke_native_windows.py OUTPUT --build SCRATCH

Every run includes the current desktop's actual working area. At 150% also
check two constrained work areas and a Windows-virtualized 96-DPI thread.
At native 100% the small-screen 96-DPI test runs without virtualization.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
from agentless_payload import CONTROLS
from win_icon import icon

SOURCES = ("packaging/Launcher.cs", *CONTROLS, "packaging/Setup.cs", "packaging/Uninstall.cs",
           "tests/NativeWindowsTests.cs")
MANIFEST = "packaging/selector.manifest"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fixture(root):
    # Empty files only. The fixture never launches an embedded runtime.
    def create(folder, name, body=b""):
        path = root/folder/"app"/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)

    for folder in ("lite", "mixed", "legacy-components", "legacy-yaml", "legacy-picker", "legacy-html"):
        create(folder, "VMGate-Lite.txt", b"VMGate Lite\n")
    for folder in ("", "full", "mixed", "incomplete"):
        create(folder, "VMGate-Full.txt", b"VMGate Full\n")
    create("wrong", "VMGate-Lite.txt", b"VMGate Full\n")
    create("unmarked", "components/mihomo.exe")
    (root / "unmarked/runtime").mkdir()
    (root / "unmarked/runtime/python314._pth").touch()
    (root / "folder-marker/app/VMGate-Lite.txt").mkdir(parents=True)
    for folder, path in (("legacy-components", "components/mihomo.exe"), ("legacy-yaml", "yaml/__init__.py"),
                         ("legacy-picker", "node_panel.py"), ("legacy-html", "ui/nodes.html")):
        create(folder, path)
    for path in ("components/mihomo.exe", "components/LICENSE-mihomo.txt", "yaml/__init__.py", "yaml/LICENSE",
                 "node_panel.py", "ui/nodes.html"):
        create("full", path)
        create("", path)


def run(output, scratch):
    if sys.platform != "win32":
        raise SystemExit("Requires Windows x64 with .NET Framework 4.x")
    output.mkdir(parents=True, exist_ok=True)
    if scratch:
        scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        root = Path(tmp)
        fixture(root)
        exe, artwork = root/"NativeWindowsTests.exe", root/"VMGate.ico"
        artwork.write_bytes(icon())
        csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        subprocess.run([str(csc), "/nologo", "/utf8output", "/platform:x64", "/target:exe",
                        "/main:NativeWindowsTests", "/codepage:65001", "/warnaserror+", "/optimize+",
                        "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll", "/r:System.Web.Extensions.dll",
                        "/r:System.Security.dll", "/win32manifest:"+str(ROOT/MANIFEST), "/win32icon:"+str(artwork),
                        "/out:"+str(exe), *(str(ROOT/name) for name in SOURCES)], check=True, cwd=root, timeout=35)
        meta = {"sources": {name: digest(ROOT/name) for name in (*SOURCES, MANIFEST, "packaging/win_icon.py",
                                                                   "tests/smoke_native_windows.py")},
                "probe_sha256": digest(exe), "windows": str(sys.getwindowsversion()),
                "render": "WinForms HWNDs in a nonactivating host, DrawToBitmap. Work area is constrained."
                          " virtual96 is Windows thread DPI virtualization. Network and gateway events are fixtures."}
        lite = root/"lite"/exe.name
        shutil.copyfile(exe, lite)
        for kind in ("lite", "system", "virtual96"):
            entry = lite if kind == "lite" else exe
            result = subprocess.run([str(entry), str(output), kind], cwd=entry.parent, capture_output=True, timeout=45,
                                    encoding="utf-8", errors="replace")
            log = result.stdout + result.stderr
            print(log)
            (output/(kind+".txt")).write_text(log, encoding="utf-8")
            result.check_returncode()
            if kind == "system" and "DPI 96" in log.splitlines()[0]:
                break
        meta["images"] = {p.name: digest(p) for p in sorted(output.glob("*.png"))}
        (output/"native.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--build", type=Path)
    args = parser.parse_args()
    run(args.output.resolve(), args.build.resolve() if args.build else None)
