"""Build Windows x64 portable folder and ZIP from an official, pinned Python embed ZIP."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tarfile
import io
import zipfile
import os


ROOT = Path(__file__).resolve().parent.parent
RUNTIME_HASH = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"


def build(runtime, out):
    with runtime.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != RUNTIME_HASH:
            raise ValueError("Unexpected Python 3.14.11 x64 embedded ZIP.")
    dest = out / "VMGate-Windows-x64"
    runtime_dir = dest / "runtime"
    app = dest / "app"
    runtime_dir.mkdir(parents=True, exist_ok=True)
    app.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(runtime) as z:
        z.extractall(runtime_dir)
        runtime_files = [runtime_dir / item.filename for item in z.infolist() if not item.is_dir()]
    (runtime_dir / "python314._pth").write_text("python314.zip\n.\n../app\n", encoding="ascii")
    app_files = [app/name for name in (
        "core.py","controller.py","settings.py","app.py","domain_policy.py","strict_upstream.py","claude_rules.py",
        "data/cn-services.txt","data/cn-services-LICENSE.txt","ui/index.html","ui/style.css","ui/app.js",
        "data/country.csv","deploy/__init__.py","deploy/kit.py","deploy/history.py","deploy/host.ps1",
        "deploy/guest-windows.ps1","deploy/Windows-Setup.cmd","deploy/linux-setup.sh",
        "deploy/linux_host.py","deploy/README.txt")]
    for file in app_files:
        file.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/file.relative_to(app),file)
    for name in ("README.md","THIRD-PARTY.txt"):
        shutil.copyfile(ROOT/name, dest/name)
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    subprocess.run([str(csc), "/nologo", "/target:winexe", "/platform:x64", "/optimize+",
                    "/r:System.Windows.Forms.dll", "/win32manifest:"+str(ROOT/"packaging/launcher.manifest"),
                    "/out:"+str(dest/"VMGate.exe"), str(ROOT/"packaging/Launcher.cs")], check=True)
    archive = out / "VMGate-Windows-x64.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=7) as z:
        for path in sorted([*app_files,*runtime_files,dest/"VMGate.exe",dest/"README.md",dest/"THIRD-PARTY.txt"]):
            z.write(path, path.relative_to(out))
    print(archive, archive.stat().st_size)
    if (app/"deploy/linux_host.py").is_file():
        linux = out / "VMGate-Linux.tar.gz"
        with tarfile.open(linux, "w:gz") as tar:
            for f in sorted(app_files):
                tar.add(f, "VMGate/app/" + f.relative_to(app).as_posix())
            for name in ("README.md","THIRD-PARTY.txt"):
                tar.add(ROOT/name, "VMGate/"+name)
            entry = (ROOT/"packaging/start-linux.py").read_bytes().replace(b"\r\n", b"\n")
            info = tarfile.TarInfo("VMGate/start-linux.py")
            info.mode, info.size = 0o755, len(entry)
            tar.addfile(info, io.BytesIO(entry))
        print(linux, linux.stat().st_size)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("runtime", type=Path)
    p.add_argument("--out", type=Path, default=ROOT/"release")
    args = p.parse_args()
    build(args.runtime, args.out)
