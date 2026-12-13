"""Build Windows x64 portable folder and ZIP from an official, pinned Python embed ZIP."""
import argparse
import ast
from datetime import datetime
import hashlib
from pathlib import Path
import shutil
import subprocess
import tarfile
import io
import zipfile
import os
import sys


ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import geodb
from win_icon import icon

VERSION = "v1.4-rc.1"
INDEX = "data/country.vmg"
DOCS = ("README.md", "CHANGELOG.md", "THIRD-PARTY.txt", "docs/gateway-design.md")
RUNTIME_HASH = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
APP_FILES = (
    "core.py", "controller.py", "changes.py", "settings.py", "app.py", "domain_policy.py", "strict_upstream.py", "claude_rules.py",
    "diagnostics.py", "profiles.py", "deploy/identity.py", "traffic.py",
    "deploy/observer.py", "deploy/Observer.cs", "deploy/Start-Observer.cmd",
    "data/cn-services.txt", "data/cn-services-LICENSE.txt", "ui/index.html", "ui/style.css", "ui/app.js", "ui/setup.js", "ui/traffic.js", "ui/changes.js", "ui/diagnose.js", "ui/rules.js",
    "geodb.py", "link_guard.py", "deploy/__init__.py", "deploy/kit.py", "deploy/history.py", "deploy/host.ps1",
    "deploy/guest-windows.ps1", "deploy/guest-check.ps1", "deploy/Windows-Setup.cmd", "deploy/linux-setup.sh",
    "deploy/linux_host.py", "deploy/README.txt",
)


def check_guest_release(root, version):
    """Validate both guest installers from source before creating any output."""
    source = root / "deploy"
    module = ast.parse((source / "kit.py").read_text(encoding="utf-8-sig"))
    rows = [ast.literal_eval(node.value) for node in module.body
            if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == "GUEST_RELEASES"
                                                   for t in node.targets)]
    ledger = rows[0] if len(rows) == 1 else None
    if (not isinstance(ledger, tuple) or ledger[:5] != ("rc4-migration", "v1.2-rc.5", "v1.3", "v1.3.1", "v1.4-rc.1")
            or any(not isinstance(item, str) or not item.strip() for item in ledger)
            or len(set(ledger)) != len(ledger) or ledger[-1] != version):
        raise ValueError("Append this host version to the existing Guest release history.")
    number = len(ledger)
    for filename, prefix in (("guest-windows.ps1", "$guestBuild="),
                             ("linux-setup.sh", "GUEST_BUILD = ")):
        lines = (source / filename).read_text(encoding="utf-8-sig").splitlines()
        if [line for line in lines if line.startswith(prefix)] != [prefix + str(number)]:
            raise ValueError(f"{filename} must use Guest G{number} for {version}.")
    return number


def output_folder(out=None):
    # Never put a new build into the original installation by default.
    if out is None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        out = ROOT / "工作区" / "02-构建" / VERSION / stamp
    out = Path(out).resolve()
    if (out == ROOT or out.is_relative_to((ROOT / "release").resolve())
            or out.is_relative_to((ROOT / "备份区").resolve())):
        raise ValueError("Use a new build folder outside the installation and backup folders.")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise FileExistsError("Choose a new or empty build folder.")
    return out


def build(runtime, out):
    check_guest_release(ROOT, VERSION)
    out = output_folder(out)
    with runtime.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != RUNTIME_HASH:
            raise ValueError("Unexpected Python 3.14.11 x64 embedded ZIP.")
    dest = out / "VMGate-Windows-x64"
    runtime_dir = dest / "runtime"
    app = dest / "app"
    dest.mkdir(parents=True)
    runtime_dir.mkdir()
    app.mkdir()
    with zipfile.ZipFile(runtime) as z:
        z.extractall(runtime_dir)
        runtime_files = [runtime_dir / item.filename for item in z.infolist() if not item.is_dir()]
    (runtime_dir / "python314._pth").write_bytes(b"python314.zip\r\n.\r\n../app\r\n")
    app_files = [app / name for name in APP_FILES]
    for file in app_files:
        file.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(ROOT/file.relative_to(app),file)
    table = app / INDEX
    table.write_bytes(geodb.compile_csv(ROOT / "data/country.csv"))
    app_files.append(table)
    for name in DOCS:
        (dest/name).parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(ROOT/name, dest/name)
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    artwork = out / "VMGate.ico"
    artwork.write_bytes(icon())
    subprocess.run([str(csc), "/codepage:65001", "/win32icon:"+str(artwork), "/nologo", "/target:winexe", "/platform:x64", "/optimize+",
                    "/r:System.Windows.Forms.dll", "/win32manifest:"+str(ROOT/"packaging/launcher.manifest"),
                    "/out:"+str(dest/"VMGate.exe"), str(ROOT/"packaging/Launcher.cs")], check=True)
    archive = out / "VMGate-Windows-x64.zip"
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path in sorted([*app_files,*runtime_files,dest/"VMGate.exe",*(dest/name for name in DOCS)]):
            z.write(path, path.relative_to(out))
    print(archive, archive.stat().st_size)
    if (app/"deploy/linux_host.py").is_file():
        linux = out / "VMGate-Linux.tar.gz"
        with tarfile.open(linux, "x:gz", compresslevel=9) as tar:
            for f in sorted(app_files):
                tar.add(f, "VMGate/app/" + f.relative_to(app).as_posix())
            for name in DOCS:
                tar.add(ROOT/name, "VMGate/"+name)
            entry = (ROOT/"packaging/start-linux.py").read_bytes().replace(b"\r\n", b"\n")
            info = tarfile.TarInfo("VMGate/start-linux.py")
            info.mode, info.size = 0o755, len(entry)
            tar.addfile(info, io.BytesIO(entry))
        print(linux, linux.stat().st_size)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("runtime", type=Path)
    p.add_argument("--out", type=Path, help="New or empty directory. Defaults to a dated workspace build.")
    args = p.parse_args()
    build(args.runtime, args.out)
