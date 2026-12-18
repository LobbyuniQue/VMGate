"""Build the stand-alone host lab. Never invokes VMware or reads machine profiles."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

from build import INDEX, ROOT, RUNTIME_HASH, g7_source
from win_icon import icon
import geodb
from experimental.agentless import VERSION

BASE = "experimental/agentless"
SOURCES = (
    "core.py", "settings.py", "host_version.py", "domain_policy.py", "strict_upstream.py",
    "geodb.py", "traffic.py", "link_guard.py", "claude_rules.py", "deploy/__init__.py",
    "deploy/identity.py", "data/cn-services.txt", "data/cn-services-LICENSE.txt",
    "experimental/__init__.py", "experimental/web_gateway.py",
    *(BASE + "/" + n for n in ("__init__.py", "__main__.py", "binding.py", "gateway.py",
                               "changes.py", "flows.py", "ingress.py", "offline.py", "pulse.py", "cable.py", "vmware_menu.py")),
)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def adapter(go, folder, notices):
    code = ROOT / BASE / "adapter"
    env = dict(os.environ, GOTOOLCHAIN="local", GOENV="off", GOWORK="off", GOOS="windows",
               GOARCH="amd64", CGO_ENABLED="0", GOFLAGS="")

    def cmd(*args):
        return subprocess.check_output([go, *args], env=env, cwd=code, encoding="utf-8").strip()

    cmd("mod", "verify")
    binary = folder/"vmgate-vmnet.exe"
    cmd("build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", binary, ".")
    (folder/"_adapter_build.py").write_text(f'DIGEST = "{digest(binary)}"\n', encoding="ascii")
    modules = cmd("list", "-mod=readonly", "-buildvcs=false", "-deps", "-f",
                  "{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}|{{.Dir}}{{end}}{{end}}", ".")
    components = {cmd("env", "GOVERSION"): Path(cmd("env", "GOROOT"))}
    for line in sorted(set(modules.splitlines())):
        if line:
            name, directory = line.split("|")
            components[name] = Path(directory)
    for name, directory in components.items():
        dest = notices/name.replace("/", "_")
        dest.mkdir(parents=True)
        for notice in ("LICENSE", "PATENTS", "NOTICE"):
            if notice == "LICENSE" or (directory/notice).is_file():
                shutil.copyfile(directory/notice, dest/notice)


def build(runtime, go, out):
    if sys.platform != "win32" or digest(runtime) != RUNTIME_HASH:
        raise ValueError("Requires Windows and pinned Python 3.14.11 x64 embedded ZIP.")
    out = out.resolve()
    if out == ROOT or ROOT in out.parents:
        raise ValueError("Use a new directory outside the checkout.")
    out.mkdir(parents=True, exist_ok=False)
    dest = out / ("VMGate-Agentless-" + VERSION + "-Windows-x64")
    app = dest/"app"
    with zipfile.ZipFile(runtime) as z:
        z.extractall(dest/"runtime")
    (dest/"runtime/python314._pth").write_bytes(b"python314.zip\r\n.\r\n../app\r\n")
    for rel in SOURCES:
        file = app/rel
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(g7_source(ROOT, rel))
    (app/INDEX).write_bytes(geodb.compile_csv(ROOT/"data/country.csv"))
    (dest/"THIRD-PARTY.txt").write_bytes(g7_source(ROOT, "THIRD-PARTY.txt"))
    (dest/"使用说明.md").write_bytes(g7_source(ROOT, "docs/agentless.md"))
    adapter(go, app/BASE, dest/"adapter-licenses")
    artwork = out/"VMGate.ico"
    artwork.write_bytes(icon())
    csc = Path(os.environ["SystemRoot"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    gui = ROOT/BASE/"Agentless.cs"
    if f'const string Version = "{VERSION}"' not in gui.read_text("utf-8"):
        raise ValueError("Preview version mismatch")
    subprocess.run([csc, "/nologo", "/codepage:65001", "/optimize+", "/platform:x64",
                    "/win32icon:"+str(artwork), "/target:winexe", "/r:System.Web.Extensions.dll",
                    "/win32manifest:"+str(ROOT/"packaging/selector.manifest"),
                    "/r:System.Security.dll", "/out:"+str(dest/"VMGate-Preview.exe"), gui,
                    gui.with_name("Choices.cs"), gui.with_name("Connections.cs")], check=True)
    check = subprocess.check_output([dest/"runtime/python.exe", "-I", "-B", "-m",
                                     "experimental.agentless", "--verify"], cwd=dest)
    if json.loads(check) != {"phase": "verified", "detail": VERSION}:
        raise ValueError("Packaged adapter or region index did not verify")
    zip_path = out/(dest.name+".zip")
    with zipfile.ZipFile(zip_path, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path in sorted(dest.rglob("*")):
            if path.is_file():
                if path.resolve() != path or path.suffix.lower() in (
                        ".json", ".vmx", ".vmdk", ".log", ".key", ".pfx", ".pem", ".pyc"):
                    raise ValueError("Unrecognized private or redirected file in preview")
                z.write(path, path.relative_to(out))
    (out/"SHA256SUMS.txt").write_text(digest(zip_path)+"  "+zip_path.name+"\n", encoding="ascii")
    print(zip_path)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("runtime", type=Path)
    cli.add_argument("out", type=Path)
    cli.add_argument("--go", default="go")
    args = cli.parse_args()
    build(args.runtime, args.go, args.out)
