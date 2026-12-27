"""Explicit Windows-only files shared by the integrated and stand-alone builds."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess


BASE = "experimental/agentless"
BINARY = f"app/{BASE}/vmgate-vmnet.exe"
DIGEST = f"app/{BASE}/_adapter_build.py"
CONTROLS = ("packaging/DesktopText.cs", "packaging/DesktopLayout.cs",
            *(BASE + "/" + n + ".cs" for n in ("Agentless", "Choices", "Connections")))
MODULES = tuple(BASE + "/" + n + ".py" for n in (
    "__init__", "__main__", "binding", "gateway", "changes", "flows", "ingress",
    "offline", "pulse", "cable", "vmware_menu"))
GO_VERSION = "go1.27.5"
# Pin the exact names and contents shipped with these go.mod/go.sum dependencies.
LICENSE_TREE = "264c9707700c377075af87eb3fd098209e095353702c362a71b06ef00d477c30"


def adapter_digest(data):
    return f'DIGEST = "{hashlib.sha256(data).hexdigest()}"\n'.encode("ascii")


def fingerprint(files):
    hasher = hashlib.sha256()
    for name, body in sorted(files.items()):
        hasher.update(name.encode("ascii") + b"\0" + hashlib.sha256(body).digest())
    return hasher.digest()


def sources(root, read):
    folder = root / BASE / "adapter"
    names = [p.name for p in folder.glob("*.go") if not p.name.endswith("_test.go")]
    if not names:
        raise ValueError("Missing VMnet adapter source.")
    return fingerprint({name: read(folder, name) for name in [*names, "go.mod", "go.sum"]})


def licenses(dest, read):
    folder = dest / "adapter-licenses"
    names = [p.relative_to(dest).as_posix() for p in folder.glob("*/*") if p.is_file()]
    if any(p.name not in ("LICENSE", "NOTICE", "PATENTS") for p in map(Path, names)):
        raise ValueError("Unexpected files in VMnet license directory.")
    files = {name: read(dest, name) for name in names}
    if fingerprint(files).hex() != LICENSE_TREE:
        raise ValueError("Missing or changed VMnet dependency notices.")
    return files


def compile_adapter(root, go, folder, notices):
    code = root / BASE / "adapter"
    env = dict(os.environ, GOTOOLCHAIN="local", GOENV="off", GOWORK="off", GOOS="windows",
               GOARCH="amd64", CGO_ENABLED="0", GOFLAGS="")

    def cmd(*args):
        return subprocess.check_output([go, *args], env=env, cwd=code, encoding="utf-8").strip()

    if cmd("env", "GOVERSION") != GO_VERSION:
        raise ValueError(f"The Windows adapter requires {GO_VERSION}.")
    cmd("mod", "verify")
    binary = folder/"vmgate-vmnet.exe"
    cmd("build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", binary, ".")
    (folder/"_adapter_build.py").write_bytes(adapter_digest(binary.read_bytes()))
    modules = cmd("list", "-mod=readonly", "-buildvcs=false", "-deps", "-f",
                  "{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}|{{.Dir}}{{end}}{{end}}", ".")
    components = {GO_VERSION: Path(cmd("env", "GOROOT"))}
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
