"""Build the optional Workstation-only development ZIP using the same Windows components."""
import argparse
import hashlib
from pathlib import Path
import sys
import zipfile

from build import (INDEX, ROOT, RUNTIME_HASH, VERSION, g7_source, compile_launcher,
                   stage_windows_agentless, verify_agentless)
from win_icon import icon
import geodb

SOURCES = (
    "core.py", "settings.py", "mihomo.py", "node_import.py", "subscriptions.py", "node_library.py", "host_version.py", "domain_policy.py", "strict_upstream.py",
    "geodb.py", "traffic.py", "link_guard.py", "claude_rules.py", "deploy/__init__.py",
    "deploy/identity.py", "data/cn-services.txt", "data/cn-services-LICENSE.txt",
    "experimental/__init__.py", "experimental/web_gateway.py",
)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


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
    stage_windows_agentless(dest, go)
    artwork = out / "VMGate.ico"
    artwork.write_bytes(icon())
    compile_launcher(dest, artwork, standalone=True)
    verify_agentless(dest)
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
