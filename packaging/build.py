"""Build Windows x64 portable folder and ZIP from an official, pinned Python embed ZIP."""
import argparse
import ast
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import io
import zipfile
import os
import sys


ROOT = Path(__file__).resolve().parent.parent
# File-based callers don't add the sibling icon module's directory to sys.path.
for directory in (ROOT / "packaging", ROOT):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))
import geodb
import mihomo
import agentless_payload as agentless
from host_version import VERSION

INDEX = "data/country.vmg"
PORTABLE = "VMGate-Windows-x64"
LITE_PORTABLE = PORTABLE + "-Lite"
DOCS = ("README.md", "CHANGELOG.md", "THIRD-PARTY.txt", "docs/gateway-design.md", "docs/transparent-lab.md",
        "docs/agentless.md", "docs/mihomo.md", "docs/nodes.md", "docs/operations.md",
        "docs/build.md", "docs/node-library.png")
RUNTIME_HASH = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
APP_FILES = (
    "node_library.py", "subscriptions.py", "node_service.py", "ui/nodes.js", "ui/nodes.css",
    "host_version.py", "core.py", "mihomo.py", "node_import.py", "controller.py", "changes.py", "settings.py", "app.py", "domain_policy.py", "strict_upstream.py", "claude_rules.py",
    "diagnostics.py", "profiles.py", "deploy/identity.py", "traffic.py",
    "deploy/observer.py", "deploy/Observer.cs", "deploy/Start-Observer.cmd",
    "data/cn-services.txt", "data/cn-services-LICENSE.txt", "ui/index.html", "ui/style.css", "ui/app.js", "ui/setup.js", "ui/traffic.js", "ui/changes.js", "ui/diagnose.js", "ui/rules.js",
    "geodb.py", "link_guard.py", "deploy/__init__.py", "deploy/kit.py", "deploy/history.py", "deploy/host.ps1",
    "deploy/guest-windows.ps1", "deploy/guest-check.ps1", "deploy/Windows-Setup.cmd", "deploy/linux-setup.sh",
    "deploy/linux_host.py", "deploy/README.txt",
)

# The optional Windows G7 interface shares the classic application's runtime,
# core and region index. Never archive the experimental directory wholesale.
G7_WINDOWS = {
    "VMGate-G7.cmd": "experimental/VMGate-G7.cmd",
    **{"app/" + name: name for name in (
        "experimental/__init__.py", "experimental/g7.py", "experimental/g7_console.py",
        "experimental/g7_control.py", "experimental/g7_switch.py", "experimental/dual_gateway.py",
        "experimental/web_gateway.py", "experimental/g7_setup.py", "experimental/guest-g7.ps1",
        "ui/g7.html", "ui/g7.js", "ui/g7.css", "ui/g7-setup.html", "ui/g7-setup.js",
    )},
}
G7_HELPER = "app/experimental/G7Switch.exe"
G7_SOURCE = "experimental/G7Switch.cs"


def g7_source(root, name):
    source = root / name
    if not source.is_file() or source.resolve() != root.resolve() / name:
        raise ValueError(f"Missing or redirected Windows file: {name}")
    return source.read_bytes()


def binary_stamp(name, source, binary):
    # Framework csc generates a new module ID each time. Bind the exact source
    # and output to this ZIP entry. SHA256SUMS covers the complete archive.
    pe = int.from_bytes(binary[60:64], "little")
    if not binary.startswith(b"MZ") or pe < 64 or binary[pe:pe+6] != b"PE\0\0\x64\x86":
        raise ValueError(f"Invalid Windows x64 executable: {name}.")
    return (name + " SHA256 " + hashlib.sha256(source).hexdigest() + " " +
            hashlib.sha256(binary).hexdigest()).encode("ascii")


def helper_stamp(source, binary):
    return binary_stamp("G7Switch", source, binary)


def launcher_stamp(root, binary):
    files = ("packaging/Launcher.cs", "packaging/selector.manifest", "packaging/win_icon.py",
             *agentless.CONTROLS)
    sources = agentless.fingerprint({name: g7_source(root, name) for name in files})
    return binary_stamp("VMGate", sources, binary)


def adapter_stamp(root, binary):
    return binary_stamp("VMnet", agentless.sources(root, g7_source), binary)


def stage_windows_agentless(dest, go):
    files = []
    for name in agentless.MODULES:
        path = dest / "app" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(g7_source(ROOT, name))
        files.append(path)
    binary = dest / agentless.BINARY
    agentless.compile_adapter(ROOT, go, binary.parent, dest / "adapter-licenses")
    files.extend(dest / name for name in agentless.licenses(dest, g7_source))
    files.extend((binary, dest / agentless.DIGEST))
    return files, adapter_stamp(ROOT, binary.read_bytes())


def compile_launcher(dest, artwork, *, standalone=False):
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    entry = "Agentless" if standalone else "VMGateLauncher"
    exe = "VMGate-Preview.exe" if standalone else "VMGate.exe"
    subprocess.run([str(csc), "/codepage:65001", "/win32icon:"+str(artwork), "/nologo",
                    "/target:winexe", "/platform:x64", "/optimize+", "/main:"+entry,
                    "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll",
                    "/r:System.Web.Extensions.dll", "/r:System.Security.dll",
                    "/win32manifest:"+str(ROOT/"packaging/selector.manifest"),
                    "/out:"+str(dest/exe), str(ROOT/"packaging/Launcher.cs"),
                    *(str(ROOT/name) for name in agentless.CONTROLS)], check=True)


def verify_agentless(dest):
    check = subprocess.check_output([dest/"runtime/python.exe", "-I", "-B", "-m",
                                     "experimental.agentless", "--verify"], cwd=dest, timeout=20)
    if json.loads(check) != {"phase": "verified", "detail": VERSION}:
        raise ValueError("Packaged Workstation adapter or region index did not verify.")


def stage_windows_g7(dest):
    from experimental.g7_switch import compile_helper
    # Pairing material is created on demand on the user's PC. Never copy a
    # pre-existing executable, INI, guest ZIP or profile from a previous run.
    source = g7_source(ROOT, G7_SOURCE)
    files = []
    for relative, name in G7_WINDOWS.items():
        path = dest / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(g7_source(ROOT, name))
        files.append(path)
    helper = dest / G7_HELPER
    compile_helper(helper)
    return files, helper_stamp(source, helper.read_bytes())


def stable_number(tag):
    """Windows uses three numeric fields even for a stable label like v1.4."""
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))?", tag):
        raise ValueError(f"Expected a stable VMGate tag, got {tag!r}.")
    return tag[1:] + (".0" if tag.count(".") == 1 else "")


def release_identity(versions):
    """Return the stable base and numeric launcher version for a release sequence."""
    base = line = None
    prior = ()
    count = revision = 0
    for tag in versions:
        if "-rc." in tag:
            if not base:
                raise ValueError("An RC must follow its stable base.")
            count += 1
            expected = f"v{line}-rc.{count}"
            if tag != expected:
                raise ValueError(f"After {base}, expected {expected}, got {tag}.")
            revision = count
        else:
            number = stable_number(tag)
            current = tuple(map(int, number.split(".")))
            if current <= prior:
                raise ValueError(f"Stable version {tag} does not advance {base}.")
            prior = current
            family = number.rsplit(".", 1)[0]
            if family != line:
                count = 0
            base, line, revision = tag, family, 0
    if not base:
        raise ValueError("Missing stable release.")
    return base, f"{stable_number(base)}.{revision}"


# G1/G2 predate the stable host history. G6 is the last guest revision cut on RC.
G6_HISTORY = ("rc4-migration", "v1.2-rc.5", "v1.3", "v1.3.1", "v1.3-rc.1", "v1.3-rc.2")
# G7 ships separately. Only these specific stable releases reuse classic G6.
HOST_ONLY_STABLE = frozenset({"1.4.0", "1.4.1", "1.5.0", "1.6.0"})
G6_FILES = {
    "guest-windows.ps1": "15743a5075eb8cf227db1554de0344c485f9a129ed94419f822ad0966eb60fcf",
    "linux-setup.sh": "c60c52b576352609ff5d78bf9c20732b933c1c0ca15e3e58b4392975cad35cce",
    "Windows-Setup.cmd": "12ba641027f89981b9e1722b0e7cdcda0269dc7e153fb95f378ce66ff721dd98",
    "guest-check.ps1": "74f11a34bd79b1bf48d875300d8126289a557c140bd58c52ea1a6882fc54e0c0",
    "Observer.cs": "5f469fc2fe3ac95226cdc85ca4078a46dab673a7763578b0e0c16e06c2a1204e",
    "Start-Observer.cmd": "d27873e13d6cad0071969a6697ea6b66de3aed50b4acf825ac018d1c5cf8536d",
    "README.txt": "70e1b029a3297ccbd4eba5212a1cf07c793190f25a574b0fd0403e52203ea9e9",
}


def _history(path, name):
    module = ast.parse(path.read_text(encoding="utf-8-sig"))
    rows = [ast.literal_eval(node.value) for node in module.body
            if isinstance(node, ast.Assign) and any(getattr(t, "id", None) == name for t in node.targets)]
    if (len(rows) != 1 or not isinstance(rows[0], tuple)
            or any(not isinstance(v, str) or not v.strip() for v in rows[0])):
        raise ValueError(f"Invalid {name} history in {path.name}.")
    return rows[0]


def checked_ledger(root, version):
    """RCs and explicitly host-only updates reuse their classic Guest."""
    source = root / "deploy"
    hosts = _history(root / "host_version.py", "HOST_RELEASES")
    baseline = G6_HISTORY[2:]
    if hosts[:len(baseline)] != baseline or hosts[-1] != version:
        raise ValueError("Host version does not match the host release history.")
    base, numeric = release_identity(hosts)
    guests = _history(source / "kit.py", "GUEST_RELEASES")
    advances = tuple(tag for tag in hosts[len(baseline):]
                     if "-rc." not in tag and stable_number(tag) not in HOST_ONLY_STABLE)
    if guests != G6_HISTORY + advances:
        raise ValueError("The classic Guest ledger must stay frozen on RCs and host-only releases.")
    number = len(guests)
    for filename, prefix in (("guest-windows.ps1", "$guestBuild="),
                             ("linux-setup.sh", "GUEST_BUILD = ")):
        lines = (source / filename).read_text(encoding="utf-8-sig").splitlines()
        if [line for line in lines if line.startswith(prefix)] != [prefix + str(number)]:
            raise ValueError(f"{filename} must use Guest G{number} for {version}.")
    if number == 6:
        for filename, digest in G6_FILES.items():
            if hashlib.sha256((source / filename).read_bytes()).hexdigest() != digest:
                raise ValueError(f"{filename} differs from the frozen G6 files.")
    return number, base, numeric


def check_guest_release(root, version):
    return checked_ledger(root, version)[0]


def check_release(root, version):
    _, base, numeric = checked_ledger(root, version)
    launcher = (root / "packaging/Launcher.cs").read_text("utf-8-sig")
    for attr, expected in (("FileVersion", numeric), ("InformationalVersion", version[1:])):
        if re.findall(r'Assembly' + attr + r'\("([^"]+)"\)', launcher) != [expected]:
            raise ValueError(f"Launcher {attr} must be {expected} for {version}.")
    console = (root / "ui/index.html").read_text("utf-8-sig")
    badge = re.findall(r'<small class="version"([^>]*)>([^<]*)</small>', console)
    if (len(badge) != 1 or badge[0][1] != version
            or (version == base and re.search(r"预览版|基于 v", badge[0][0]))
            or (version != base and set(re.findall(r"基于 (v[0-9.]+)", badge[0][0])) != {base})):
        raise ValueError(f"Console must identify {version} and its stable base {base}.")
    for page in ("g7.html", "g7-setup.html"):
        text = (root / "ui" / page).read_text("utf-8-sig")
        if re.findall(r'<span class="build">G7 双模式 · ([^<]+)</span>', text) != [version]:
            raise ValueError(f"{page} must identify G7 and {version}.")
    return base, numeric


def output_folder(out=None):
    # The managed checkout lives two levels below the deployment and backups.
    managed = ROOT.name == "00-源码" and ROOT.parent.name == "工作区"
    project = ROOT.parent.parent if managed else ROOT
    workspace = project / "工作区"
    builds = workspace / "02-构建"
    if out is None:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        out = builds / VERSION / stamp
    out = Path(out).resolve()
    protected = [project / "release", project / "备份区", project / "00-常用入口",
                 ROOT / "release", ROOT / "备份区", workspace / "04-发布"]
    if managed:
        protected.append(ROOT)
    if (out in (project, ROOT, workspace, builds, builds / VERSION)
            or any(out.is_relative_to(p.resolve()) for p in protected)
            or (out.is_relative_to(project) and not out.is_relative_to(builds / VERSION))):
        raise ValueError("Use a fresh versioned build folder outside the source, releases and backups.")
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise FileExistsError("Choose a new or empty build folder.")
    return out


COMPONENT = "app/components/mihomo.exe"
LICENSE = "app/components/LICENSE-mihomo.txt"
LICENSE_SHA = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"


def component_payload(archive):
    """Accept only the pinned offline Windows release plus its exact license."""
    with archive.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != mihomo.ZIP_SHA:
            raise ValueError("Wrong Mihomo Windows x64 ZIP digest.")
        with zipfile.ZipFile(file) as z:
            if z.namelist() != ["mihomo-windows-amd64.exe"]:
                raise ValueError("Unexpected Mihomo archive layout.")
            exe = z.read("mihomo-windows-amd64.exe")
    license = (archive.parent / f"LICENSE-mihomo-{mihomo.VERSION}.txt").read_bytes()
    if (hashlib.sha256(exe).hexdigest() != mihomo.EXE_SHA or
            hashlib.sha256(license).hexdigest() != LICENSE_SHA):
        raise ValueError("Wrong Mihomo binary or license digest.")
    return {COMPONENT: exe, LICENSE: license}


YAML_SHA = "d76623373421df22fb4cf8817020cbb7ef15c725b9d5e45f17e189bfc384190f"


def yaml_payload(archive):
    """Only the pure Python modules and license. Never invoke setup or extract paths."""
    if archive is None or archive.stat().st_size != 130960:
        raise ValueError("The full Windows package requires --yaml-source pyyaml-6.0.3.tar.gz.")
    raw = archive.read_bytes()
    if hashlib.sha256(raw).hexdigest() != YAML_SHA:
        raise ValueError("Unexpected PyYAML archive.")
    result = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as source:
        for item in source:
            if not item.isfile():
                continue
            match = re.fullmatch(r"pyyaml-6\.0\.3/lib/yaml/([a-z_]+\.py)", item.name)
            if match:
                result["app/yaml/" + match[1]] = source.extractfile(item).read()
            elif item.name == "pyyaml-6.0.3/LICENSE":
                result["app/yaml/LICENSE"] = source.extractfile(item).read()
    if "app/yaml/LICENSE" not in result or "app/yaml/__init__.py" not in result:
        raise ValueError("PyYAML archive is incomplete.")
    return result


def full_payload(mihomo_zip, yaml_source):
    """Bind a package to one edition even if its directory is later renamed."""
    if mihomo_zip is None:
        if yaml_source is not None:
            raise ValueError("--yaml-source requires --mihomo-zip")
        return {"app/VMGate-Lite.txt": b"VMGate Lite\n"}
    return {"app/VMGate-Full.txt": b"VMGate Full\n",
            **component_payload(mihomo_zip), **yaml_payload(yaml_source),
            **{"app/" + name: (ROOT / name).read_bytes() for name in ("node_panel.py", "ui/nodes.html")}}


def build(runtime, out, go="go", mihomo_zip=None, yaml_source=None, *, lite=False):
    if lite and (mihomo_zip is not None or yaml_source is not None):
        raise ValueError("Lite cannot include a Mihomo or YAML component.")
    optional = full_payload(mihomo_zip, yaml_source)
    base, numeric = check_release(ROOT, VERSION)
    print(f"Building {VERSION} from {base}, Windows {numeric}.")
    out = output_folder(out)
    with runtime.open("rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != RUNTIME_HASH:
            raise ValueError("Unexpected Python 3.14.11 x64 embedded ZIP.")
    from win_icon import icon
    # Keep legacy development output paths, but isolate both release ZIP roots.
    dest = out / (LITE_PORTABLE if lite else PORTABLE)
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
    windows_only, stamp = stage_windows_g7(dest)
    extra, network_stamp = stage_windows_agentless(dest, go)
    windows_only.extend(extra)
    for name, data in optional.items():
        path = dest / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
        windows_only.append(path)
    artwork = out / "VMGate.ico"
    artwork.write_bytes(icon())
    compile_launcher(dest, artwork)
    verify_agentless(dest)
    archive = out / (dest.name + ".zip")
    with zipfile.ZipFile(archive, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path in sorted([*app_files, *runtime_files, *windows_only, dest/"VMGate.exe", *(dest/name for name in DOCS)]):
            z.write(path, path.relative_to(out))
        launcher = dest / "VMGate.exe"
        z.getinfo(launcher.relative_to(out).as_posix()).comment = launcher_stamp(ROOT, launcher.read_bytes())
        z.getinfo(dest.name + "/" + agentless.BINARY).comment = network_stamp
        helper = dest / G7_HELPER
        z.write(helper, helper.relative_to(out))
        z.getinfo(helper.relative_to(out).as_posix()).comment = stamp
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
    p.add_argument("--go", default="go", help="Path to the pinned Go compiler for the Workstation adapter.")
    p.add_argument("--out", type=Path, help="New or empty directory. Defaults to a dated workspace build.")
    p.add_argument("--lite", action="store_true", help="Build the external-proxy ZIP with its own Lite root.")
    p.add_argument("--mihomo-zip", type=Path, help="Optional pinned offline Windows core with adjacent license.")
    p.add_argument("--yaml-source", type=Path, help="Official PyYAML 6.0.3 sdist for the full Windows package.")
    args = p.parse_args()
    build(args.runtime, args.out, args.go, args.mihomo_zip, args.yaml_source, lite=args.lite)
