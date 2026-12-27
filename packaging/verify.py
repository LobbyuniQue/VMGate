"""Check a VMGate build against the source and pinned runtime without executing the archives."""
import argparse
import hashlib
from pathlib import Path
import stat
import tarfile
import zipfile

from build import (APP_FILES, DOCS, INDEX, geodb, ROOT, RUNTIME_HASH, VERSION, check_release,
                   G7_WINDOWS, G7_HELPER, G7_SOURCE, g7_source, helper_stamp, launcher_stamp,
                   stable_number, agentless, adapter_stamp, full_payload, PORTABLE, LITE_PORTABLE)
from msi_audit import verify_msi

WINDOWS = PORTABLE + ".zip"
LITE = LITE_PORTABLE + ".zip"
LINUX = "VMGate-Linux.tar.gz"
INSTALLER = "VMGate-Setup-x64.exe"
INNER = "VMGate-Payload-x64.msi"
UNINSTALLER = "VMGate-Uninstall-x64.exe"


def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def require_names(actual, expected):
    if len(actual) != len(expected) or set(actual) != set(expected):
        raise ValueError("Unexpected, missing or duplicated release files.")


def require_data(source, size, expected):
    if size != len(expected) or source.read(size + 1) != expected:
        raise ValueError("Release file differs from the build inputs.")


def check_installer_inputs(version, mihomo_zip, yaml_source):
    if (mihomo_zip is None) != (yaml_source is None):
        raise ValueError("Provide both --mihomo-zip and --yaml-source.")
    if tuple(map(int, version.split("."))) >= (1, 6, 0) and mihomo_zip is None:
        raise ValueError("VMGate 1.6+ setup requires the full ZIP, --mihomo-zip and --yaml-source.")


def installed_manifest(files):
    return "".join(f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n"
                   for name in sorted(files)).encode("utf-8")


def check_bundle(exe, inner, hashes):
    """Read the CLR resource bytes without executing the installer."""
    if not exe.startswith(b"MZ") or not inner.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        raise ValueError("Unexpected setup or inner package type.")
    for data in (inner, hashes):
        offset = exe.find(data)
        if (not data or offset < 4 or exe[offset-4:offset] != len(data).to_bytes(4, "little")
                or exe.find(data, offset + 1) != -1
                or hashlib.sha256(data).hexdigest().encode("utf-16le") not in exe):
            raise ValueError("Embedded setup resource or SHA-256 differs from the verified build.")


def verify(out, runtime, mihomo_zip=None, yaml_source=None):
    check_release(ROOT, VERSION)
    lite = (out / LITE_PORTABLE).exists() or (out / LITE).exists()
    if lite and (mihomo_zip is not None or yaml_source is not None or
                 any((out / name).exists() for name in (PORTABLE, WINDOWS, INSTALLER, UNINSTALLER))):
        raise ValueError("Keep Full and Lite builds in separate output directories.")
    base = out / (LITE_PORTABLE if lite else PORTABLE)
    archive_name = LITE if lite else WINDOWS
    if (not base.is_dir() or base.resolve() != out.resolve() / base.name or
            any((out / name).is_symlink() for name in (archive_name, LINUX))):
        raise ValueError("Missing or redirected portable package.")
    if digest(runtime) != RUNTIME_HASH:
        raise ValueError("Unexpected embedded Python archive.")
    shared = {"app/" + name:(ROOT / name).read_bytes() for name in APP_FILES}
    packed = base / "app" / INDEX
    if (not geodb.verified(packed) or geodb.unpack(packed) != geodb._compile(ROOT/"data/country.csv")):
        raise ValueError("Packed region data differs from source.")
    shared["app/" + INDEX] = packed.read_bytes()
    shared.update({name:(ROOT / name).read_bytes() for name in DOCS})
    linux = {"VMGate/" + name:data for name, data in shared.items()}
    linux["VMGate/start-linux.py"] = (ROOT/"packaging/start-linux.py").read_bytes().replace(b"\r\n", b"\n")
    with tarfile.open(out / LINUX, "r:gz") as archive:
        require_names(archive.getnames(), linux)
        for entry in archive:
            if not entry.isfile() or entry.issym() or entry.islnk():
                raise ValueError("Linux package must only contain regular files.")
            with archive.extractfile(entry) as source:
                require_data(source, entry.size, linux[entry.name])
    with zipfile.ZipFile(runtime) as embedded:
        windows = {**shared, **{"runtime/" + item.filename:embedded.read(item)
                                for item in embedded.infolist() if not item.is_dir()}}
    windows.update({name:g7_source(ROOT, source) for name, source in G7_WINDOWS.items()})
    windows.update({"app/" + name:g7_source(ROOT, name) for name in agentless.MODULES})
    windows.update(agentless.licenses(base, g7_source))
    windows.update(full_payload(mihomo_zip, yaml_source))
    adapter = g7_source(base, agentless.BINARY)
    windows[agentless.BINARY] = adapter
    windows[agentless.DIGEST] = agentless.adapter_digest(adapter)
    network_stamp = adapter_stamp(ROOT, adapter)
    windows[G7_HELPER] = g7_source(base, G7_HELPER)
    stamp = helper_stamp(g7_source(ROOT, G7_SOURCE), windows[G7_HELPER])
    launcher = (base / "VMGate.exe").read_bytes()
    selector = launcher_stamp(ROOT, launcher)
    windows["VMGate.exe"] = launcher
    windows["runtime/python314._pth"] = b"python314.zip\r\n.\r\n../app\r\n"
    require_names([p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()], windows)
    with zipfile.ZipFile(out / archive_name) as archive:
        require_names(archive.namelist(), {base.name + "/" + name for name in windows})
        for entry in archive.infolist():
            if entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16):
                raise ValueError("Windows package must only contain regular files.")
            name = entry.filename.split("/", 1)[1]
            if name == G7_HELPER and entry.comment != stamp:
                raise ValueError("G7 helper or source digest differs from this build.")
            if name == agentless.BINARY and entry.comment != network_stamp:
                raise ValueError("VMnet adapter or source digest differs from this build.")
            if name == "VMGate.exe" and entry.comment != selector:
                raise ValueError("Windows launcher or source digest differs from this build.")
            expected = windows[name]
            path = base / name
            if path.is_symlink() or path.resolve() != base.resolve() / name or path.read_bytes() != expected:
                raise ValueError("Portable files do not match build inputs.")
            with archive.open(entry) as source:
                require_data(source, entry.file_size, expected)
    print(f"Verified {len(windows)} Windows files, {len(linux)} Linux files, {len(shared)} shared files.")
    artifacts = [archive_name, LINUX]
    if (out/INSTALLER).exists() or (out/UNINSTALLER).exists():
        version = stable_number(VERSION)
        check_installer_inputs(version, mihomo_zip, yaml_source)
        for name, magic in [(INSTALLER, b"MZ"), (UNINSTALLER, b"MZ")]:
            if not (out/name).is_file() or (out/name).is_symlink():
                raise ValueError("Missing installer companion.")
            with (out/name).open("rb") as stream:
                if stream.read(len(magic)) != magic:
                    raise ValueError("Unexpected installer type.")
            artifacts.append(name)
        windows[UNINSTALLER] = (out / UNINSTALLER).read_bytes()
        inner = out / "installer" / INNER
        if not inner.is_file() or inner.resolve() != out.resolve() / "installer" / INNER:
            raise ValueError("Missing or redirected setup payload.")
        check_bundle((out / INSTALLER).read_bytes(), inner.read_bytes(), installed_manifest(windows))
        verify_msi(inner, version, windows)
    return "".join(f"{digest(out/name)}  {name}\n" for name in artifacts)


def check_manifest(out, checksums, *, write_checksums=False):
    manifest = out / "SHA256SUMS.txt"
    if manifest.is_symlink():
        raise ValueError("Redirected checksum manifest.")
    if manifest.exists():
        if manifest.read_text("ascii") != checksums:
            raise ValueError("Package checksums have changed.")
    elif write_checksums:
        with manifest.open("x", encoding="ascii", newline="\n") as handle:
            handle.write(checksums)
    else:
        raise ValueError("Missing SHA256SUMS.txt. Only the initial build may use --write-checksums.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("--write-checksums", action="store_true")
    parser.add_argument("--mihomo-zip", type=Path)
    parser.add_argument("--yaml-source", type=Path)
    opts = parser.parse_args()
    checksums = verify(opts.out, opts.runtime, opts.mihomo_zip, opts.yaml_source)
    check_manifest(opts.out, checksums, write_checksums=opts.write_checksums)
    print(checksums, end="")
