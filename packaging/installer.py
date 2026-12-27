"""Build the offline x64 setup EXE from a verified portable tree and pinned WiX."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import uuid
import xml.etree.ElementTree as ET
import zipfile
import os

from build import ROOT, VERSION, stable_number
from msi_audit import FAMILY, identifier, product
from verify import (PORTABLE, INNER, INSTALLER, UNINSTALLER, check_installer_inputs,
                    check_manifest, digest, installed_manifest, verify)

WIX_SHA = "6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31"
WIX_NS = "http://schemas.microsoft.com/wix/2006/wi"


def payload(base, uninstall):
    """One component per immutable path, with a stable ID across major upgrades."""
    wix = ET.Element("Wix", xmlns=WIX_NS)
    frag = ET.SubElement(wix, "Fragment")
    dirs = {".":ET.SubElement(frag, "DirectoryRef", Id="AppFolder")}
    components = ET.SubElement(frag, "ComponentGroup", Id="Payload")
    files = [(file.relative_to(base), file) for file in base.rglob("*") if file.is_file()]
    files.append((Path(UNINSTALLER), uninstall))
    seen = set()
    for relative, src in sorted(files, key=lambda pair:pair[0].as_posix().casefold()):
        name = relative.as_posix()
        if name.casefold() in seen or src.is_symlink():
            raise ValueError("Repeated or redirected MSI payload item.")
        seen.add(name.casefold())
        parent = Path()
        for part in relative.parts[:-1]:
            child = parent / part
            if child.as_posix() not in dirs:
                dirs[child.as_posix()] = ET.SubElement(dirs[parent.as_posix()], "Directory",
                                                        Id=identifier("D", child.as_posix()), Name=part)
            parent = child
        cid = identifier("C", name)
        component = ET.SubElement(dirs[parent.as_posix()], "Component", Id=cid, Win64="yes",
                                  Guid=str(uuid.uuid5(FAMILY, "file/" + name.casefold())).upper())
        file = ET.SubElement(component, "File", Id=identifier("F", name),
                             Source=str(src.resolve()), Name=relative.name, KeyPath="yes")
        if name in ("VMGate.exe", UNINSTALLER):
            label = "VMGate" if name == "VMGate.exe" else "VMGate Uninstall"
            ET.SubElement(file, "Shortcut", Id=identifier("S", name), Name=label,
                          Directory="VMGateMenu", WorkingDirectory="AppFolder",
                          Icon="VMGate.exe", Advertise="yes")
        ET.SubElement(components, "ComponentRef", Id=cid)
    return ET.ElementTree(wix)


def pinned_toolset(archive, target):
    with archive.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != WIX_SHA:
            raise ValueError("WiX 3.14.1 binaries did not match the pinned SHA-256.")
    target.mkdir()
    with zipfile.ZipFile(archive) as z:
        z.extractall(target)
    return target


def build_msi(out, runtime, archive, mihomo_zip=None, yaml_source=None):
    version = stable_number(VERSION)
    check_installer_inputs(version, mihomo_zip, yaml_source)
    code = product(version)
    target = out / INSTALLER
    companion = out / UNINSTALLER
    scratch = out / "installer"
    manifest = out / "SHA256SUMS.txt"
    if any(p.exists() or p.is_symlink() for p in (scratch, target, companion)):
        raise FileExistsError("Use a fresh portable build.")
    if not (out / PORTABLE).is_dir():
        raise ValueError("Build the MSI from the verified full portable folder.")
    checksums = verify(out, runtime, mihomo_zip, yaml_source)
    check_manifest(out, checksums)
    scratch.mkdir()
    wix = pinned_toolset(archive, scratch / "wix")
    generated = scratch / "ProductIdentity.cs"
    generated.write_text(f'[assembly:System.Reflection.AssemblyFileVersion("{version}.0")]\n'
                         '[assembly:System.Reflection.AssemblyProduct("VMGate")]\n'
                         '#if SETUP\n[assembly:System.Reflection.AssemblyTitle("VMGate Setup")]\n'
                         '#else\n[assembly:System.Reflection.AssemblyTitle("VMGate Uninstall")]\n#endif\n'
                         'internal static class ProductIdentity {\n'
                         f'    internal const string Code = "{code}";\n'
                         f'    internal const string Family = "{{{str(FAMILY).upper()}}}";\n'
                         f'    internal const string Version = "{version}";\n'
                         '}\n', encoding="ascii")
    base = out / PORTABLE
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    sources = ROOT / "packaging"
    subprocess.run([str(csc), "/nologo", "/platform:x64", "/target:winexe", "/optimize+",
                    "/codepage:65001", "/r:System.Windows.Forms.dll", "/win32icon:"+str(out/"VMGate.ico"),
                    "/win32manifest:"+str(sources/"launcher.manifest"), "/out:"+str(companion),
                    "/r:System.Drawing.dll", str(generated), str(sources/"DesktopText.cs"),
                    str(sources/"Uninstall.cs")], check=True, cwd=scratch)
    tree = payload(base, companion)
    tree.write(scratch/"Files.wxs", encoding="utf-8", xml_declaration=True)
    subprocess.run([str(wix/"candle.exe"), "-nologo", "-arch", "x64",
                    "-dRoot="+str(base), "-dProductCode="+code, "-dVersion="+version,
                    "-dUpgradeCode="+str(FAMILY).upper(), str(sources/"VMGate.wxs"), "Files.wxs"],
                   check=True, cwd=scratch)
    inner = scratch / INNER
    subprocess.run([str(wix/"light.exe"), "-nologo", "-ext", str(wix/"WixUIExtension.dll"),
                    "-cultures:en-us", "-out", str(inner), "-pdbout", str(scratch/"VMGate.wixpdb"),
                    "VMGate.wixobj", "Files.wixobj"], check=True, cwd=scratch)
    hashes = scratch / "installed.sha256"
    files = {p.relative_to(base).as_posix():p.read_bytes() for p in base.rglob("*") if p.is_file()}
    files[UNINSTALLER] = companion.read_bytes()
    hashes.write_bytes(installed_manifest(files))
    identity = scratch / "Payload.cs"
    identity.write_text('internal static class Payload {\n'
                        f'    internal const string Hash = "{digest(inner)}";\n'
                        f'    internal const string Files = "{digest(hashes)}";\n'
                        f'    internal const int Count = {len(files)};\n'
                        f'    internal const long Size = {inner.stat().st_size};\n'
                        '}\n', encoding="ascii")
    subprocess.run([str(csc), "/nologo", "/platform:x64", "/target:winexe", "/optimize+",
                    "/codepage:65001", "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll",
                    "/define:SETUP", "/main:VMGateSetup", "/win32icon:"+str(out/"VMGate.ico"),
                    "/win32manifest:"+str(sources/"selector.manifest"), "/out:"+str(target),
                    "/resource:"+inner.name+",VMGate.Package", "/resource:"+hashes.name+",VMGate.Files",
                    str(generated), str(identity), str(sources/"Uninstall.cs"),
                    str(sources/"DesktopText.cs"), str(sources/"DesktopLayout.cs"), str(sources/"Setup.cs")],
                   check=True, cwd=scratch)
    final = verify(out, runtime, mihomo_zip, yaml_source)
    if not final.startswith(checksums):
        raise ValueError("Portable files changed while creating the installer.")
    check_manifest(out, checksums)
    updated = scratch / "SHA256SUMS.txt"
    updated.write_text(final, encoding="ascii", newline="\n")
    updated.replace(manifest)
    print("Built offline Windows EXE and companion:", version, code, target.stat().st_size)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path, help="Portable build output directory")
    parser.add_argument("runtime", type=Path, help="Original pinned Python embed ZIP")
    parser.add_argument("wix_zip", type=Path, help="Official WiX 3.14.1 wix314-binaries.zip")
    parser.add_argument("--mihomo-zip", type=Path, help="Pinned Windows core used for the full ZIP.")
    parser.add_argument("--yaml-source", type=Path, help="Pinned PyYAML source used for the full ZIP.")
    args = parser.parse_args()
    build_msi(args.out.resolve(), args.runtime.resolve(), args.wix_zip.resolve(),
              args.mihomo_zip, args.yaml_source)
