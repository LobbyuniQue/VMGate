"""Build the x64 host MSI only from the verified portable tree and a pinned WiX archive."""
import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import uuid
import xml.etree.ElementTree as ET
import zipfile
import os

from build import ROOT, VERSION, stable_number
from verify import PORTABLE, INSTALLER, UNINSTALLER, verify

WIX_SHA = "6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31"
FAMILY = uuid.UUID("5f2d1649-e5a0-4b41-8a95-a88ce0319eac")
WIX_NS = "http://schemas.microsoft.com/wix/2006/wi"


def product(version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("The stable MSI requires a numeric major.minor.patch version.")
    return "{" + str(uuid.uuid5(FAMILY, "stable/" + version)).upper() + "}"


def identifier(prefix, relative):
    return prefix + hashlib.sha256(relative.casefold().encode()).hexdigest()[:30]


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
            label = "VMGate" if name == "VMGate.exe" else "卸载 VMGate"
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


def build_msi(out, runtime, archive):
    version = stable_number(VERSION)
    code = product(version)
    target = out / INSTALLER
    companion = out / UNINSTALLER
    scratch = out / "installer"
    manifest = out / "SHA256SUMS.txt"
    if any(p.exists() for p in (scratch, target, companion)):
        raise FileExistsError("Use a fresh portable build.")
    checksums = verify(out, runtime)
    if manifest.exists() and manifest.read_text("ascii") != checksums:
        raise ValueError("Portable checksums have changed.")
    scratch.mkdir()
    wix = pinned_toolset(archive, scratch / "wix")
    generated = scratch / "ProductIdentity.cs"
    generated.write_text(f'[assembly:System.Reflection.AssemblyFileVersion("{version}.0")]\n'
                         '[assembly:System.Reflection.AssemblyProduct("VMGate")]\n'
                         '[assembly:System.Reflection.AssemblyTitle("VMGate Uninstall")]\n'
                         'internal static class ProductIdentity {\n'
                         f'    internal const string Code = "{code}";\n'
                         f'    internal const string Version = "{version}";\n'
                         '}\n', encoding="ascii")
    base = out / PORTABLE
    csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    sources = ROOT / "packaging"
    subprocess.run([str(csc), "/nologo", "/platform:x64", "/target:winexe", "/optimize+",
                    "/codepage:65001", "/r:System.Windows.Forms.dll", "/win32icon:"+str(out/"VMGate.ico"),
                    "/win32manifest:"+str(sources/"launcher.manifest"), "/out:"+str(companion),
                    str(generated), str(sources/"Uninstall.cs")], check=True, cwd=scratch)
    tree = payload(base, companion)
    tree.write(scratch/"Files.wxs", encoding="utf-8", xml_declaration=True)
    subprocess.run([str(wix/"candle.exe"), "-nologo", "-arch", "x64",
                    "-dRoot="+str(base), "-dProductCode="+code, "-dVersion="+version,
                    "-dUpgradeCode="+str(FAMILY).upper(), str(sources/"VMGate.wxs"), "Files.wxs"],
                   check=True, cwd=scratch)
    subprocess.run([str(wix/"light.exe"), "-nologo", "-ext", str(wix/"WixUIExtension.dll"),
                    "-cultures:zh-cn", "-out", str(target), "-pdbout", str(scratch/"VMGate.wixpdb"),
                    "VMGate.wixobj", "Files.wixobj"], check=True, cwd=scratch)
    manifest.write_text(verify(out, runtime), encoding="ascii", newline="\n")
    print("Built Windows MSI and companion:", version, code, target.stat().st_size)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path, help="Portable build output directory")
    parser.add_argument("runtime", type=Path, help="Original pinned Python embed ZIP")
    parser.add_argument("wix_zip", type=Path, help="Official WiX 3.14.1 wix314-binaries.zip")
    args = parser.parse_args()
    build_msi(args.out.resolve(), args.runtime.resolve(), args.wix_zip.resolve())
