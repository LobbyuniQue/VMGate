"""Stage an exact, offline set of release downloads from separately verified builds."""
import argparse
from pathlib import Path
import shutil
import tempfile

from build import VERSION, output_folder, stable_number
from verify import WINDOWS, LITE, INSTALLER, UNINSTALLER, LINUX, check_manifest, digest, require_names, verify


def artifacts(version):
    """Keys identify the only allowed build files. Values are the public download names."""
    if "-rc." in version:
        return {name:name.replace("VMGate-", f"VMGate-{version}-", 1) for name in (WINDOWS, LITE)}
    stable_number(version)
    return {name:name for name in (WINDOWS, LITE, INSTALLER, UNINSTALLER, LINUX)}


def check_files(folder, files):
    require_names([p.name for p in folder.iterdir()], {*files, "SHA256SUMS.txt"})
    for name, (_, expected) in files.items():
        path = folder / name
        if not path.is_file() or path.is_symlink() or digest(path) != expected:
            raise ValueError(f"Unexpected release artifact: {name}")
    check_manifest(folder, manifest(files))


def manifest(files):
    return "".join(f"{sha}  {name}\n" for name, (_, sha) in files.items())


def distribute(full, lite, runtime, destination, mihomo_zip, yaml_source, *, check=False):
    if mihomo_zip is None or yaml_source is None:
        raise ValueError("The full ZIP needs its pinned Mihomo and YAML inputs.")
    if full.resolve() == lite.resolve():
        raise ValueError("Separate Full and Lite builds are required.")
    if destination.is_symlink() or any(destination.resolve().is_relative_to(p.resolve()) for p in (full, lite)):
        raise ValueError("Stage release files outside the two builds in a separate directory.")
    files = {}
    names = artifacts(VERSION)
    for folder, core, yaml in ((full, mihomo_zip, yaml_source), (lite, None, None)):
        checksums = verify(folder, runtime, core, yaml)
        check_manifest(folder, checksums)
        # Only use hashes returned by verification, never paths from an editable manifest.
        hashes = {name:sha for sha, name in (line.split("  ") for line in checksums.splitlines())}
        for name, public in names.items():
            if (name == LITE) != (folder == lite):
                continue
            if name not in hashes or public in files:
                raise ValueError(f"Missing or repeated verified release artifact: {name}")
            files[public] = (folder / name, hashes[name])
    require_names(list(files), names.values())
    if not check:
        dest = output_folder(destination)
        if dest.exists():
            raise FileExistsError("Use a new release staging directory.")
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".vmgate-") as work:
            stage = Path(work)
            for name, (source, _) in files.items():
                shutil.copyfile(source, stage / name)
            check_manifest(stage, manifest(files), write_checksums=True)
            check_files(stage, files)
            stage.rename(dest)
    check_files(destination, files)
    return manifest(files)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("full", type=Path, help="Verified full build including setup EXE and uninstaller for stable releases")
    cli.add_argument("lite", type=Path, help="Separate verified --lite build")
    cli.add_argument("runtime", type=Path, help="Python embedded ZIP used for both builds")
    cli.add_argument("destination", type=Path, help="New staging directory, or existing one with --check")
    cli.add_argument("--mihomo-zip", type=Path, required=True)
    cli.add_argument("--yaml-source", type=Path, required=True)
    cli.add_argument("--check", action="store_true", help="Read-only verification of the downloads and checksums")
    args = cli.parse_args()
    print(distribute(**vars(args)), end="")
