"""Offline RC3 distribution boundaries. No real build, compiler or guest state."""
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import build
import verify
from deploy import kit
from host_version import HOST_RELEASES


# Minimal in-memory fixture for the x64 PE header check. Never executed.
IMAGE = b"MZ" + bytes(58) + (64).to_bytes(4, "little") + b"PE\0\0\x64\x86" + b"fixture"


class WindowsG7(unittest.TestCase):
    def test_rc3_keeps_the_frozen_classic_guest(self):
        self.assertEqual(HOST_RELEASES[:5], (*build.G6_HISTORY[2:], "v1.3-rc.3"))
        self.assertEqual(build.release_identity(HOST_RELEASES[:5]), ("v1.3.1", "1.3.1.3"))
        self.assertEqual(kit.GUEST_RELEASES[:6], build.G6_HISTORY)
        self.assertNotIn("v1.3-rc.3", kit.GUEST_RELEASES)
        self.assertEqual(HOST_RELEASES[5], "v1.4.0")
        self.assertNotIn("v1.4.0", kit.GUEST_RELEASES)
        self.assertEqual(build.release_identity(HOST_RELEASES[:6]), ("v1.4.0", "1.4.0.0"))
        self.assertEqual(build.release_identity(HOST_RELEASES[:8]), ("v1.5.0", "1.5.0.0"))
        self.assertEqual(tuple(kit.GUEST_RELEASES), tuple(build.G6_HISTORY))
        build.check_release(ROOT, build.VERSION)

    def test_explicit_windows_inputs_do_not_extend_the_shared_runtime_or_linux(self):
        sources = {"experimental/" + name + ".py" for name in (
            "__init__", "g7", "g7_console", "g7_control", "g7_switch", "g7_setup",
            "dual_gateway", "web_gateway")}
        sources.update({"experimental/guest-g7.ps1", "ui/g7.html", "ui/g7.js", "ui/g7.css",
                        "ui/g7-setup.html", "ui/g7-setup.js"})
        self.assertEqual(build.G7_WINDOWS, {
            "VMGate-G7.cmd": "experimental/VMGate-G7.cmd",
            **{"app/" + name: name for name in sources}})
        self.assertEqual(build.G7_HELPER, "app/experimental/G7Switch.exe")
        for name in (*build.G7_WINDOWS.values(), build.G7_SOURCE):
            self.assertTrue(build.g7_source(ROOT, name), name)
        shared = set(build.APP_FILES + build.DOCS)
        self.assertIn("docs/transparent-lab.md", build.DOCS)  # README links work offline on both platforms.
        self.assertFalse(shared.intersection(build.G7_WINDOWS.values()))
        self.assertFalse(any(name.startswith(("experimental/", "ui/g7", "runtime/"))
                             for name in shared))

    def test_stage_compiles_instead_of_shipping_local_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "experimental"
            source.mkdir()
            (source / "G7Switch.cs").write_bytes(b"test source")
            (source / "g7.py").write_bytes(b"# example")
            for name in ("G7Switch.exe", "G7Switch.ini", "mode-switch.dat", "VMGate-Receipt.json",
                         "settings.json", "guest.zip"):
                (source / name).write_bytes(b"private")
            mapping = {"app/experimental/g7.py": "experimental/g7.py"}
            out = root / "portable"
            with patch.object(build, "ROOT", root), patch.object(build, "G7_WINDOWS", mapping), \
                    patch("experimental.g7_switch.compile_helper",
                          side_effect=lambda path: path.write_bytes(IMAGE)) as compiler:
                files, stamp = build.stage_windows_g7(out)
            compiler.assert_called_once_with(out / build.G7_HELPER)
            self.assertEqual(files, [out / "app/experimental/g7.py"])
            self.assertEqual({p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()},
                             {*mapping, build.G7_HELPER})
            self.assertEqual(stamp, build.helper_stamp(b"test source", IMAGE))
            self.assertNotEqual(stamp, build.helper_stamp(b"changed source", IMAGE))
            for damaged in (b"", b"MZ", IMAGE.replace(b"\x64\x86", b"\x4c\x01")):
                with self.assertRaises(ValueError):
                    build.helper_stamp(b"test source", damaged)

    def test_verifier_rejects_changed_helper_private_files_and_linux_extras(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            runtime = out / "test-runtime.zip"
            with zipfile.ZipFile(runtime, "w") as z:
                z.writestr("python314._pth", b".")
            base = out / verify.PORTABLE
            index = "app/" + build.INDEX
            files = {index: b"fixture", "VMGate.exe": IMAGE,
                     "app/VMGate-Lite.txt": b"VMGate Lite\n",
                     "runtime/python314._pth": b"python314.zip\r\n.\r\n../app\r\n",
                     build.G7_HELPER: IMAGE}
            stamp = build.helper_stamp((ROOT / build.G7_SOURCE).read_bytes(), IMAGE)
            selector = build.launcher_stamp(ROOT, IMAGE)
            adapter = build.agentless
            notices = {"adapter-licenses/fixture/LICENSE": b"notice"}
            files.update(notices)
            files.update({"app/" + name: build.g7_source(ROOT, name) for name in adapter.MODULES})
            files[adapter.BINARY] = IMAGE
            files[adapter.DIGEST] = adapter.adapter_digest(IMAGE)
            network = build.adapter_stamp(ROOT, IMAGE)
            linux = {"VMGate/" + index: files[index], "VMGate/start-linux.py":
                     (ROOT / "packaging/start-linux.py").read_bytes().replace(b"\r\n", b"\n")}

            def write_fixture():
                with zipfile.ZipFile(out / verify.WINDOWS, "w") as z:
                    for name, data in files.items():
                        path = base / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(data)
                        z.writestr(verify.PORTABLE + "/" + name, data)
                    z.getinfo(verify.PORTABLE + "/" + build.G7_HELPER).comment = stamp
                    z.getinfo(verify.PORTABLE + "/VMGate.exe").comment = selector
                    z.getinfo(verify.PORTABLE + "/" + adapter.BINARY).comment = network
                with tarfile.open(out / verify.LINUX, "w:gz") as archive:
                    for name, data in linux.items():
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        archive.addfile(info, io.BytesIO(data))

            with patch.multiple(verify, APP_FILES=(), DOCS=(), G7_WINDOWS={},
                                RUNTIME_HASH=verify.digest(runtime)), \
                    patch.object(verify.geodb, "verified", return_value=True), \
                    patch.object(adapter, "LICENSE_TREE", adapter.fingerprint(notices).hex()), \
                    patch.object(verify.geodb, "unpack", return_value=b"fixture"), \
                    patch.object(verify.geodb, "_compile", return_value=b"fixture"):
                write_fixture()
                self.assertIn(verify.WINDOWS, verify.verify(out, runtime))
                files["app/VMGate-Lite.txt"] = b"VMGate Full\n"
                write_fixture()
                with self.assertRaisesRegex(ValueError, "Portable files"):
                    verify.verify(out, runtime)
                files["app/VMGate-Lite.txt"] = b"VMGate Lite\n"
                files[adapter.BINARY] += b"changed"
                files[adapter.DIGEST] = adapter.adapter_digest(files[adapter.BINARY])
                write_fixture()
                with self.assertRaisesRegex(ValueError, "adapter or source digest"):
                    verify.verify(out, runtime)
                files[adapter.BINARY] = IMAGE
                write_fixture()
                with self.assertRaisesRegex(ValueError, "Portable files"):
                    verify.verify(out, runtime)
                files[adapter.DIGEST] = adapter.adapter_digest(IMAGE)
                files["adapter-licenses/fixture/LICENSE"] += b"changed"
                write_fixture()
                with self.assertRaisesRegex(ValueError, "dependency notices"):
                    verify.verify(out, runtime)
                files.update(notices)
                linux["VMGate/" + adapter.BINARY] = IMAGE
                write_fixture()
                with self.assertRaisesRegex(ValueError, "release files"):
                    verify.verify(out, runtime)
                del linux["VMGate/" + adapter.BINARY]
                files[build.G7_HELPER] += b"changed"
                write_fixture()
                with self.assertRaisesRegex(ValueError, "helper or source digest"):
                    verify.verify(out, runtime)
                files[build.G7_HELPER] = IMAGE
                files["VMGate.exe"] += b"wrong version"
                write_fixture()
                with self.assertRaisesRegex(ValueError, "launcher or source digest"):
                    verify.verify(out, runtime)
                files["VMGate.exe"] = IMAGE
                linux["VMGate/" + build.G7_HELPER] = IMAGE
                write_fixture()
                with self.assertRaisesRegex(ValueError, "release files"):
                    verify.verify(out, runtime)
                del linux["VMGate/" + build.G7_HELPER]
                files["app/experimental/G7Switch.ini"] = b"private"
                write_fixture()
                with self.assertRaisesRegex(ValueError, "release files"):
                    verify.verify(out, runtime)
