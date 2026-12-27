"""Offline verification of release staging. No Windows Installer sessions."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import build
import distribute
import installer
import msi_audit
import verify


class DistributionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.full, self.lite, self.stage = (self.root / name for name in ("full", "lite", "downloads"))
        self.full.mkdir()
        self.lite.mkdir()
        self.runtime, self.core, self.yaml = (self.root / name for name in ("python", "core", "yaml"))
        self.inputs = self.full, self.lite, self.runtime, self.stage, self.core, self.yaml

    def fixtures(self, *, stable):
        def prepare(folder, names):
            rows = []
            for name in names:
                path = folder / name
                path.write_bytes(name.encode("ascii"))
                rows.append(f"{verify.digest(path)}  {name}\n")
            checksums = "".join(rows)
            verify.check_manifest(folder, checksums, write_checksums=True)
            return checksums

        files = [verify.WINDOWS, verify.LINUX]
        if stable:
            files.extend((verify.INSTALLER, verify.UNINSTALLER))
        return {self.full:prepare(self.full, files), self.lite:prepare(self.lite, [verify.LITE, verify.LINUX])}

    def test_five_stable_downloads_verified_without_overwriting(self):
        checksums = self.fixtures(stable=True)
        with patch.object(distribute, "VERSION", "v1.6.0"), \
                patch.object(distribute, "verify", side_effect=lambda path, *_:checksums[path]) as checked:
            result = distribute.distribute(*self.inputs)
            self.assertEqual(checked.call_args_list, [call(self.full, self.runtime, self.core, self.yaml),
                                                     call(self.lite, self.runtime, None, None)])
            expected = {verify.WINDOWS, verify.LITE, verify.INSTALLER, verify.UNINSTALLER, verify.LINUX}
            self.assertIn("VMGate-Setup-x64.exe", expected)
            self.assertFalse(any(name.endswith(".msi") for name in expected))
            self.assertEqual({p.name for p in self.stage.iterdir()}, expected | {"SHA256SUMS.txt"})
            self.assertEqual(len(result.splitlines()), len(expected))
            self.assertEqual(result, distribute.distribute(*self.inputs, check=True))
            with self.assertRaises(FileExistsError):
                distribute.distribute(*self.inputs)
            manifest = self.stage / "SHA256SUMS.txt"
            manifest.write_text(result + result.splitlines()[0] + "\n", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "checksums"):
                distribute.distribute(*self.inputs, check=True)
            manifest.write_text(result, encoding="ascii")
            (self.stage / verify.LITE).write_bytes((self.stage / verify.WINDOWS).read_bytes())
            with self.assertRaisesRegex(ValueError, "artifact"):
                distribute.distribute(*self.inputs, check=True)

    def test_preview_has_only_distinct_named_archives_and_checksums(self):
        checksums = self.fixtures(stable=False)
        with patch.object(distribute, "VERSION", "v1.5-rc.5"), \
                patch.object(distribute, "verify", side_effect=lambda path, *_:checksums[path]):
            distribute.distribute(*self.inputs)
            self.assertEqual({p.name for p in self.stage.iterdir()},
                             {"VMGate-v1.5-rc.5-Windows-x64.zip", "VMGate-v1.5-rc.5-Windows-x64-Lite.zip",
                              "SHA256SUMS.txt"})
            extra = self.stage / "unexpected.txt"
            extra.write_text("extra", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "release files"):
                distribute.distribute(*self.inputs, check=True)
            self.assertTrue(extra.exists())

    def test_no_partial_delivery_after_bad_input_or_changed_source(self):
        checksums = self.fixtures(stable=True)
        with patch.object(distribute, "VERSION", "v1.6.0"), \
                patch.object(distribute, "verify", side_effect=lambda path, *_:checksums[path]):
            (self.full / verify.INSTALLER).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "artifact"):
                distribute.distribute(*self.inputs)
            self.assertFalse(self.stage.exists())
            (self.lite / "SHA256SUMS.txt").write_text("wrong", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "checksums"):
                distribute.distribute(*self.inputs)
            self.assertFalse(self.stage.exists())

    def test_missing_companion_and_wrong_lite_root_block_staging(self):
        with self.assertRaisesRegex(ValueError, "outside"):
            distribute.distribute(self.full, self.lite, self.runtime, self.full / "new", self.core, self.yaml)
        checksums = self.fixtures(stable=False)
        with patch.object(distribute, "VERSION", "v1.6.0"), \
                patch.object(distribute, "verify", side_effect=lambda path, *_:checksums[path]):
            with self.assertRaisesRegex(ValueError, "Setup"):
                distribute.distribute(*self.inputs)
            self.assertFalse(self.stage.exists())
        with patch.object(distribute, "VERSION", "v1.5-rc.5"), \
                patch.object(distribute, "verify", return_value=checksums[self.full]):
            (self.lite / "SHA256SUMS.txt").write_text(checksums[self.full], encoding="ascii")
            with self.assertRaisesRegex(ValueError, "Lite"):
                distribute.distribute(*self.inputs)
            self.assertFalse(self.stage.exists())

    def test_edition_markers_and_mutually_exclusive_inputs(self):
        self.assertEqual(build.full_payload(None, None), {"app/VMGate-Lite.txt":b"VMGate Lite\n"})
        with patch.object(build, "component_payload", return_value={build.COMPONENT:b"fixture"}), \
                patch.object(build, "yaml_payload", return_value={"app/yaml/LICENSE":b"fixture"}):
            full = build.full_payload(self.core, self.yaml)
            self.assertEqual(full["app/VMGate-Full.txt"], b"VMGate Full\n")
            self.assertNotIn("app/VMGate-Lite.txt", full)
        with self.assertRaisesRegex(ValueError, "Lite"):
            build.build(None, None, mihomo_zip=self.core, lite=True)
        (self.full / verify.LITE_PORTABLE).mkdir()
        with self.assertRaisesRegex(ValueError, "separate"):
            verify.verify(self.full, self.runtime, self.core, self.yaml)
        (self.full / verify.PORTABLE).mkdir()
        with self.assertRaisesRegex(ValueError, "separate"):
            verify.verify(self.full, self.runtime)

    def test_full_msi_rechecks_pinned_inputs_and_portable_manifest(self):
        checksums = self.fixtures(stable=False)
        (self.full / verify.PORTABLE).mkdir()
        inputs = (self.full, self.runtime, self.core, self.yaml)
        def simulate_tool(args, **kwargs):
            for idx, option in enumerate(args):
                if option.startswith("/out:"):
                    Path(option[5:]).write_bytes(b"MZ")
                if option == "-out":
                    Path(args[idx + 1]).write_bytes(b"test-cabinet")

        with patch.object(installer, "VERSION", "v1.6.0"), \
                patch.object(installer, "pinned_toolset", return_value=self.root), \
                patch.object(installer.subprocess, "run", side_effect=simulate_tool), \
                patch.dict(os.environ, {"WINDIR":str(self.root)}), \
                patch.object(installer, "verify", side_effect=[checksums[self.full], "wrong"]) as checked:
            with self.assertRaisesRegex(ValueError, "Portable files changed"):
                installer.build_msi(self.full, self.runtime, None, self.core, self.yaml)
            self.assertEqual(checked.call_args_list, [call(*inputs), call(*inputs)])
            verify.check_manifest(self.full, checksums[self.full])

    def test_setup_rejects_missing_substituted_and_duplicate_payloads(self):
        data = bytes.fromhex("d0cf11e0a1b11ae1") + b"offline"
        manifest = verify.installed_manifest({"app/sample":b"source", "VMGate.exe":b"test"})
        def resource(item):
            return (len(item).to_bytes(4, "little") + item +
                    hashlib.sha256(item).hexdigest().encode("utf-16le"))
        exe = b"MZ" + resource(data) + resource(manifest)
        verify.check_bundle(exe, data, manifest)
        for bad in (exe[1:], exe[:-1], exe.replace(b"offline", b"invalid"), exe + resource(data),
                    exe + resource(manifest), exe.replace(b"sample", b"copied")):
            with self.assertRaises(ValueError):
                verify.check_bundle(bad, data, manifest)

    def test_final_package_has_no_custom_actions_or_registry_scope_creep(self):
        props = dict(MSIRESTARTMANAGERCONTROL="DisableShutdown", REBOOT="ReallySuppress", ProductVersion="1.6.0")
        rows = [("2", r"Software\VMGate\Desktop", name, value, "InstallRecord")
                for name, value in (("Version", "1.6.0"), ("InstallDir", "[AppFolder]"))]
        dialogs = {"FilesInUse", "MsiRMFilesInUse"}
        msi_audit.check_policy(props, [], rows, dialogs)
        for changes in (dict(ARPNOREMOVE="1"), dict(ARPSYSTEMCOMPONENT="1"),
                        dict(MSIRESTARTMANAGERCONTROL=""), dict(REBOOT="Force")):
            with self.assertRaises(ValueError):
                msi_audit.check_policy(dict(props, **changes), [], rows, dialogs)
        for acts, regs, ui in [(["SetARPINSTALLLOCATION"], rows, dialogs), ([], rows + rows[:1], dialogs),
                               ([], rows, {"FilesInUse"}), ([], rows[:-1], dialogs)]:
            with self.assertRaises(ValueError):
                msi_audit.check_policy(props, acts, regs, ui)

    def test_installer_requires_both_inputs_before_creating_any_output(self):
        with patch.object(installer, "VERSION", "v1.6.0"):
            for core, yaml in ((None, None), (None, self.yaml), (self.core, None)):
                with self.assertRaisesRegex(ValueError, "mihomo-zip"):
                    installer.build_msi(self.full, self.runtime, None, core, yaml)
            self.assertFalse(list(self.full.iterdir()))
        verify.check_installer_inputs("1.5.0", None, None)
        verify.check_installer_inputs("1.6.0", self.core, self.yaml)

    def test_msi_rejects_redirecting_valid_components_and_per_user_scope(self):
        files = ["VMGate.exe", build.COMPONENT]
        app = msi_audit.identifier("D", "app")
        components = msi_audit.identifier("D", "app/components")
        rows = [("AppFolder", "ProgramFiles64Folder", "VMGate"), (app, "AppFolder", "app"),
                (components, app, "COMPON~1|components")]
        msi_audit.check_directories(files, {"ALLUSERS":"1"}, rows)
        with self.assertRaisesRegex(ValueError, "per-machine"):
            msi_audit.check_directories(files, {}, rows)
        for changed in (rows[1:], [(components, "AppFolder", "components"), *rows[:2]],
                        [("AppFolder", "LocalAppDataFolder", "VMGate"), *rows[1:]]):
            with self.assertRaisesRegex(ValueError, "directories"):
                msi_audit.check_directories(files, {"ALLUSERS":"1"}, changed)

    @unittest.skipUnless(os.name == "nt", "Windows compiler required")
    def test_uninstaller_checks_only_the_install_tree_without_running_its_entrypoint(self):
        # Build a console fixture with a different entry point and no elevation manifest.
        probe = self.root / "Probe.cs"
        probe.write_text(r"""
internal static class ProductIdentity { internal const string Code="unused", Version="unused"; }
internal static class Probe {
    static int Main() {
        string root = @"C:\Fixture\VMGate";
        foreach (var path in new[] {@"\runtime\python.exe", @"\VMGate.exe", @"\app\components\MIHOMO.EXE",
            @"\app\experimental\agentless\vmgate-vmnet.exe", @"\app\experimental\G7Switch.exe"})
            if (!Uninstall.IsInstalledProgram(root, root + path)) return 1;
        foreach (var path in new[] {@"\other\mihomo.exe", @"-portable\runtime\python.exe",
            @"\..\elsewhere\app\components\mihomo.exe"})
            if (Uninstall.IsInstalledProgram(root, root + path)) return 2;
        return 0;
    }
}""", encoding="utf-8")
        compiler = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        target = self.root / "CheckPaths.exe"
        subprocess.run([compiler, "/nologo", "/main:Probe", "/platform:x64", "/codepage:65001",
                        "/r:System.Windows.Forms.dll", "/out:" + str(target), probe,
                        "/r:System.Drawing.dll", ROOT / "packaging/DesktopText.cs",
                        ROOT / "packaging/Uninstall.cs"], check=True, timeout=30)
        subprocess.run([target], check=True, timeout=10)
