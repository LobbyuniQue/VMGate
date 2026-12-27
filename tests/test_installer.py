"""Offline packaging invariants. No Windows Installer calls, writes or elevation."""
from pathlib import Path
import posixpath
import re
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote, urlsplit
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import installer
import msi_audit
from build import DOCS, G6_FILES, check_release, release_identity, stable_number
from win_icon import icon


class InstallerTest(unittest.TestCase):
    def test_offline_guide_links_resolve_in_both_packages(self):
        # The Windows and Linux archives share DOCS. A link that works in the
        # source tree can still point to a file missing from the offline ZIP.
        guides = {name: (ROOT / name).read_text("utf-8-sig")
                  for name in DOCS if name.endswith(".md")}
        anchors = {
            name: {re.sub(r"[^\w -]", "", h.strip().lower()).replace(" ", "-")
                   for h in re.findall(r"^#{1,6} +(.+)$", text, re.MULTILINE)}
            for name, text in guides.items()
        }
        for name, text in guides.items():
            for href in re.findall(r"\]\(([^)\n]+)\)", text):
                url = urlsplit(href)
                if url.scheme or url.netloc:
                    continue
                path = (posixpath.normpath(posixpath.join(posixpath.dirname(name), unquote(url.path)))
                        if url.path else name)
                with self.subTest(guide=name, link=href):
                    self.assertIn(path, DOCS)
                    if url.fragment:
                        self.assertIn(unquote(url.fragment), anchors.get(path, set()))

    def test_current_product_and_downgrade_guard(self):
        self.assertEqual(installer.product("1.3.1"), "{60A2289D-14F1-53B2-96B9-3DEB3CBC838D}")
        self.assertNotEqual(installer.product("1.3.1"), installer.product("1.3.2"))
        with self.assertRaises(ValueError):
            installer.product("1.3.1-rc1")
        root = ET.parse(ROOT / "packaging/VMGate.wxs")
        ns = {"w":installer.WIX_NS}
        product = root.find("w:Product", ns)
        self.assertEqual(product.attrib["UpgradeCode"], "$(var.UpgradeCode)")
        upgrade = product.find("w:MajorUpgrade",ns)
        self.assertEqual(upgrade.attrib["Schedule"],"afterInstallInitialize")
        self.assertTrue(upgrade.attrib["DowngradeErrorMessage"])
        self.assertNotEqual(upgrade.get("AllowDowngrades"),"yes")
        self.assertEqual(product.find("w:Package",ns).get("Platform"),"x64")
        self.assertTrue(product.find(".//w:Directory[@Id='ProgramFiles64Folder']",ns) is not None)
        for name in ["RemoveFile","RemoveRegistryKey","CustomAction","SetProperty","ServiceControl","ServiceInstall"]:
            self.assertIsNone(product.find(".//w:"+name,ns))
        entries = product.findall(".//w:RegistryKey", ns)
        self.assertEqual([r.get("Key") for r in entries], [r"Software\VMGate\Desktop"])
        self.assertEqual({v.get("Name") for v in entries[0]}, {"Version","InstallDir"})
        self.assertEqual(len(product.findall(".//w:Show",ns)),2)
        launcher = (ROOT/"packaging/Launcher.cs").read_text("utf-8")
        _, numeric = check_release(ROOT, installer.VERSION)
        self.assertIn('AssemblyFileVersion("' + numeric + '")', launcher)
        self.assertIn('AssemblyInformationalVersion("' + installer.VERSION[1:] + '")', launcher)
        self.assertIn('"-B ', launcher)

    def test_stable_installer_reads_back_identity_and_each_component(self):
        self.assertEqual(installer.product("1.4.0"), "{E2DC378E-B08C-5AA4-9FED-93824633BAC2}")
        properties = dict(ProductVersion="1.4.0", ProductCode=installer.product("1.4.0"),
                          UpgradeCode="{5F2D1649-E5A0-4B41-8A95-A88CE0319EAC}")
        sizes = {"VMGate.exe":100, "runtime/python.exe":200,
                 "runtime/pythonw.exe":300, "app/experimental/G7Switch.exe":400}
        rows = list(msi_audit.expected_files(sizes))
        msi_audit.check_tables("1.4.0", sizes, properties, rows)
        for field in properties:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                msi_audit.check_tables("1.4.0", sizes, dict(properties, **{field:"wrong"}), rows)
        for damaged in (rows[:-1], rows + [rows[0]], [rows[0], *rows[:-1]],
                        [(*rows[0][:2], "OtherFolder", *rows[0][3:]), *rows[1:]]):
            with self.assertRaisesRegex(ValueError, "components"):
                msi_audit.check_tables("1.4.0", sizes, properties, damaged)

    def test_selector_is_unprivileged_until_mode_selection(self):
        def privilege(name):
            xml = ET.parse(ROOT / "packaging" / name)
            return xml.find(".//{*}requestedExecutionLevel").get("level")
        self.assertEqual(privilege("selector.manifest"), "asInvoker")
        self.assertEqual(privilege("launcher.manifest"), "requireAdministrator")
        cmd = (ROOT / "experimental/VMGate-G7.cmd").read_text("ascii").splitlines()
        self.assertEqual(cmd, ["@echo off", "setlocal", 'start "" "%~dp0VMGate.exe" --g7'])
        self.assertIn("G7, configure and check", (ROOT / "packaging/VMGate.wxs").read_text("utf-8"))
        self.assertIn("配置并检查", (ROOT / "docs/transparent-lab.md").read_text("utf-8"))
        self.assertIn("原程序路径", (ROOT / "packaging/Uninstall.cs").read_text("utf-8"))

    def test_settings_uninstall_prompts_and_prior_chinese_versions_stay_supported(self):
        props = dict(ProductLanguage="0", ProductVersion="1.6.0")
        fonts = ["MS Shell Dlg"]
        prompts = [("FilesInUse", "Exit"), ("MsiRMFilesInUse", "Cancel")]
        family = "{" + str(msi_audit.FAMILY).upper() + "}"
        rows = [(family, "", "1.6.0", "", "1", "WIX_UPGRADE_DETECTED"),
                (family, "1.6.0", "", "", "2", "WIX_DOWNGRADE_DETECTED")]
        msi_audit.check_windows_ui(props, fonts, prompts, rows)
        with self.assertRaisesRegex(ValueError, "language-neutral"):
            msi_audit.check_windows_ui(dict(props, ProductLanguage="2052"), fonts, prompts, rows)
        for bad in ([], [*fonts, "Microsoft YaHei UI"]):
            with self.assertRaisesRegex(ValueError, "language-neutral"):
                msi_audit.check_windows_ui(props, bad, prompts, rows)
        for bad in (prompts[:-1], [*prompts, ("FilesInUse", "退出")]):
            with self.assertRaisesRegex(ValueError, "fallback"):
                msi_audit.check_windows_ui(props, fonts, bad, rows)
        for bad in (rows[:-1], rows + rows[:1], [(*rows[0][:3], "1033", *rows[0][4:]), rows[1]]):
            with self.assertRaisesRegex(ValueError, "upgrade or downgrade"):
                msi_audit.check_windows_ui(props, fonts, prompts, bad)

    def test_preview_tracks_the_stable_family_and_numbering_resets_after_promotion(self):
        baseline = ("v1.3", "v1.3.1")
        self.assertEqual(release_identity(baseline), ("v1.3.1", "1.3.1.0"))
        first = baseline + ("v1.3-rc.1",)
        self.assertEqual(release_identity(first), ("v1.3.1", "1.3.1.1"))
        second = first + ("v1.3.2", "v1.3-rc.2")
        self.assertEqual(release_identity(second), ("v1.3.2", "1.3.2.2"))
        promoted = second + ("v1.4",)
        self.assertEqual(release_identity(promoted), ("v1.4", "1.4.0.0"))
        self.assertEqual(release_identity(promoted + ("v1.4-rc.1",)), ("v1.4", "1.4.0.1"))
        for tags in ((), ("v1.3-rc.1",), baseline + ("v1.4-rc.1",),
                     second + ("v1.3-rc.1",), promoted + ("v1.3-rc.3",),
                     promoted + ("v1.4.0",), promoted + ("v1.4-rc.2",)):
            with self.subTest(tags=tags), self.assertRaises(ValueError):
                release_identity(tags)

    def test_only_stable_tags_can_request_a_windows_installer(self):
        self.assertEqual(stable_number("v1.4"), "1.4.0")
        self.assertEqual(stable_number("v1.3.1"), "1.3.1")
        self.assertEqual(installer.product(stable_number("v1.4")), installer.product("1.4.0"))
        for tag in ("v1.3-rc.1", "v1.3.1-rc.1", "v1.3.1.1", "v1.3.01", "1.4", "v1.4-beta"):
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                stable_number(tag)
        with patch.object(installer, "VERSION", "v1.3-rc.1"), self.assertRaises(ValueError):
            # This must fail before creating any file or trying to use WiX.
            installer.build_msi(None, None, None)

    def test_mismatched_launcher_or_console_label_stops_the_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder=Path(tmp)
            files=("host_version.py","deploy/kit.py", *("deploy/"+name for name in G6_FILES),
                   "packaging/Launcher.cs","ui/index.html","ui/g7.html","ui/g7-setup.html")
            for name in files:
                (folder/name).parent.mkdir(exist_ok=True)
                (folder/name).write_bytes((ROOT/name).read_bytes())
            base, numeric=check_release(folder,installer.VERSION)
            for name,old in (("packaging/Launcher.cs",numeric),
                             ("packaging/Launcher.cs",'Version("'+installer.VERSION[1:]+'")'),
                             ("ui/index.html",'>'+installer.VERSION+'</small>'),
                             ("ui/g7.html",installer.VERSION), ("ui/g7-setup.html",installer.VERSION)):
                with self.subTest(name=name, value=old):
                    data=(ROOT/name).read_text("utf-8")
                    self.assertIn(old,data)
                    (folder/name).write_text(data.replace(old,"invalid"),encoding="utf-8")
                    with self.assertRaises(ValueError):
                        check_release(folder,installer.VERSION)
                    (folder/name).write_bytes((ROOT/name).read_bytes())
            if base != installer.VERSION:
                page = folder / "ui/index.html"
                page.write_text(page.read_text("utf-8").replace("基于 " + base, "基于 " + base + "0", 1),
                                encoding="utf-8")
                with self.assertRaises(ValueError):
                    check_release(folder, installer.VERSION)

    def test_uninstaller_is_version_scoped_and_uses_the_system_installer(self):
        cs = (ROOT/"packaging/Uninstall.cs").read_text("utf-8")
        self.assertIn('Path.Combine(Environment.SystemDirectory, "msiexec.exe")',cs)
        self.assertIn('"/x " + ProductIdentity.Code',cs)
        self.assertIn('MsiQueryProductState(ProductIdentity.Code)',cs)
        for method in ("File.Delete", "Directory.Delete", "Registry.", "cmd.exe", "powershell.exe", ".Kill("):
            self.assertNotIn(method,cs)

    def test_immutable_components_and_only_two_shortcuts(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            base = folder/"portable"
            (base/"app/ui").mkdir(parents=True)
            for name in ["VMGate.exe", "app/ui/index.html", "app/controller.py"]:
                (base/name).write_bytes(b"test")
            uninstall = folder/"uninstaller.exe"
            uninstall.write_bytes(b"test")
            def records():
                tree = installer.payload(base,uninstall)
                parts = tree.findall(".//Component")
                self.assertEqual(len(parts),4)
                self.assertEqual({p.get("Id") for p in parts}, {p.get("Id") for p in tree.findall(".//ComponentRef")})
                self.assertTrue(all(p.get("Win64")=="yes" for p in parts))
                self.assertEqual({s.get("Name") for s in tree.findall(".//Shortcut")},{"VMGate", "VMGate Uninstall"})
                self.assertEqual({s.get("Directory") for s in tree.findall(".//Shortcut")},{"VMGateMenu"})
                self.assertEqual(len({uuid.UUID(p.get("Guid")) for p in parts}),4)
                return {p.find("File").get("Name"):p.get("Guid") for p in parts}
            initial=records()
            (base/"app/ui/index.html").write_text("changed", encoding="utf-8")
            self.assertEqual(records(),initial)
            (base/installer.UNINSTALLER).write_bytes(b"conflict")
            with self.assertRaises(ValueError):
                installer.payload(base,uninstall)

    def test_pinning_before_extraction_and_multi_size_artwork(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp)/"archive.zip"
            bad.write_bytes(b"not a pinned archive")
            target = Path(tmp)/"unpacked"
            with self.assertRaises(ValueError):
                installer.pinned_toolset(bad, target)
            self.assertFalse(target.exists())
        artwork = icon()
        self.assertEqual(artwork[:6], b"\0\0\x01\0\x07\0")
        self.assertEqual(artwork.count(b"\x89PNG\r\n\x1a\n"), 7)
