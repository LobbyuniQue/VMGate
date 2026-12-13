"""Offline packaging invariants. No Windows Installer calls, writes or elevation."""
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import installer
from win_icon import icon


class InstallerTest(unittest.TestCase):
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
        for name in ["RemoveFile","RemoveRegistryKey","CustomAction","ServiceControl","ServiceInstall"]:
            self.assertIsNone(product.find(".//w:"+name,ns))
        entries = product.findall(".//w:RegistryKey", ns)
        self.assertEqual([r.get("Key") for r in entries], [r"Software\VMGate\Desktop"])
        self.assertEqual({v.get("Name") for v in entries[0]}, {"Version","InstallDir"})
        self.assertEqual(len(product.findall(".//w:Show",ns)),2)
        launcher = (ROOT/"packaging/Launcher.cs").read_text("utf-8")
        self.assertIn('AssemblyFileVersion("' + installer.VERSION[1:] + '.0")', launcher)
        self.assertIn('"-B ', launcher)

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
                self.assertEqual({s.get("Name") for s in tree.findall(".//Shortcut")},{"VMGate", "卸载 VMGate"})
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
