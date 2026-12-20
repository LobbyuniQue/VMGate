"""Exercise all three launcher choices. No UAC, network or machine state."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
from build import RUNTIME_HASH, agentless


PROBE = r"""
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows.Forms;

internal static class Probe {
    [STAThread]
    static void Main(string[] args) {
        string root = args[0], local = args[1];
        using (var form = VMGateLauncher.Selector()) {
            var buttons = form.Controls.OfType<Button>().ToArray();
            if (buttons.Length != 3 ||
                !buttons.Any(b => b.Text.StartsWith("G6") && b.DialogResult == DialogResult.OK) ||
                !buttons.Any(b => b.Text.StartsWith("G7") && b.DialogResult == DialogResult.Yes) ||
                !buttons.Any(b => b.Text.StartsWith("免 Guest") && b.DialogResult == DialogResult.Retry))
                throw new Exception("Wrong panel selection.");
            if (buttons.Any(b => b.Width < form.ClientSize.Width * .85 ||
                                 b.Right > form.ClientSize.Width || b.Bottom > form.ClientSize.Height))
                throw new Exception("Launcher controls did not scale with the window.");
        }
        if (!VMGateLauncher.ValidArguments(new string[0]) ||
            !VMGateLauncher.ValidArguments(new [] {"--agentless"}) ||
            VMGateLauncher.ValidArguments(new [] {"--agentless", "--elevated"}) ||
            VMGateLauncher.ValidArguments(new [] {"--agentless", "--g7"}) ||
            VMGateLauncher.ValidArguments(new [] {"--classic", "--agentless"}) ||
            VMGateLauncher.ValidArguments(new [] {"--g7", "--elevated", "config.json"}) ||
            VMGateLauncher.ValidArguments(new [] {"--other"}))
            throw new Exception("Unexpected launcher arguments.");
        using (var view = new Agentless(Path.Combine(local, "test.dat"))) {
            if (!view.Text.Contains("免 Guest") || Directory.Exists(local))
                throw new Exception("Opening the third panel must not create a profile.");
        }
        var record = new System.Collections.Generic.Dictionary<string,object>();
        record["stage"]="secondHop";record["firstByteMs"]=0;
        string detail=Agentless.FlowTiming(record);
        if (!detail.Contains("第二跳") || !detail.Contains("0 ms"))
            throw new Exception("Wrong relay timing.");
        record["stage"]="private";record["firstByteMs"]=null;
        detail=Agentless.FlowTiming(record);
        if (detail.Contains("private") || !detail.Contains("尚无记录"))
            throw new Exception("Unexpected relay detail.");
        foreach (bool g7 in new [] {false, true}) {
            string mode = g7 ? "--g7" : "--classic";
            if (!VMGateLauncher.ValidArguments(new [] {mode}) ||
                !VMGateLauncher.ValidArguments(new [] {mode, "--elevated"}))
                throw new Exception("Missing existing launcher entry.");
            var elevation = VMGateLauncher.Elevate(Path.Combine(root, "VMGate.exe"), g7);
            if (elevation.Verb != "runas" || !elevation.UseShellExecute ||
                elevation.Arguments != (g7 ? "--g7 --elevated" : "--classic --elevated"))
                throw new Exception("Elevation must be limited to the selected panel.");
            var start = VMGateLauncher.Panel(root, local, g7);
            if (start.UseShellExecute || !start.CreateNoWindow || start.WorkingDirectory != root)
                throw new Exception("Unexpected panel launch configuration.");
            using (var child = Process.Start(start)) {
                if (!child.WaitForExit(10000) || child.ExitCode != 0) throw new Exception("Probe failed.");
            }
        }
        try { VMGateLauncher.Panel(root, "", true); }
        catch (InvalidOperationException) { return; }
        throw new Exception("G7 unexpectedly accepted a missing user directory.");
    }
}
"""

FIXTURE = """
import json, os, sys
from pathlib import Path
panel = "g7" if "--g7" in sys.argv else "classic"
Path(panel + ".json").write_text(json.dumps([sys.executable, sys.argv[1:], os.getcwd()]), "utf-8")
"""


def smoke(runtime):
    with runtime.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != RUNTIME_HASH:
            raise ValueError("Unexpected runtime.")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve() / "VMGate 启动路径"
        local = root / "用户档案 with spaces"
        app = root / "app"
        g7 = app / "experimental"
        g7.mkdir(parents=True)
        (g7 / "g7_setup.py").touch()
        (g7 / "G7Switch.exe").touch()
        (app / "app.py").write_text(FIXTURE, "utf-8")
        with zipfile.ZipFile(runtime) as archive:
            archive.extractall(root / "runtime")
        (root/"runtime/python314._pth").write_bytes(b"python314.zip\r\n.\r\n../app\r\n")
        (root / "Probe.cs").write_text(PROBE, "utf-8")
        csc = Path(os.environ["WINDIR"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
        probe = root / "Probe.exe"
        subprocess.run([str(csc), "/nologo", "/platform:x64", "/target:exe", "/main:Probe",
                        "/codepage:65001", "/warnaserror+", "/r:System.Windows.Forms.dll",
                        "/r:System.Drawing.dll", "/r:System.Web.Extensions.dll", "/r:System.Security.dll",
                        "/win32manifest:" + str(ROOT/"packaging/selector.manifest"),
                        "/out:" + str(probe), str(ROOT/"packaging/Launcher.cs"),
                        *(str(ROOT / name) for name in agentless.CONTROLS),
                        str(root/"Probe.cs")], check=True, cwd=root, timeout=35)
        subprocess.run([str(probe), str(root), str(local)], check=True, cwd=root, timeout=35)
        for panel, exe, args in (("classic", "pythonw.exe", []),
                                 ("g7", "python.exe", ["--g7", "--state-dir",
                                                        str(local / "VMGate-Lab/G7-Web-03")])):
            observed = json.loads((root / (panel + ".json")).read_text("utf-8"))
            assert observed == [str(root / "runtime" / exe), args, str(root)], observed
        assert not local.exists()
        print("PASS three choices, agentless panel, both embedded runtime entry points, G7 profile and elevation arguments")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("runtime", type=Path)
    smoke(parser.parse_args().runtime.resolve())
