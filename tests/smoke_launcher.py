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
    static T Field<T>(Agentless panel, string name) where T: Control {
        return (T)typeof(Agentless).GetField(name,
            System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance).GetValue(panel);
    }
    static void Routes(Agentless view) {
        // Host the probe in a child window so it cannot activate the desktop.
        using (var host = new Panel {Size=view.Size}) {
            view.TopLevel = false;
            view.ShowInTaskbar = false;
            host.Controls.Add(view);
            host.CreateControl();
            CheckRoutes(view);
        }
    }
    static void CheckRoutes(Agentless view) {
        view.Show();
        Application.DoEvents();
        var mode=Field<ComboBox>(view,"mode");
        var node=Field<TextBox>(view,"node");
        var port=Field<TextBox>(view,"port");
        var configure=Field<Button>(view,"configure");
        var library=Field<Button>(view,"library");
        var note=Field<Label>(view,"note");
        var flags=System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance;
        var selected=typeof(Agentless).GetField("selectedNode",flags);
        mode.SelectedIndex=3;
        if (!node.Visible || !node.UseSystemPasswordChar || port.Visible || !configure.Visible ||
            !library.Visible || node.Right>library.Left || library.Right>configure.Left ||
            !configure.Text.Contains("第二跳")) throw new Exception("Wrong managed proxy fields.");
        node.Text="trojan://test-key@1.1.1.1:443?sni=example.org";
        typeof(Agentless).GetField("browsingNodes",flags).SetValue(view,true);
        typeof(Agentless).GetMethod("Receive",flags).Invoke(view,new object[]{
            @"{""phase"":""selected"",""id"":""11111111111111111111111111111111"",""name"":""Osaka 02""}"});
        if ((string)selected.GetValue(view)!="11111111111111111111111111111111" ||
            node.TextLength!=0 || !note.Text.Contains("Osaka 02") || !note.Text.Contains("待填写固定第二跳"))
            throw new Exception("Native picker did not replace the draft with a visible node reference.");
        string outDir=Environment.GetEnvironmentVariable("VMGATE_SHOTS");
        if (!String.IsNullOrEmpty(outDir)) {
            using(var image=new System.Drawing.Bitmap(view.Width,view.Height)) {
                view.DrawToBitmap(image,new System.Drawing.Rectangle(0,0,image.Width,image.Height));
                image.Save(Path.Combine(outDir,"Agentless.png"),System.Drawing.Imaging.ImageFormat.Png);
            }
        }
        node.Text="trojan://different@1.1.1.1:443?sni=example.org";
        if(selected.GetValue(view)!=null || note.Text.Contains("Osaka") || note.Text.Contains("different"))
            throw new Exception("Manual replacement left a stale selection.");
        mode.SelectedIndex=1;
        if (node.Visible || library.Visible || node.Text.Length>0 || !port.Visible)
            throw new Exception("The external proxy retained the node.");
        mode.SelectedIndex=2;
        if (node.Visible || port.Visible || !configure.Text.Contains("单跳"))
            throw new Exception("Wrong fixed HTTPS controls.");
        mode.SelectedIndex=0;
        if (node.Visible || configure.Visible || !Field<Button>(view,"pickProfile").Visible)
            throw new Exception("Wrong saved profile controls.");
        view.Close();
    }
    [STAThread]
    static void Main(string[] args) {
        try {
            Application.EnableVisualStyles();
            Check(args);
        } catch (Exception exc) {
            Console.Error.WriteLine(exc.GetType().Name);
            Console.Error.WriteLine(exc.Message);
            Environment.ExitCode=1;
        }
    }
    static void Check(string[] args) {
        string root = args[0], local = args[1];
        using (var form = VMGateLauncher.Selector()) {
            var buttons = form.Controls.OfType<Button>().ToArray();
            if (buttons.Length != 3 ||
                !buttons.Any(b => b.Text.StartsWith("G6") && b.DialogResult == DialogResult.OK) ||
                !buttons.Any(b => b.Text.StartsWith("G7") && b.DialogResult == DialogResult.Yes) ||
                !buttons.Any(b => b.Text.StartsWith(DesktopText.Pick("免 Guest","No Guest")) && b.DialogResult == DialogResult.Retry))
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
        using (var lite = new Agentless(Path.Combine(local, "test.dat"))) {
            if (Field<ComboBox>(lite,"mode").Items.Count!=3 || Directory.Exists(local))
                throw new Exception("The lite package offered a missing component.");
        }
        // The selector only detects the component. No process can run this
        // empty fixture and the backend separately enforces the pinned hash.
        Directory.CreateDirectory(Path.Combine(root,"app","components"));
        File.WriteAllBytes(Path.Combine(root,"app","components","mihomo.exe"),new byte[0]);
        try {
            VMGateLauncher.HasKernel(root);
            throw new Exception("Overlaying a legacy core must not promote Lite.");
        } catch(InvalidDataException) {}
        // Complete a full-edition fixture in the private scratch tree.
        File.Delete(Path.Combine(root,"app","VMGate-Lite.txt"));
        File.WriteAllText(Path.Combine(root,"app","VMGate-Full.txt"),"VMGate Full\n");
        foreach(string name in new[]{"components/LICENSE-mihomo.txt","yaml/__init__.py","yaml/LICENSE",
                                      "node_panel.py","ui/nodes.html"}) {
            string file=Path.Combine(root,"app",name);
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            File.WriteAllBytes(file,new byte[0]);
        }
        using (var view = new Agentless(Path.Combine(local, "test.dat"))) {
            if (!view.Text.Contains("免 Guest") || Directory.Exists(local))
                throw new Exception("Opening the third panel must not create a profile.");
            Routes(view);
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
        (app / "VMGate-Lite.txt").write_bytes(b"VMGate Lite\n")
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
