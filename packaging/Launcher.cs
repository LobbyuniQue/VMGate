using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

class VMGateLauncher {
    [STAThread]
    static int Main() {
        string root = AppDomain.CurrentDomain.BaseDirectory;
        string python = Path.Combine(root, "runtime", "pythonw.exe");
        string app = Path.Combine(root, "app", "app.py");
        try {
            if (!File.Exists(python) || !File.Exists(app))
                throw new FileNotFoundException("请先完整解压 VMGate 便携包，再运行 VMGate.exe。");
            var info = new ProcessStartInfo(python, "\"" + app + "\"");
            info.WorkingDirectory = root;
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            using (Process process = Process.Start(info)) {
                if (process.WaitForExit(1300) && process.ExitCode != 0)
                    throw new InvalidOperationException("控制台启动失败，请检查便携包是否完整。");
            }
            return 0;
        } catch (Exception e) {
            MessageBox.Show(e.Message, "VMGate", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
