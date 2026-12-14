using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyProduct("VMGate")]
[assembly: System.Reflection.AssemblyTitle("VMGate")]
[assembly: System.Reflection.AssemblyFileVersion("1.3.1.2")]
[assembly: System.Reflection.AssemblyInformationalVersion("1.3-rc.2")]

class VMGateLauncher {
    [STAThread]
    static int Main() {
        string root = AppDomain.CurrentDomain.BaseDirectory;
        string python = Path.Combine(root, "runtime", "pythonw.exe");
        string app = Path.Combine(root, "app", "app.py");
        try {
            if (!File.Exists(python) || !File.Exists(app))
                throw new FileNotFoundException("程序文件不完整。请在安装程序中选择修复，或重新解压便携包。");
            var info = new ProcessStartInfo(python, "-B \"" + app + "\"");
            info.WorkingDirectory = root;
            info.UseShellExecute = false;
            info.CreateNoWindow = true;
            using (Process process = Process.Start(info)) {
                if (process.WaitForExit(1300) && process.ExitCode != 0)
                    throw new InvalidOperationException("控制台启动失败，请检查程序文件和当前用户的档案权限。");
            }
            return 0;
        } catch (Exception e) {
            MessageBox.Show(e.Message, "VMGate", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
