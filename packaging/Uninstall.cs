using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

// ProductIdentity is generated at build time. No directory, command line or
// registry value from the running user determines which product to remove.
internal static class Uninstall {
    [DllImport("msi.dll", CharSet=CharSet.Unicode)]
    private static extern int MsiQueryProductState(string productCode);

    [STAThread]
    static int Main(string[] args) {
        bool quiet = args.Length == 1 && args[0] == "--quiet";
        bool check = args.Length == 1 && args[0] == "--check";
        if (args.Length != 0 && !quiet && !check) return 87;
        const string caption = "VMGate 宿主程序卸载";
        try {
            bool installed = MsiQueryProductState(ProductIdentity.Code) == 5;
            if (check) return installed ? 0 : 2;
            if (!installed) {
                if (!quiet) MessageBox.Show("未发现此版本的 MSI 安装。其他版本和便携包不会被删除。",
                    caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 1605;
            }
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VMGate");
            var runtime = Path.Combine(root, "runtime");
            foreach (var name in new [] { "python", "pythonw", "VMGate" }) {
                foreach (var process in Process.GetProcessesByName(name)) {
                    using (process) {
                        try {
                            var dir = Path.GetDirectoryName(process.MainModule.FileName);
                            if (!String.Equals(dir, root, StringComparison.OrdinalIgnoreCase) &&
                                !String.Equals(dir, runtime, StringComparison.OrdinalIgnoreCase)) continue;
                        } catch (InvalidOperationException) { continue; }
                          catch (System.ComponentModel.Win32Exception) { continue; }
                        if (!quiet) MessageBox.Show("网关正在运行。请先在控制台左下角锁定并退出，再重新卸载。",
                            caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return 1618;
                    }
                }
            }
            if (!quiet && MessageBox.Show("卸载 VMGate " + ProductIdentity.Version + " 的宿主程序？\n\n" +
                "移除程序文件、开始菜单快捷方式和安装注册信息。\n" +
                "保留档案、白名单、回执以及宿主和虚拟机的网络保护。\n" +
                "如需恢复原网络，请先取消，并按部署页的撤销步骤处理。",
                caption, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2)
                != DialogResult.Yes) return 1602;
            var info = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                Arguments = "/x " + ProductIdentity.Code + (quiet ? " /qn" : " /passive") + " /norestart",
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = false, CreateNoWindow = true
            };
            using (var process = Process.Start(info)) {
                // The installed companion must release its own executable for MSI.
                if (String.Equals(Path.GetDirectoryName(Application.ExecutablePath), root, StringComparison.OrdinalIgnoreCase))
                    return 0;
                process.WaitForExit();
                int code = process.ExitCode;
                if (!quiet && code != 0) MessageBox.Show(code == 3010 ? "卸载完成，请择时重启以清理占用的文件。" :
                    "Windows 安装程序未能完成卸载，错误码 " + code + "。请从系统的已安装应用中重试。",
                    caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return code;
            }
        } catch (Exception) {
            if (!quiet && !check) MessageBox.Show("无法启动 Windows 安装服务。请从系统的已安装应用中卸载 VMGate。",
                caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
