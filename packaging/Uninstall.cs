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

    // Only this installation can hold up removal. Other proxy clients and
    // portable copies often use the same executable names.
    internal static bool IsInstalledProgram(string root, string image) {
        string path = Path.GetFullPath(image);
        string dir = Path.GetDirectoryName(path);
        if (String.Equals(dir, root, StringComparison.OrdinalIgnoreCase) ||
            String.Equals(dir, Path.Combine(root, "runtime"), StringComparison.OrdinalIgnoreCase))
            return true;
        return String.Equals(path, Path.Combine(root, @"app\components\mihomo.exe"),
                             StringComparison.OrdinalIgnoreCase) ||
               String.Equals(path, Path.Combine(root, @"app\experimental\agentless\vmgate-vmnet.exe"),
                             StringComparison.OrdinalIgnoreCase) ||
               String.Equals(path, Path.Combine(root, @"app\experimental\G7Switch.exe"),
                             StringComparison.OrdinalIgnoreCase);
    }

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
            foreach (var name in new [] { "python", "pythonw", "VMGate", "mihomo", "vmgate-vmnet", "G7Switch" }) {
                foreach (var process in Process.GetProcessesByName(name)) {
                    using (process) {
                        try {
                            if (!IsInstalledProgram(root, process.MainModule.FileName)) continue;
                        } catch (InvalidOperationException) { continue; }
                          catch (System.ComponentModel.Win32Exception) { continue; }
                        if (!quiet) MessageBox.Show("网关或组件仍在运行。请先锁网，断开虚拟网线，退出 G6、G7 或免 Guest 主窗口后再卸载。关闭网页不会退出网关。",
                            caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return 1618;
                    }
                }
            }
            if (!quiet && MessageBox.Show("卸载 VMGate " + ProductIdentity.Version + " 的宿主程序？\n\n" +
                "移除程序文件、开始菜单快捷方式和安装注册信息。\n" +
                "保留档案、节点库、白名单、回执、防火墙规则和免 Guest 网卡配置。卸载后网关不再转发。\n\n" +
                "防火墙规则会保留对原程序路径的授权。如不再使用，请先取消并断开虚拟网线，" +
                "在 G7 或 G6 撤销宿主规则。免 Guest 请先关机、退出 VMware，在原窗口恢复网卡，保持断线。",
                caption, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2)
                != DialogResult.Yes) return 1602;
            var info = new ProcessStartInfo {
                FileName = Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                Arguments = "/x " + ProductIdentity.Code + (quiet ? " /qn" : " /passive") + " /norestart",
                WorkingDirectory = Environment.SystemDirectory,
                UseShellExecute = false, CreateNoWindow = true
            };
            using (var process = Process.Start(info)) {
                // Let MSI remove this image. An automated caller must recheck
                // product state, rather than count a successful handoff as removal.
                if (String.Equals(Path.GetDirectoryName(Application.ExecutablePath), root, StringComparison.OrdinalIgnoreCase))
                    return quiet ? 997 : 0;  // ERROR_IO_PENDING for --quiet
                process.WaitForExit();
                int code = process.ExitCode;
                if (code == 0 && MsiQueryProductState(ProductIdentity.Code) == 5) code = 1603;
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
