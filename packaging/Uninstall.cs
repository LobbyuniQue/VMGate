using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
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

    // QueryFullProcessImageName needs fewer rights than Process.MainModule,
    // so an unelevated preview can also identify an elevated controller.
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern IntPtr OpenProcess(int access, bool inherit, int id);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder path, ref int size);
    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    internal static string Root {
        get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "VMGate"); }
    }

    internal static string BusyProgram(string root) {
        foreach (var name in new [] { "python", "pythonw", "VMGate", "mihomo", "vmgate-vmnet", "G7Switch" }) {
            foreach (var process in Process.GetProcessesByName(name)) {
                using (process) {
                    IntPtr handle = OpenProcess(0x1000, false, process.Id);
                    if (handle == IntPtr.Zero) continue;
                    try {
                        int size = 32768;
                        var path = new StringBuilder(size);
                        if (QueryFullProcessImageName(handle, 0, path, ref size) &&
                            IsInstalledProgram(root, path.ToString())) return name + ".exe";
                    } finally { CloseHandle(handle); }
                }
            }
        }
        return null;
    }

    [STAThread]
    internal static int Main(string[] args) {
        bool quiet = args.Length == 1 && args[0] == "--quiet";
        bool check = args.Length == 1 && args[0] == "--check";
        if (args.Length != 0 && !quiet && !check) return 87;
        string caption = DesktopText.Pick("VMGate 宿主程序卸载", "Uninstall VMGate");
        try {
            bool installed = MsiQueryProductState(ProductIdentity.Code) == 5;
            if (check) return installed ? 0 : 2;
            if (!installed) {
                if (!quiet) MessageBox.Show(DesktopText.Pick("未发现此版本的 VMGate 安装记录。其他版本和便携包不会被删除。", "This version of VMGate is not installed. Other versions and portable copies are unaffected."),
                    caption, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return 1605;
            }
            var root = Root;
            if (BusyProgram(root) != null) {
                if (!quiet) MessageBox.Show(DesktopText.Pick("网关或组件仍在运行。请先锁网，断开虚拟网线，退出 G6、G7 或免 Guest 主窗口后再卸载。关闭网页不会退出网关。", "VMGate is running. Lock it, disconnect the VM and exit the main window. Closing a browser tab alone does not stop the gateway."),
                    caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1618;
            }
            if (!quiet && MessageBox.Show(DesktopText.Pick("卸载 VMGate ", "Uninstall VMGate ") + ProductIdentity.Version + DesktopText.Pick(" 的宿主程序？\n\n", " from this computer?\n\n") +
                DesktopText.Pick("移除程序文件、开始菜单快捷方式和安装注册信息。\n", "Program files, Start menu shortcuts and installation records will be removed.\n") +
                DesktopText.Pick("保留档案、节点库、白名单、回执、防火墙规则和免 Guest 网卡配置。卸载后网关不再转发。\n\n", "Profiles, nodes, allowlist, receipts, firewall rules and guestless adapter settings will remain. The gateway will stop forwarding.\n\n") +
                DesktopText.Pick("防火墙规则会保留对原程序路径的授权。如不再使用，请先取消并断开虚拟网线，", "Firewall rules can still permit the original program path. To remove them, cancel and disconnect the VM first. ") +
                DesktopText.Pick("在 G7 或 G6 撤销宿主规则。免 Guest 请先关机、退出 VMware，在原窗口恢复网卡，保持断线。", "Revoke host rules in G6 or G7. For guestless mode, shut down the guest, quit VMware, restore its adapter and keep it disconnected."),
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
                if (!quiet && code != 0) MessageBox.Show(code == 3010 ? DesktopText.Pick("卸载完成，请择时重启以清理占用的文件。", "Uninstalled. Restart Windows when ready to remove files that were in use.") :
                    DesktopText.Pick("Windows 安装程序未能完成卸载，错误码 ", "Windows Installer returned error ") + code + DesktopText.Pick("。请从系统的已安装应用中重试。", ". Retry from Settings > Apps > Installed apps."),
                    caption, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return code;
            }
        } catch (Exception) {
            if (!quiet && !check) MessageBox.Show(DesktopText.Pick("无法启动 Windows 安装服务。请从系统的已安装应用中卸载 VMGate。", "Cannot start Windows Installer. Uninstall VMGate from Settings > Apps > Installed apps."),
                caption, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
