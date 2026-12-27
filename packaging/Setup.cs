using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

// The unelevated wizard chooses an action, never a file, directory or command.
// The elevated process discovers the installed product again before committing.
internal static class VMGateSetup {
    internal enum ActionKind { Install, Upgrade, Repair, Remove, Blocked }
    internal sealed class Plan {
        internal ActionKind Kind;
        internal string Existing, Reason;
        internal int Error;
        internal Plan(ActionKind kind, string existing, string reason = "", int error = 0) {
            Kind = kind; Existing = existing; Reason = reason; Error = error;
        }
    }

    [DllImport("msi.dll", CharSet=CharSet.Unicode)]
    static extern int MsiEnumRelatedProducts(string family, int reserved, int index, StringBuilder product);
    [DllImport("msi.dll", CharSet=CharSet.Unicode)]
    static extern int MsiGetProductInfo(string product, string property, StringBuilder value, ref int size);
    [DllImport("msi.dll", CharSet=CharSet.Unicode)]
    static extern int MsiQueryProductState(string product);

    internal static Plan Decide(string code, string existing, bool occupied, string busy) {
        if (busy != null)
            return new Plan(ActionKind.Blocked, existing, busy + DesktopText.Pick(" 正在使用安装目录。请锁网、断开虚拟网线，退出网关主窗口后重新检查。", " is in use. Lock VMGate, disconnect the VM network adapter and exit the gateway before checking again."), 1618);
        if (code == null)
            return occupied ? new Plan(ActionKind.Blocked, "", DesktopText.Pick("安装目录已有文件。请将原副本移至其他位置，保留档案后重新检查。", "This folder already contains files. Back up your profiles and move the existing copy before trying again."), 1638)
                            : new Plan(ActionKind.Install, "");
        Version found;
        if (!Version.TryParse(existing, out found))
            return new Plan(ActionKind.Blocked, "", DesktopText.Pick("无法读取已安装版本。请在 Windows「已安装的应用」中检查 VMGate。", "Cannot read the installed version. Check VMGate in Windows Settings > Apps > Installed apps."), 1610);
        int order = found.CompareTo(new Version(ProductIdentity.Version));
        if (order < 0) return new Plan(ActionKind.Upgrade, existing);
        if (order == 0 && String.Equals(code, ProductIdentity.Code, StringComparison.OrdinalIgnoreCase))
            return new Plan(ActionKind.Repair, existing);
        return new Plan(ActionKind.Blocked, existing, DesktopText.Pick("已安装更新或不兼容的版本。回退前请先锁网、断开虚拟网线并卸载已安装版本。", "A newer or incompatible version is installed. Lock the gateway, disconnect the VM and uninstall that version before rolling back."), 1638);
    }

    internal static Plan Inspect() {
        var root = Uninstall.Root;
        var conflict = new Plan(ActionKind.Blocked, "", DesktopText.Pick("安装登记异常或目录被重定向。请先在 Windows「已安装的应用」里检查 VMGate。", "The installed product or folder cannot be verified. Check VMGate in Windows Settings > Apps > Installed apps."), 1610);
        if (File.Exists(root) || (Directory.Exists(root) && (File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0))
            return conflict;
        var code = new StringBuilder(39);
        int status = MsiEnumRelatedProducts(ProductIdentity.Family, 0, 0, code);
        if (status == 259 && MsiQueryProductState(ProductIdentity.Code) != 5)
            return Decide(null, "", Directory.Exists(root) && Directory.GetFileSystemEntries(root).Length > 0, null);
        if (status != 0 || MsiQueryProductState(code.ToString()) != 5 ||
            MsiEnumRelatedProducts(ProductIdentity.Family, 0, 1, new StringBuilder(39)) != 259) return conflict;
        int size = 64;
        var version = new StringBuilder(size);
        if (MsiGetProductInfo(code.ToString(), "VersionString", version, ref size) != 0) return conflict;
        return Decide(code.ToString(), version.ToString(), false, Uninstall.BusyProgram(root));
    }

    static Stream Resource(string name) {
        var data = Assembly.GetExecutingAssembly().GetManifestResourceStream(name);
        if (data == null) throw new InvalidDataException();
        return data;
    }
    static string Hash(Stream data) {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
    }
    static bool ValidResources() {
        using (var msi = Resource("VMGate.Package"))
        using (var files = Resource("VMGate.Files"))
            return msi.Length == Payload.Size && Hash(msi) == Payload.Hash && Hash(files) == Payload.Files;
    }

    internal static bool CheckFiles(string root, Stream list, int expected) {
        int count = 0;
        string baseDir = Path.GetFullPath(root) + Path.DirectorySeparatorChar;
        using (var reader = new StreamReader(list, Encoding.UTF8)) {
            string line;
            while ((line = reader.ReadLine()) != null) {
                if (line.Length < 67 || line.Substring(64, 2) != "  ") return false;
                var file = Path.GetFullPath(Path.Combine(baseDir, line.Substring(66)));
                if (!file.StartsWith(baseDir, StringComparison.OrdinalIgnoreCase) || !File.Exists(file)) return false;
                for (string item = file; item.Length >= baseDir.Length - 1; item = Path.GetDirectoryName(item))
                    if ((File.GetAttributes(item) & FileAttributes.ReparsePoint) != 0) return false;
                using (var data = File.OpenRead(file))
                    if (Hash(data) != line.Substring(0, 64)) return false;
                count++;
            }
        }
        return count == expected;
    }
    static int CheckInstalled() {
        if (MsiQueryProductState(ProductIdentity.Code) != 5) return 1605;
        using (var files = Resource("VMGate.Files"))
            return CheckFiles(Uninstall.Root, files, Payload.Count) ? 0 : 1392;
    }

    static int Install(bool repair, bool quiet) {
        // Use a fresh machine-owned directory. Keep the verified file open
        // read-only until Windows Installer has finished with the cabinet.
        string dir = Path.Combine(Path.GetDirectoryName(Uninstall.Root), "VMGate-Setup-" + Guid.NewGuid().ToString("N"));
        string package = Path.Combine(dir, "VMGate-Payload-x64.msi");
        Directory.CreateDirectory(dir);
        bool created = false;
        try {
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0) return 5;
            using (var output = new FileStream(package, FileMode.CreateNew, FileAccess.Write, FileShare.None)) {
                created = true;
                using (var input = Resource("VMGate.Package")) input.CopyTo(output);
            }
            using (var held = File.OpenRead(package)) {
                if (held.Length != Payload.Size || Hash(held) != Payload.Hash) return 1620;
                var command = new ProcessStartInfo {
                    FileName = Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                    WorkingDirectory = Environment.SystemDirectory, UseShellExecute = false,
                    Arguments = "/i \"" + package + "\"" + (repair ? " REINSTALL=ALL REINSTALLMODE=vamus" : "") +
                                (quiet ? " /qn" : " /qb") + " /norestart"
                };
                using (var child = Process.Start(command)) {
                    child.WaitForExit();
                    if (child.ExitCode != 0) return child.ExitCode;
                }
            }
            return CheckInstalled();
        } finally {
            if (created) File.Delete(package);
            Directory.Delete(dir, false);
        }
    }

    internal static int Apply(ActionKind intent, bool quiet) {
        using (var identity = WindowsIdentity.GetCurrent()) {
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 740;
        }
        bool owner;
        using (var gate = new Mutex(true, @"Local\VMGate.Setup." + ProductIdentity.Family, out owner)) {
            if (!owner) return 1618;
            try {
                if (!ValidResources()) return 1620;
                var current = Inspect();
                if (current.Error != 0) return current.Error;
                if (intent == ActionKind.Remove && current.Kind == ActionKind.Repair)
                    return Uninstall.Main(quiet ? new [] { "--quiet" } : new string[0]);
                if (intent != current.Kind) return 1638;
                return Install(intent == ActionKind.Repair, quiet);
            } finally { gate.ReleaseMutex(); }
        }
    }

    static int Elevate(ActionKind intent) {
        try {
            if (!ValidResources()) return 1620;
            using (var worker = Process.Start(new ProcessStartInfo {
                FileName = Application.ExecutablePath, Arguments = "--apply-" + intent.ToString(),
                WorkingDirectory = Environment.SystemDirectory, Verb = "runas", UseShellExecute = true
            })) {
                worker.WaitForExit();
                return worker.ExitCode;
            }
        } catch (Win32Exception ex) {
            return ex.NativeErrorCode == 1223 ? 1602 : ex.NativeErrorCode;
        }
    }

    internal static string Explain(int result) {
        switch (result) {
            case 1602: return DesktopText.Pick("操作已取消。准备好后可以重试。", "Canceled. You can try again when ready.");
            case 1605: return DesktopText.Pick("没有找到本版本的安装记录。请重新检查。", "Installation record not found for this version. Check again.");
            case 1618: return DesktopText.Pick("网关或其他安装程序仍在运行。请锁网并退出网关，等待其他安装操作结束。", "VMGate or another installer is busy. Lock and exit VMGate and wait for any other installation to finish.");
            case 1620: return DesktopText.Pick("安装包校验失败。请从项目发布页重新下载，并核对 SHA-256。", "Package verification failed. Download it again from the project release page and check the SHA-256 hash.");
            case 1638: return DesktopText.Pick("电脑上的 VMGate 版本已变化。请重新检查，再选择操作。", "The installation has changed. Check again before continuing.");
            case 1392: return DesktopText.Pick("已安装文件与清单不一致。请先修复，核对通过前不要接通虚拟网线。", "Some files are missing or changed. Repair the installation before reconnecting the VM.");
            case 112: return DesktopText.Pick("系统盘空间不足。请腾出空间后重试。", "Free up space on the system drive and try again.");
            case 740: case 5: return DesktopText.Pick("Windows 未授予安装权限。请由管理员确认后再试。", "Administrator approval is required. Confirm the Windows prompt to continue.");
            case 3010: return DesktopText.Pick("请自行重启 Windows 以更新占用的文件。重启后请再次检查安装。", "Restart Windows when ready to update files in use. Check the installation again after restarting.");
            default: return DesktopText.Pick("未能完成操作，Windows 返回 ", "Windows returned error ") + result + DesktopText.Pick("。请检查安装记录和可用磁盘空间。", ". Check the installation and free disk space.");
        }
    }

    [STAThread]
    static int Main(string[] args) {
        try {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (args.Length > 1) return 87;
            if (args.Length == 1) {
                if (args[0] == "--verify") return ValidResources() ? 0 : 1620;
                if (args[0] == "--check") return ValidResources() ? CheckInstalled() : 1620;
                if (args[0] == "--quiet") return Apply(Inspect().Kind, true);
                foreach (ActionKind action in new [] { ActionKind.Install, ActionKind.Upgrade, ActionKind.Repair, ActionKind.Remove })
                    if (args[0] == "--apply-" + action) return Apply(action, false);
                return 87;
            }
            using (var window = new Wizard(DesktopLayout.Current(), Inspect, Elevate)) {
                Application.Run(window);
                return window.Result;
            }
        } catch (Exception) {
            if (args.Length == 0)
                MessageBox.Show(DesktopText.Pick("无法读取安装包或 Windows 安装信息。请核对文件后重试。", "Cannot read the package or Windows Installer information. Verify the file and try again."), DesktopText.Pick("VMGate 安装", "VMGate Setup"),
                                MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1603;
        }
    }

    internal sealed class Wizard : Form {
        readonly Func<Plan> read;
        readonly Func<ActionKind, int> run;
        readonly Label title, summary, path, guidance;
        readonly Panel note;
        readonly ProgressBar progress;
        internal readonly Button submit, remove, cancel;
        internal int Result = 1602;
        Plan plan;
        bool waiting, done;
        internal Wizard(DesktopLayout ui, Func<Plan> scan, Func<ActionKind, int> execute) {
            read = scan; run = execute;
            ui.Window(this, DesktopText.Pick("VMGate 安装与维护", "VMGate Setup and Maintenance"), 570, 386);
            ui.Brand(this, 20);
            var version = ui.Txt(this, DesktopText.Pick("完整安装版    ", "Full edition    ") + ProductIdentity.Version + "    /    x64",
                                 236, 20, 310, 32, 14, DesktopLayout.Muted);
            version.TextAlign = ContentAlignment.MiddleRight;
            title = ui.Txt(this, "", 24, 70, 520, 42, 25, DesktopLayout.Ink, true);
            summary = ui.Txt(this, "", 24, 115, 520, 48, 15, DesktopLayout.Muted);
            path = ui.Txt(this, Uninstall.Root, 24, 169, 520, 32, 15, DesktopLayout.Ink, true);
            path.AccessibleName = DesktopText.Pick("安装位置 ", "Install location ") + Uninstall.Root;
            note = ui.Place(this, new Panel(), 24, 214, 522, 86);
            guidance = ui.Txt(note, "", 16, 6, 490, 74, 14, DesktopLayout.Ink);
            progress = ui.Place(this, new ProgressBar { Visible=false, Style=ProgressBarStyle.Marquee,
                                AccessibleName=DesktopText.Pick("正在处理", "Working") }, 24, 308, 522, 4);
            submit = ui.Btn(this, "", 392, 326, 154, 40, Submit);
            DesktopLayout.Emphasis(submit, DesktopLayout.Accent);
            cancel = ui.Btn(this, DesktopText.Pick("取消", "Cancel"), 278, 326, 102, 40, Close);
            remove = ui.Btn(this, DesktopText.Pick("卸载此版本", "Uninstall"), 24, 326, 126, 40, delegate { Begin(ActionKind.Remove); });
            remove.ForeColor = DesktopLayout.Danger;
            AcceptButton = submit;
            CancelButton = cancel;
            FormClosing += delegate(object sender, FormClosingEventArgs args) { if (waiting) args.Cancel = true; };
            RefreshPlan();
            ResumeLayout(true);
        }

        void RefreshPlan() {
            try { plan = read(); }
            catch (Exception) { plan = new Plan(ActionKind.Blocked, "", DesktopText.Pick("暂时无法读取 Windows 安装信息。请确认系统安装服务可用后重试。", "Cannot read the installation status. Check the Windows Installer service and try again."), 1610); }
            bool repair = plan.Kind == ActionKind.Repair;
            bool fresh = plan.Kind == ActionKind.Install;
            bool blocked = plan.Kind == ActionKind.Blocked;
            remove.Visible = repair;
            title.Text = blocked ? DesktopText.Pick("暂时无法继续", "Action required") : fresh ? DesktopText.Pick("安装虚拟机网关", "Install VMGate") : repair ? DesktopText.Pick("维护当前安装", "Manage VMGate") : DesktopText.Pick("升级虚拟机网关", "Upgrade VMGate");
            submit.Text = blocked ? DesktopText.Pick("重新检查", "Check again") : fresh ? DesktopText.Pick("安装 VMGate", "Install") : repair ? DesktopText.Pick("修复安装", "Repair") : DesktopText.Pick("升级 VMGate", "Upgrade");
            summary.Text = fresh ? DesktopText.Pick("包含 G6 经典代理、G7 双模式、免 Guest 和独立 Mihomo 内核。", "Includes G6 classic proxy, G7 dual mode, guestless mode and the standalone Mihomo engine.") :
                           blocked ? DesktopText.Pick("请按下方提示处理，再重新检查。不会自动关闭正在运行的程序。", "Resolve the issue below, then check again. Setup will not close running applications.") :
                           repair ? DesktopText.Pick("已安装 ", "Installed version ") + plan.Existing + DesktopText.Pick("。修复会重新安装程序文件，保留现有配置。", ". Repair reinstalls program files and keeps your settings.") :
                           DesktopText.Pick("从 ", "From ") + plan.Existing + DesktopText.Pick(" 升级至 ", " to ") + ProductIdentity.Version + DesktopText.Pick("。保留档案、节点、白名单和回执。", ". Your profiles, nodes, allowlist and receipts will be kept.");
            note.BackColor = blocked ? DesktopLayout.Alert : DesktopLayout.Tint;
            guidance.Text = blocked ? plan.Reason : fresh ?
                DesktopText.Pick("确认后将申请管理员权限，添加开始菜单入口。安装不会自动启动网关、接通虚拟网线或更改系统代理。", "Windows will request administrator access and add Start menu shortcuts. Setup does not start the gateway, connect the VM or change your system proxy.") :
                DesktopText.Pick("请先锁网、断开虚拟网线并退出网关。现有网络保护会保留，操作完成后用原账户重新检查链路。", "Lock the gateway, disconnect the VM and quit VMGate. Existing protections will remain. Check the connection again with the original account.");
        }
        void Submit() {
            if (waiting) return;
            if (done) { Close(); return; }
            if (plan.Kind == ActionKind.Blocked) { RefreshPlan(); return; }
            Begin(plan.Kind);
        }
        void Begin(ActionKind action) {
            if (waiting || done) return;
            waiting = true;
            submit.Enabled = cancel.Enabled = remove.Enabled = false;
            progress.Visible = true;
            title.Text = DesktopText.Pick("正在处理，请稍候", "Working…");
            summary.Text = DesktopText.Pick("请确认 Windows 权限提示。如需取消，请在系统对话框中操作。", "Check the Windows prompt. To cancel, use the system dialog.");
            note.BackColor = DesktopLayout.Tint;
            guidance.Text = DesktopText.Pick("安装期间请保持虚拟网线断开，不要启动网关。本向导不会自动重启电脑。", "Leave the VM disconnected and keep VMGate closed. Setup will not restart the computer.");
            ThreadPool.QueueUserWorkItem(delegate {
                int result;
                try { result = run(action); } catch (Exception) { result = 1603; }
                BeginInvoke((MethodInvoker)delegate { Finish(action, result); });
            });
        }
        void Finish(ActionKind action, int code) {
            Result = code;
            waiting = false;
            submit.Enabled = cancel.Enabled = remove.Enabled = true;
            progress.Visible = false;
            if (code == 0 || code == 3010) {
                done = true;
                cancel.Visible = remove.Visible = false;
                bool removed = action == ActionKind.Remove;
                title.Text = code == 3010 ? DesktopText.Pick("还需重启 Windows", "Restart Windows when ready") : removed ? DesktopText.Pick("宿主程序已卸载", "VMGate has been uninstalled") :
                             action == ActionKind.Repair ? DesktopText.Pick("已修复并核对文件", "Files repaired and verified") : DesktopText.Pick("安装完成，文件已核对", "VMGate installed and verified");
                summary.Text = removed ? DesktopText.Pick("已保留档案、白名单、回执和网络保护。", "Profiles, allowlist, receipts and network protections were kept.") :
                               DesktopText.Pick("从开始菜单打开 VMGate。使用原有来宾时请继续选择原来的模式。", "Open VMGate from the Start menu. For existing guests, keep the same mode.");
                path.Visible = !removed;
                guidance.Text = code == 3010 ? Explain(code) : removed ?
                    DesktopText.Pick("来宾和网卡设置没有改动。请保持虚拟网线断开，直到重新配置网关。", "The guest and adapter settings were left unchanged. Leave the VM disconnected until the gateway is configured again.") :
                    DesktopText.Pick("先确认地区封锁与断线保护，完成链路验证后再接通虚拟网线。", "Check region filtering and the kill switch. Connect the VM only after the upstream connection passes verification.");
                submit.Text = DesktopText.Pick("完成", "Finish");
                CancelButton = submit;
            } else {
                RefreshPlan();
                note.BackColor = DesktopLayout.Alert;
                guidance.Text = Explain(code);
            }
            submit.Focus();
        }
    }
}
