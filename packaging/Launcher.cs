using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Principal;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyProduct("VMGate")]
[assembly: System.Reflection.AssemblyTitle("VMGate")]
[assembly: System.Reflection.AssemblyFileVersion("1.4.1.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("1.4.1")]

class VMGateLauncher {
    static Button Choice(string title, string detail, int top, DialogResult result) {
        var button = new Button {
            Text = title + "\n" + detail, AccessibleName = title, AccessibleDescription = detail,
            TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(15, 0, 0, 0),
            Left = 24, Top = top, Width = 456, Height = 74, FlatStyle = FlatStyle.Flat,
            ForeColor = Color.FromArgb(12, 75, 64), BackColor = Color.White,
            DialogResult = result, Cursor = Cursors.Hand, UseMnemonic = false
        };
        button.FlatAppearance.BorderColor = Color.FromArgb(179, 209, 200);
        button.FlatAppearance.MouseOverBackColor = Color.FromArgb(224, 246, 237);
        return button;
    }

    internal static Form Selector() {
        var form = new Form { Text = "VMGate", ClientSize = new Size(504, 330),
            BackColor = Color.FromArgb(244, 248, 247), ForeColor = Color.FromArgb(21, 49, 46),
            StartPosition = FormStartPosition.CenterScreen, FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false, MinimizeBox = false, Font = new Font("Microsoft YaHei UI", 10F),
            AutoScaleDimensions = new SizeF(96F, 96F), AutoScaleMode = AutoScaleMode.Dpi };
        form.SuspendLayout();
        form.Controls.Add(new Label { Text = "打开哪个控制台？", AutoSize = true,
            Font = new Font(form.Font.FontFamily, 16F, FontStyle.Bold), Left = 20, Top = 19 });
        form.Controls.Add(new Label { Text = "按来宾已安装的版本选择。两套档案独立保留。", AutoSize = true,
            Left = 22, Top = 59 });
        form.Controls.Add(Choice("G6    经典代理", "沿用正式版档案，管理白名单和来宾系统代理。", 97, DialogResult.OK));
        form.Controls.Add(Choice("G7    双模式", "在透明网关与系统代理之间切换，适用于 VMware VMnet1。", 181, DialogResult.Yes));
        form.Controls.Add(new Label { Text = "切换控制台前，请先锁定并退出原网关。\n选择后需要管理员权限来核验宿主防火墙。",
            AutoSize = true, Left = 22, Top = 270, ForeColor = Color.FromArgb(65, 90, 87) });
        form.KeyPreview = true;
        form.KeyDown += delegate(object sender, KeyEventArgs e) {
            if (e.KeyCode == Keys.Escape) form.DialogResult = DialogResult.Cancel;
        };
        form.ResumeLayout();
        return form;
    }

    // Keep the exact executables used in firewall application filters. The G7
    // pairing, receipt and protected upstream settings belong to a separate root.
    internal static ProcessStartInfo Panel(string root, string local, bool g7) {
        string runtime = Path.Combine(root, "runtime", g7 ? "python.exe" : "pythonw.exe");
        string app = Path.Combine(root, "app", "app.py");
        if (!File.Exists(runtime) || !File.Exists(app) ||
            (g7 && (!File.Exists(Path.Combine(root, "app", "experimental", "g7_setup.py")) ||
                    !File.Exists(Path.Combine(root, "app", "experimental", "G7Switch.exe")))))
            throw new FileNotFoundException("程序文件不完整。请在安装程序中选择修复，或重新解压便携包。");
        string args = "-B \"" + app + "\"";
        if (g7) {
            if (String.IsNullOrEmpty(local) || !Path.IsPathRooted(local) || local.Contains("\""))
                throw new InvalidOperationException("无法确定当前账户的 G7 档案位置。");
            string profile = Path.Combine(local, "VMGate-Lab", "G7-Web-03");
            args = "-B -X utf8 -m app --g7 --state-dir \"" + profile + "\"";
        }
        return new ProcessStartInfo(runtime, args) {
            WorkingDirectory = root, UseShellExecute = false, CreateNoWindow = true
        };
    }

    internal static ProcessStartInfo Elevate(string executable, bool g7) {
        return new ProcessStartInfo(executable, g7 ? "--g7 --elevated" : "--classic --elevated") {
            WorkingDirectory = Path.GetDirectoryName(executable), UseShellExecute = true, Verb = "runas"
        };
    }

    [STAThread]
    static int Main(string[] args) {
        if (args.Length > 2 || (args.Length > 0 && args[0] != "--g7" && args[0] != "--classic") ||
            (args.Length == 2 && args[1] != "--elevated")) return 87;
        try {
            bool g7 = args.Length > 0 && args[0] == "--g7";
            if (args.Length == 0) {
                Application.EnableVisualStyles();
                using (var form = Selector()) {
                    DialogResult choice = form.ShowDialog();
                    if (choice != DialogResult.OK && choice != DialogResult.Yes) return 0;
                    g7 = choice == DialogResult.Yes;
                }
            }
            // The chooser and cancellation require no elevation. Never forward
            // a profile, URL or arbitrary arguments across the UAC boundary.
            using (var identity = WindowsIdentity.GetCurrent()) {
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) {
                    if (args.Length == 2) return 740;
                    using (var child = Process.Start(Elevate(Application.ExecutablePath, g7))) {
                        child.WaitForExit();
                        return child.ExitCode;
                    }
                }
            }
            var info = Panel(AppDomain.CurrentDomain.BaseDirectory,
                             Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), g7);
            using (Process process = Process.Start(info)) {
                if (process.WaitForExit(g7 ? 3500 : 1300) && process.ExitCode != 0)
                    throw new InvalidOperationException(g7 ?
                        "无法启动 G7。请检查程序文件及当前账户的 G7 专用档案，保留原配对资料。" :
                        "经典控制台启动失败，请检查程序文件和当前账户的档案权限。");
            }
            return 0;
        } catch (Exception e) {
            if (e is Win32Exception && ((Win32Exception)e).NativeErrorCode == 1223) return 1223;
            MessageBox.Show(e.Message, "VMGate", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
