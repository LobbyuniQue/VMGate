using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Security.Principal;
using System.Windows.Forms;

[assembly: System.Reflection.AssemblyProduct("VMGate")]
[assembly: System.Reflection.AssemblyTitle("VMGate")]
[assembly: System.Reflection.AssemblyFileVersion("1.5.0.8")]
[assembly: System.Reflection.AssemblyInformationalVersion("1.5-rc.8")]

class VMGateLauncher {
    // A single native button per route keeps click, Enter, Space and screen-reader
    // behavior identical across the entire row, including both lines of text.
    sealed class ModeChoice : Button {
        readonly DesktopLayout ui;
        readonly string mode, title, detail;
        internal ModeChoice(DesktopLayout layout,string code,string name,string description,DialogResult result) {
            ui=layout;
            mode=code; title=name; detail=description;
            AccessibleName=code+"  "+name;
            AccessibleDescription=detail;
            Text=AccessibleName+"\n"+detail;
            UseMnemonic=false;
            Cursor=Cursors.Hand;
            FlatStyle=FlatStyle.Flat;
            DialogResult=result;
        }
        protected override void OnPaint(PaintEventArgs e) {
            bool hovering=ClientRectangle.Contains(PointToClient(Cursor.Position));
            Color fill=hovering || Focused ? DesktopLayout.Tint : DesktopLayout.Paper;
            e.Graphics.Clear(fill);
            ControlPaint.DrawBorder(e.Graphics,ClientRectangle,Focused?DesktopLayout.Accent:DesktopLayout.Line,
                ButtonBorderStyle.Solid);
            int x=ui.Px(120);
            var align=TextFormatFlags.VerticalCenter|TextFormatFlags.NoPrefix|TextFormatFlags.SingleLine;
            using(var key=ui.Face(18,true))
            using(var heading=ui.Face(16,true))
            using(var info=ui.Face(14)) {
                TextRenderer.DrawText(e.Graphics,mode,key,new Rectangle(0,0,x,Height),
                    DesktopLayout.Accent,align|TextFormatFlags.HorizontalCenter);
                TextRenderer.DrawText(e.Graphics,title,heading,new Rectangle(x,ui.Px(10),Width-x-ui.Px(40),ui.Px(26)),
                    DesktopLayout.Ink,align);
                TextRenderer.DrawText(e.Graphics,detail,info,new Rectangle(x,ui.Px(36),Width-x-ui.Px(40),ui.Px(24)),
                    DesktopLayout.Muted,align);
            }
            int tip=Width-ui.Px(22), y=Height/2, d=ui.Px(5);
            using(var pen=new Pen(DesktopLayout.Accent,ui.Px(2))) {
                e.Graphics.SmoothingMode=System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                e.Graphics.DrawLines(pen,new Point[]{new Point(tip-d,y-d),new Point(tip,y),new Point(tip-d,y+d)});
            }
            if(Focused) ControlPaint.DrawFocusRectangle(e.Graphics,
                Rectangle.Inflate(ClientRectangle,-ui.Px(4),-ui.Px(4)),DesktopLayout.Ink,fill);
        }
    }

    internal static Form Selector() { return Selector(DesktopLayout.Current()); }
    internal static Form Selector(DesktopLayout ui) {
        var form=new Form();
        ui.Window(form,"VMGate  ·  v"+Application.ProductVersion,632,404);
        ui.Brand(form,20);
        ui.Txt(form,DesktopText.Pick("选择控制台", "Choose a mode"),166,18,260,36,18,DesktopLayout.Ink,true);
        ui.Txt(form,"v"+Application.ProductVersion,434,20,174,32,14,DesktopLayout.Muted)
            .TextAlign=ContentAlignment.MiddleRight;
        ui.Txt(form,DesktopText.Pick("已有部署请沿用原模式。切换前先锁网并退出原网关。", "Use the original mode for existing guests. Lock and exit before switching."),24,60,584,26,15,DesktopLayout.Muted);
        ui.Place(form,new ModeChoice(ui,"G6",DesktopText.Pick("经典代理", "Classic proxy"),DesktopText.Pick("管理来宾系统代理、应用和域名白名单。", "Manage guest proxy settings, apps and the allowlist."),DialogResult.OK),24,98,584,70);
        ui.Place(form,new ModeChoice(ui,"G7",DesktopText.Pick("双模式", "Dual mode"),DesktopText.Pick("在 VMware VMnet1 上切换透明网关与系统代理。", "Use transparent or system proxy mode on VMnet1."),DialogResult.Yes),24,178,584,70);
        ui.Place(form,new ModeChoice(ui,DesktopText.Pick("免 Guest", "No Guest"),DesktopText.Pick("单网卡网页网关", "Web gateway"),DesktopText.Pick("来宾无需安装。仅转发网页，其他网卡不受保护。", "Web only. Other adapters are not protected."),DialogResult.Retry),24,258,584,70);
        ui.Txt(form,DesktopText.Pick("选择入口不会迁移配置。G6 与 G7 需要管理员权限核验防火墙。", "Selection keeps existing profiles. G6 and G7 need admin rights to check the firewall."),24,344,584,34,14,DesktopLayout.Muted);
        form.KeyPreview=true;
        form.KeyDown+=delegate(object sender,KeyEventArgs e) {
            if(e.KeyCode==Keys.Escape) {form.DialogResult=DialogResult.Cancel;e.Handled=true;}
        };
        form.ResumeLayout();
        return form;
    }

    // Both installation flavors have the same executable. Reject mixed trees
    // before UAC or worker launch. Unmarked development builds retain discovery.
    internal static bool HasKernel(string root) {
        var app=Path.Combine(root,"app");
        string lite=Path.Combine(app,"VMGate-Lite.txt"), full=Path.Combine(app,"VMGate-Full.txt");
        string kernel=Path.Combine(app,"components","mihomo.exe");
        bool isLite=File.Exists(lite), isFull=File.Exists(full);
        string invalid=DesktopText.Pick("安装文件不完整或混用了 Lite 与完整版。请修复安装，或把所需版本重新解压到空目录。", "Missing or mixed edition files. Repair VMGate or extract a single edition into a new folder.");
        if(Directory.Exists(lite) || Directory.Exists(full)) throw new InvalidDataException(invalid);
        if(!isLite && !isFull) {
            if(File.Exists(Path.Combine(root,"runtime","python314._pth"))) throw new InvalidDataException(invalid);
            return File.Exists(kernel);
        }
        string marker=isLite?lite:full, expected=isLite?"VMGate Lite\n":"VMGate Full\n";
        if((isFull && isLite) || (File.GetAttributes(marker)&FileAttributes.ReparsePoint)!=0 ||
           new FileInfo(marker).Length!=expected.Length || File.ReadAllText(marker)!=expected)
            throw new InvalidDataException(invalid);
        if(isLite) {
            if(Directory.Exists(Path.Combine(app,"components")) || Directory.Exists(Path.Combine(app,"yaml")) ||
               File.Exists(Path.Combine(app,"node_panel.py")) || File.Exists(Path.Combine(app,"ui","nodes.html")))
                throw new InvalidDataException(invalid);
        } else {
            foreach(string name in new[]{"components/mihomo.exe","components/LICENSE-mihomo.txt",
                     "yaml/__init__.py","yaml/LICENSE","node_panel.py","ui/nodes.html"})
                if(!File.Exists(Path.Combine(app,name))) throw new InvalidDataException(invalid);
        }
        return isFull;
    }

    // Keep the exact executables used in firewall application filters. The G7
    // pairing, receipt and protected upstream settings belong to a separate root.
    internal static ProcessStartInfo Panel(string root, string local, bool g7) {
        string runtime = Path.Combine(root, "runtime", g7 ? "python.exe" : "pythonw.exe");
        string app = Path.Combine(root, "app", "app.py");
        if (!File.Exists(runtime) || !File.Exists(app) ||
            (g7 && (!File.Exists(Path.Combine(root, "app", "experimental", "g7_setup.py")) ||
                    !File.Exists(Path.Combine(root, "app", "experimental", "G7Switch.exe")))))
            throw new FileNotFoundException(DesktopText.Pick("程序文件不完整。请在安装程序中选择修复，或重新解压便携包。", "Program files are missing. Repair VMGate or extract the portable package again."));
        string args = "-B \"" + app + "\"";
        if (g7) {
            if (String.IsNullOrEmpty(local) || !Path.IsPathRooted(local) || local.Contains("\""))
                throw new InvalidOperationException(DesktopText.Pick("无法确定当前账户的 G7 档案位置。", "Cannot locate the G7 profile for this account."));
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

    internal static bool ValidArguments(string[] args) {
        if (args.Length == 0) return true;
        if (args[0] == "--agentless") return args.Length == 1;
        return (args[0] == "--g7" || args[0] == "--classic") &&
               (args.Length == 1 || (args.Length == 2 && args[1] == "--elevated"));
    }

    [STAThread]
    static int Main(string[] args) {
        if (!ValidArguments(args)) return 87;
        try {
            HasKernel(AppDomain.CurrentDomain.BaseDirectory);
            bool g7 = args.Length > 0 && args[0] == "--g7";
            bool agentless = args.Length > 0 && args[0] == "--agentless";
            if (args.Length == 0) {
                Application.EnableVisualStyles();
                using (var form = Selector()) {
                    DialogResult choice = form.ShowDialog();
                    agentless = choice == DialogResult.Retry;
                    if (!agentless && choice != DialogResult.OK && choice != DialogResult.Yes) return 0;
                    g7 = choice == DialogResult.Yes;
                }
            }
            // No firewall mutations, elevation, auto-deployment or listener on selection.
            if (agentless) {
                if (args.Length != 0) Application.EnableVisualStyles();
                using (var window = new Agentless()) Application.Run(window);
                return 0;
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
                        DesktopText.Pick("无法启动 G7。请检查程序文件及当前账户的 G7 专用档案，保留原配对资料。", "Cannot open G7. Check the program files and the G7 profile. Keep your original pairing data.") :
                        DesktopText.Pick("经典控制台启动失败，请检查程序文件和当前账户的档案权限。", "Cannot open G6. Check the program files and access to the current profile."));
            }
            return 0;
        } catch (Exception e) {
            if (e is Win32Exception && ((Win32Exception)e).NativeErrorCode == 1223) return 1223;
            MessageBox.Show(e.Message, "VMGate", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
