// The Workstation panel uses only anonymous pipes to a single disposable worker.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

internal sealed class Lifetime : IDisposable {
    [StructLayout(LayoutKind.Sequential)]
    struct Basic {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr Min, Max;
        public uint Count;
        public UIntPtr Affinity;
        public uint Priority, Schedule;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Extended {
        public Basic Basic;
        public ulong ReadCount, WriteCount, OtherCount, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessLimit, JobLimit, ProcessPeak, JobPeak;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr CreateJobObject(IntPtr acl, string name);
    [DllImport("kernel32.dll")]
    static extern bool SetInformationJobObject(IntPtr job, int kind, ref Extended data, uint length);
    [DllImport("kernel32.dll")]
    static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    IntPtr handle;
    public Lifetime() {
        var info = new Extended();
        info.Basic.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        handle = CreateJobObject(IntPtr.Zero, null);
        if (handle == IntPtr.Zero || !SetInformationJobObject(handle, 9, ref info,
            (uint)Marshal.SizeOf(typeof(Extended)))) {
            Dispose();
            throw new InvalidOperationException();
        }
    }
    public void Add(Process p) {
        if (!AssignProcessToJobObject(handle, p.Handle)) throw new InvalidOperationException();
    }
    public void Dispose() {
        if (handle != IntPtr.Zero) {
            CloseHandle(handle);
            handle = IntPtr.Zero;
        }
    }
}

// Manual sizing keeps runtime-built controls in the same DPI coordinate system.
// Tests also use smaller work areas without changing Windows display settings.
internal sealed class DesktopLayout {
    static readonly bool contrast = SystemInformation.HighContrast;
    internal static readonly Color Ink = contrast ? SystemColors.WindowText : Color.FromArgb(22,39,67),
        Muted = contrast ? SystemColors.WindowText : Color.FromArgb(74,93,120),
        Accent = contrast ? SystemColors.Highlight : Color.FromArgb(26,81,196),
        Paper = SystemColors.Window,
        Highlight = contrast ? SystemColors.HighlightText : Color.White,
        Tint = contrast ? Paper : Color.FromArgb(237,243,255),
        Line = contrast ? Ink : Color.FromArgb(211,221,236),
        Danger = contrast ? SystemColors.Highlight : Color.FromArgb(172,44,48),
        Warning = contrast ? Ink : Color.FromArgb(142,65,10),
        Alert = contrast ? Paper : Color.FromArgb(255,244,235);
    internal readonly float Scale;
    internal readonly Size Area;

    public static DesktopLayout Current() {
        using(var g=Graphics.FromHwnd(IntPtr.Zero))
            return new DesktopLayout(g.DpiX/96f, Screen.FromPoint(Cursor.Position).WorkingArea.Size);
    }
    internal DesktopLayout(float scale, Size area) { Scale=scale; Area=area; }
    internal int Px(int units) { return (int)Math.Round(units*Scale); }
    internal Font Face(int size,bool bold=false) {
        return new Font("Microsoft YaHei UI",Px(size),bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel);
    }
    internal void Window(Form f,string caption,int width,int height,bool child=false) {
        f.SuspendLayout();
        f.AutoScaleMode=AutoScaleMode.None;
        f.StartPosition=child?FormStartPosition.CenterParent:FormStartPosition.CenterScreen;
        f.Text=caption;
        f.Font=Face(15);
        f.ForeColor=Ink;
        f.BackColor=Paper;
        f.FormBorderStyle=child?FormBorderStyle.FixedDialog:FormBorderStyle.FixedSingle;
        f.MaximizeBox=false;
        f.MinimizeBox=f.ShowInTaskbar=!child;
        f.AutoScroll=true;
        f.ClientSize=new Size(Math.Min(Px(width),Area.Width-Px(32)),Math.Min(Px(height),Area.Height-Px(44)));
    }
    internal T Place<T>(Control parent,T item,int x,int y,int width,int height) where T:Control {
        item.SetBounds(Px(x),Px(y),Px(x+width)-Px(x),Px(y+height)-Px(y));
        parent.Controls.Add(item);
        return item;
    }
    internal Label Txt(Control parent,string value,int x,int y,int width,int height,int size,Color color,bool bold=false) {
        return Place(parent,new Label {Text=value, UseMnemonic=false, ForeColor=color, AutoEllipsis=true,
            TextAlign=ContentAlignment.MiddleLeft, BackColor=Color.Transparent, Font=Face(size,bold)},x,y,width,height);
    }
    internal void Brand(Form f,int y) {
        f.Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        var logo=Place(f,new Panel {AccessibleName="VMGate"},24,y,32,32);
        logo.Paint+=delegate(object sender,PaintEventArgs e) {
            e.Graphics.DrawIcon(f.Icon,logo.ClientRectangle);
        };
        Txt(f,"VMGate",66,y-2,100,36,21,DesktopLayout.Ink,true);
    }
    internal Button Btn(Control parent,string label,int x,int y,int width,int height,Action run) {
        var b=new Button { Text=label, BackColor=Paper, ForeColor=Accent, Cursor=Cursors.Hand,
            FlatStyle=FlatStyle.Flat, UseVisualStyleBackColor=false, UseMnemonic=false };
        b.FlatAppearance.BorderColor=Line;
        b.FlatAppearance.MouseOverBackColor=Tint;
        b.Click+=delegate {run();};
        return Place(parent,b,x,y,width,height);
    }
    internal static void Emphasis(Button b,Color color) {
        b.FlatAppearance.BorderSize=0;
        b.FlatAppearance.MouseOverBackColor=ControlPaint.Dark(color,.12F);
        b.FlatAppearance.MouseDownBackColor=ControlPaint.Dark(color,.25F);
        b.BackColor=color;
        b.ForeColor=Highlight;
    }
    internal TextBox Readout(Control parent,TextBox box,string name,int x,int y,int width) {
        box.AccessibleName=name;
        box.ReadOnly=true;
        box.BackColor=Paper;
        box.ForeColor=Ink;
        box.BorderStyle=BorderStyle.FixedSingle;
        box.ShortcutsEnabled=true;
        box.GotFocus+=delegate {box.SelectAll();};
        return Place(parent,box,x,y,width,30);
    }
}

public sealed partial class Agentless : Form {
    static readonly string Version = "v" + Application.ProductVersion;
    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int processId);
    readonly DesktopLayout ui;
    readonly TextBox vmx=new TextBox(), profile=new TextBox(), port=new TextBox {MaxLength=5};
    readonly ComboBox network=new ComboBox(), mode=new ComboBox();
    readonly CheckBox autoConnect=new CheckBox { Text="验证后自动接线", Checked=true,
        AccessibleName="验证后自动接线", AccessibleDescription="仅操作本机自动部署的网卡。已连接时会先断开再连接。取消勾选可手动接线。"};
    readonly JavaScriptSerializer json=new JavaScriptSerializer {MaxJsonLength=16384};
    readonly string root=AppDomain.CurrentDomain.BaseDirectory;
    readonly Panel sheet=new Panel {AutoScroll=true};
    readonly Panel advanced=new Panel {Visible=false,BackColor=DesktopLayout.Tint};
    readonly Panel status=new Panel();
    readonly TextBox details=new TextBox {AccessibleName="网关状态与下一步", ReadOnly=true, Multiline=true,
        BorderStyle=BorderStyle.None, WordWrap=true};
    readonly TextBox node=new TextBox {AccessibleName="单节点链接或 JSON", UseSystemPasswordChar=true, MaxLength=4096};
    Button pickMachine, pickProfile, configure, inspect, start, deploy, restore, library, options, fix;
    string selectedNode, selectedName;
    bool browsingNodes;
    Label manualHint, cableHint, headline, metrics, note, mark;
    object fixedHop;
    Lifetime lifetime;
    Process worker, stopping;
    readonly System.Windows.Forms.Timer statusTimer=new System.Windows.Forms.Timer {Interval=250};
    long lastReport;
    bool checking, editing;
    string phase="idle";

    public Agentless() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                         "VMGate-Preview","choices.dat")) {}
    internal Agentless(string recentFile) : this(recentFile, DesktopLayout.Current()) {}
    internal Agentless(string recentFile, DesktopLayout layout) {
        ui=layout;
        choicesPath=recentFile;
        bool compact=ui.Area.Height<ui.Px(608);
        int header=compact?56:72, footer=compact?110:124;
        int step=compact?78:96, routes=compact?96:116, tools=compact?66:78;
        int content=step+routes+tools, width=824;
        int height=Math.Min(header+content+footer,(int)(ui.Area.Height/ui.Scale)-44);
        ui.Window(this,"VMGate  ·  免 Guest  "+Version,width,height);
        ui.Brand(this,(header-32)/2);
        ui.Txt(this,"免 Guest",166,0,104,header,17,DesktopLayout.Ink,true);
        ui.Txt(this,"仅转发网页，其他网卡不受保护。关闭主窗口即断开。",272,0,402,header,14,DesktopLayout.Muted);
        recent=ui.Btn(this,"常用配置",688,(header-36)/2,112,36,ShowChoices);
        ui.Place(this,new Panel {BackColor=DesktopLayout.Line},0,header-1,width,1);
        ui.Place(this,sheet,0,header,width,height-header-footer);
        // Keep status, the next action and the emergency lock outside scrolling content.
        ui.Place(this,status,0,height-footer,width,footer);
        ui.Place(status,new Panel {BackColor=DesktopLayout.Line},0,0,width,1);

        var guest=ui.Place(sheet,new Panel(),24,0,776,step);
        int titleY=compact?2:8;
        ui.Txt(guest,"1   部署专网",0,titleY,136,32,18,DesktopLayout.Ink,true);
        ui.Txt(guest,"首次部署前请关机并退出 VMware。已部署的来宾请保持网卡断开再启动。",142,titleY,634,32,14,DesktopLayout.Muted);
        int row=compact?34:46;
        ui.Readout(guest,vmx,"虚拟机配置文件的完整路径",0,row+4,524);
        vmx.Text="选择虚拟机的 .vmx 文件";
        pickMachine=ui.Btn(guest,"选择 .vmx",536,row,112,36,delegate {Browse(true);});
        deploy=ui.Btn(guest,"自动部署",660,row,116,36,delegate {EditNetwork(false);});
        ui.Place(guest,new Panel {BackColor=DesktopLayout.Line},0,step-1,776,1);

        var link=ui.Place(sheet,new Panel(),24,step,776,routes);
        ui.Txt(link,"2   配置链路",0,titleY,136,32,18,DesktopLayout.Ink,true);
        bool full=VMGateLauncher.HasKernel(root);
        ui.Txt(link,full?"使用订阅时，选择“独立 Mihomo 双跳”并打开节点库。":
            "仅支持外部代理。独立 Mihomo 和订阅需要完整的 Windows 版。",142,titleY,634,32,14,DesktopLayout.Muted);
        mode.AccessibleName="代理来源";
        mode.DropDownStyle=ComboBoxStyle.DropDownList;
        mode.Items.AddRange(new object[]{"读取已有档案","本机 + 固定二跳","固定 HTTPS 单跳"});
        if(full) mode.Items.Add("独立 Mihomo 双跳");
        ui.Place(link,mode,0,row+4,192,30);
        ui.Readout(link,profile,"代理档案的完整路径",204,row+4,444);
        profile.Text="选择已保存的 config.json";
        pickProfile=ui.Btn(link,"选配置",660,row,116,36,delegate {Browse(false);});
        port.AccessibleName="127.0.0.1 代理端口";
        ui.Place(link,port,204,row+4,108,30);
        ui.Place(link,node,204,row+4,312,30);
        library=ui.Btn(link,"节点库",528,row,108,36,OpenLibrary);
        node.TextChanged+=delegate {
            selectedNode=selectedName=null;
            if(mode.SelectedIndex==3) note.Text=ManagedNote();
            ResetHint();
        };
        manualHint=ui.Txt(link,"",324,row,318,36,14,DesktopLayout.Muted);
        configure=ui.Btn(link,"填写第二跳",648,row,128,36,Configure);
        note=ui.Txt(link,"",0,row+36,776,26,14,DesktopLayout.Muted);

        int line=step+routes;
        ui.Place(sheet,new Panel {BackColor=DesktopLayout.Line},24,line,776,1);
        var verify=ui.Place(sheet,new Panel(),24,line+1,776,tools-1);
        int top=compact?4:8;
        ui.Txt(verify,"3   接线验证",0,top,140,34,18,DesktopLayout.Ink,true);
        autoConnect.Cursor=Cursors.Hand;
        ui.Place(verify,autoConnect,146,top,192,34);
        inspect=ui.Btn(verify,"只检查隔离",490,top,122,34,delegate {Launch(true);});
        options=ui.Btn(verify,"高级选项  ▾",624,top,152,34,ToggleAdvanced);
        options.AccessibleDescription="选择指定 VMnet 或恢复原网卡";
        cableHint=ui.Txt(verify,"",0,top+34,776,26,14,DesktopLayout.Muted);
        ui.Place(sheet,advanced,24,content,776,64);
        ui.Txt(advanced,"专用网络",12,12,82,36,14,DesktopLayout.Ink,true);
        network.AccessibleName="部署优先选择或手动核对的独立 VMnet";
        network.DropDownStyle=ComboBoxStyle.DropDownList;
        network.Items.Add("自动");
        for(int i=3;i<=19;i++) if(i!=8) network.Items.Add("VMnet"+i);
        network.SelectedIndex=0;
        ui.Place(advanced,network,100,16,136,30);
        ui.Txt(advanced,"恢复前请关机并退出 VMware。原网络可能允许直连。",252,12,390,36,14,DesktopLayout.Muted);
        restore=ui.Btn(advanced,"恢复网卡",648,12,116,36,delegate {EditNetwork(true);});
        advanced.Enter+=delegate {sheet.ScrollControlIntoView(advanced);};

        int sy=compact?8:14;
        mark=ui.Txt(status,"",24,sy+4,28,28,17,DesktopLayout.Accent,true);
        mark.TextAlign=ContentAlignment.MiddleCenter;
        headline=ui.Txt(status,"",60,sy,250,36,19,DesktopLayout.Ink,true);
        metrics=ui.Txt(status,"",306,sy,296,36,14,DesktopLayout.Muted);
        metrics.TextAlign=ContentAlignment.MiddleRight;
        details.Font=ui.Face(14);
        ui.Place(status,details,24,sy+44,580,54);
        observe=ui.Btn(status,"实时连接",628,sy,172,34,ShowFlows);
        fix=ui.Btn(status,"检查链路",628,sy,172,34,FocusProblem);
        start=ui.Btn(status,"验证并开启",628,sy+42,172,44,delegate {
            if(worker==null) Launch(false);
            else Halt(true);
        });
        start.Font=ui.Face(16,true);
        DesktopLayout.Emphasis(start,DesktopLayout.Accent);
        autoConnect.CheckedChanged+=delegate {ResetHint();};
        mode.SelectedIndexChanged+=delegate {ChangeRoute();};
        network.SelectedIndexChanged+=delegate {NetworkCaption();ResetHint();};
        port.TextChanged+=delegate {ResetHint();};
        mode.SelectedIndex=0;
        LoadChoices();
        statusTimer.Tick+=delegate {CheckStatus();};
        FormClosing+=delegate(object sender,FormClosingEventArgs e) {
            if(editing && worker!=null && e.CloseReason==CloseReason.UserClosing) {
                e.Cancel=true;return;
            }
            Halt(false);
        };
        Disposed+=delegate {
            statusTimer.Dispose();
            if(stopping!=null) stopping.Dispose();
        };
        ResumeLayout();
    }
    void OpenLibrary() {
        if(worker!=null || stopping!=null || mode.SelectedIndex!=3) return;
        checking=browsingNodes=true;
        RunWorker(new {action="nodes", nodeId=selectedNode, node=node.Text.Trim(), @fixed=fixedHop});
    }
    void ToggleAdvanced() {
        advanced.Visible=!advanced.Visible;
        NetworkCaption();
        sheet.AutoScrollPosition=advanced.Visible?new Point(0,advanced.Bottom):Point.Empty;
    }
    void NetworkCaption() {
        options.Text=advanced.Visible?"收起选项  ▴":network.SelectedIndex==0?"高级选项  ▾":"高级 · "+network.Text+"  ▾";
    }
    void CableHint() {
        cableHint.Text=autoConnect.Checked ?
            "在 VMware 显示目标来宾。验证通过后将重新接线，不改开机设置。" :
            "看到“请连接网卡”后，在 VMware 手动连接独立网卡。不要切到 NAT。";
    }
    void ResetHint() {
        if (worker == null && stopping==null) ShowState("idle",vmx.Tag==null ?
            "选择 .vmx 文件，首次使用请点“自动部署”。来宾需自动获取 IPv4 和 DNS。" :
            "核对链路后点击“验证并开启”。检测到多张网卡时会停止本专网转发。","");
    }
    string ManagedNote() {
        string second=fixedHop==null?"待填写固定第二跳":"固定第二跳已填写";
        string first=selectedNode!=null?"已选第一跳  ·  "+selectedName:
            node.Text.Trim().Length>0?"已填写第一跳，开启前将验证。":"从节点库选择第一跳，或粘贴单个节点链接。";
        return second+"     "+first;
    }
    void ChangeRoute() {
        bool saved = mode.SelectedIndex == 0, managed = mode.SelectedIndex == 3;
        bool dual = managed || mode.SelectedIndex == 1;
        port.Visible = mode.SelectedIndex == 1;
        node.Visible = library.Visible = managed;
        if (!managed) { selectedNode=selectedName=null; node.Clear(); }
        profile.Visible = pickProfile.Visible = saved;
        configure.Visible = !saved;
        manualHint.Visible = !saved && !managed;
        manualHint.Text = dual ? "← 本机 HTTP 端口" : "需要公网 IP 和有效证书";
        configure.Text = dual ? "填写第二跳" : "填写单跳";
        fixedHop = null;
        note.Text = managed ? ManagedNote() :
            saved ? "只读取 config.json 中的代理链路。不会修改原配置，也不继承域名例外。" :
            dual ? "第一跳固定为 127.0.0.1 的 HTTP / Mixed 端口，第二跳必须是固定境外公网 IP。"
                 : "单跳必须使用境外 HTTPS 代理，证书需与固定 IP 匹配。";
        ResetHint();
    }
    void Configure() {
        using(var form=ProxyWindow())
            if(form.ShowDialog(this)==DialogResult.OK) ResetHint();
    }
    Form ProxyWindow() {
        bool dual=mode.SelectedIndex==1 || mode.SelectedIndex==3;
        var form=Supplement(dual?"设置固定第二跳":"设置 HTTPS 单跳",488,376);
        ui.Txt(form,"固定境外代理",22,13,426,35,19,DesktopLayout.Ink,true);
        ui.Txt(form,"凭据仅供当前会话使用，关闭网关窗口后不会保存。",22,51,435,28,14,DesktopLayout.Muted);
        var scheme=ui.Place(form,new ComboBox {DropDownStyle=ComboBoxStyle.DropDownList,
            AccessibleName="代理协议"},20,94,152,30);
        if(dual) scheme.Items.AddRange(new object[]{"SOCKS5","HTTPS","HTTP Basic","HTTP"});
        else scheme.Items.Add("HTTPS");
        scheme.SelectedIndex=0;
        scheme.Enabled=dual;
        ui.Txt(form,"代理端口",205,94,100,28,14,DesktopLayout.Ink);
        var remote=ui.Place(form,new TextBox {Text=dual?"1080":"443",MaxLength=5,
            AccessibleName="固定代理端口"},306,94,150,28);
        ui.Txt(form,"公网 IP",21,141,108,28,14,DesktopLayout.Ink);
        var ip=ui.Place(form,new TextBox {MaxLength=64,AccessibleName="固定公网 IP"},137,141,319,30);
        var userLabel=ui.Txt(form,"用户名（可选）",21,187,115,28,14,DesktopLayout.Ink);
        var user=ui.Place(form,new TextBox {MaxLength=255,AccessibleName="用户名"},137,187,319,30);
        var passLabel=ui.Txt(form,"密码（可选）",21,233,115,28,14,DesktopLayout.Ink);
        var password=ui.Place(form,new TextBox {MaxLength=255,UseSystemPasswordChar=true,
            AccessibleName="代理密码"},137,233,319,30);
        var error=ui.Txt(form,"",20,271,437,28,14,DesktopLayout.Danger);
        scheme.SelectedIndexChanged+=delegate {
            string suffix=scheme.Text=="HTTP Basic" ? "（必填）" : "（可选）";
            userLabel.Text="用户名"+suffix;
            passLabel.Text="密码"+suffix;
            error.Text="";
        };
        form.AcceptButton=ui.Btn(form,"使用此代理",20,309,437,43,delegate {
            System.Net.IPAddress address;
            int n;
            if(!System.Net.IPAddress.TryParse(ip.Text.Trim(),out address) ||
                !String.Equals(address.ToString(),ip.Text.Trim(),StringComparison.OrdinalIgnoreCase) ||
                System.Net.IPAddress.IsLoopback(address) || ip.Text.Contains("%")) {
                error.Text="请填写规范的固定公网 IP 地址。";ip.Focus();return;
            }
            if(!int.TryParse(remote.Text,out n) || n<1 || n>65535) {
                error.Text="代理端口范围为 1 至 65535。";remote.Focus();return;
            }
            if(scheme.Text=="HTTP Basic" && (user.Text.Length==0 || password.Text.Length==0)) {
                error.Text="HTTP Basic 需要用户名和密码。";
                if(user.Text.Length==0)user.Focus(); else password.Focus();
                return;
            }
            if((user.Text.Length==0)!=(password.Text.Length==0) || user.Text.Contains(":")) {
                error.Text="请同时填写用户名和密码，用户名不能带冒号。";user.Focus();return;
            }
            string protocol = scheme.Text=="HTTP Basic" ? "http-basic" : scheme.Text.ToLowerInvariant();
            fixedHop = new {scheme=protocol,host=address.ToString(),port=n,username=user.Text,password=password.Text};
            manualHint.Text="已设置  ·  "+scheme.Text;
            configure.Text=dual?"重填第二跳":"重填单跳";
            if(mode.SelectedIndex==3)note.Text=ManagedNote();
            form.DialogResult=DialogResult.OK;
        });
        DesktopLayout.Emphasis((Button)form.AcceptButton,DesktopLayout.Accent);
        form.ResumeLayout();
        return form;
    }
    void Browse(bool guest) {
        using (var d = new OpenFileDialog()) {
            d.Title=guest?"选择来宾的 VMX 配置":"选择代理档案的 config.json";
            d.Filter=guest?"VMware 配置 (*.vmx)|*.vmx":"VMGate 档案 (config.json)|config.json";
            d.CheckFileExists=true;
            d.RestoreDirectory=true;
            if(d.ShowDialog(this)!=DialogResult.OK) return;
            Choose(guest,d.FileName);
        }
    }
    void Choose(bool guest,string path) {
        var input = guest ? vmx : profile;
        if(guest) network.SelectedIndex=0;
        input.Tag=path;
        input.Text=path;
        input.SelectionStart=input.TextLength;
        input.ScrollToCaret();
        ResetHint();
    }
    Control problem;

    void ShowState(string state,string detail,string stats) {
        phase=state;
        bool active=state=="online", alert=state=="error" || state=="unknown" || state=="locked";
        if(worker==null && stopping==null)
            start.Text=alert?"重新验证并开启":"验证并开启";
        if(!active && flowForm!=null) {
            CloseFlows();
            if(worker!=null) WriteControl("-");
            if(phase!=state) return;
        }
        problem=null;
        fix.Visible=false;
        observe.Visible=true;
        observe.Enabled=active;
        switch(state) {
            case "checking": headline.Text="正在检查隔离";break;
            case "library": headline.Text="正在打开节点库";break;
            case "editing": headline.Text="正在处理网卡";break;
            case "deployed": headline.Text="已部署 · 未连接";break;
            case "restored": headline.Text="已恢复 · 未连接";break;
            case "checked": headline.Text="隔离通过 · 未开启";break;
            case "starting": headline.Text="正在验证链路";break;
            case "connecting": headline.Text="正在自动接线";break;
            case "leasing": headline.Text="等待来宾获取地址";break;
            case "waiting": headline.Text="等待地址 · 请连接网卡";break;
            case "online": headline.Text="网关已开启";break;
            case "confirming": headline.Text="正在确认锁网";break;
            case "locked": headline.Text="网关已锁定";break;
            case "unknown": headline.Text="状态未知";break;
            case "error": headline.Text="未开启 · 需要检查";break;
            case "idle": headline.Text="未开启";break;
            default: throw new InvalidDataException();
        }
        status.BackColor=details.BackColor=alert?DesktopLayout.Alert:DesktopLayout.Tint;
        bool complete=active || state=="deployed" || state=="restored" || state=="checked";
        mark.Text=state=="unknown"?"?":alert?"!":complete?"✓":worker!=null || stopping!=null?"…":"i";
        mark.BackColor=alert?DesktopLayout.Danger:DesktopLayout.Accent;
        mark.ForeColor=DesktopLayout.Highlight;
        headline.ForeColor=alert?DesktopLayout.Warning:active?DesktopLayout.Accent:DesktopLayout.Ink;
        if(active) cableHint.Text="地区封锁与断线保护已启用。检测到其他网卡时将停止本专网转发。";
        else if(state=="locked") cableHint.Text="保持锁网。只有手动重新验证通过并获得新租约，才会恢复转发。";
        else CableHint();
        if(details.Text!=detail) {
            details.Text=detail;
            var size=TextRenderer.MeasureText(detail,details.Font,new Size(details.Width,0),
                TextFormatFlags.WordBreak|TextFormatFlags.NoPrefix|TextFormatFlags.TextBoxControl);
            details.ScrollBars=size.Height>details.Height?ScrollBars.Vertical:ScrollBars.None;
            details.SelectionStart=0;
        }
        metrics.Text=stats.Length>0?stats:state=="unknown"?"转发状态未确认":"地区封锁  ·  断线保护";
        statusTimer.Enabled=active || stopping!=null;
    }
    void Problem(Control target,string label,bool focus=true) {
        if(target==null || !target.Enabled) return;
        problem=target;
        observe.Visible=false;
        fix.Text=label;
        fix.Visible=true;
        if(focus) target.Focus();
    }
    void FocusProblem() {
        if(problem==null || worker!=null || stopping!=null) return;
        if(problem==network && !advanced.Visible) ToggleAdvanced();
        var b=problem as Button;
        if(b!=null) b.PerformClick();
        else {
            problem.Focus();
            var box=problem as TextBox;
            if(box!=null) box.SelectAll();
        }
    }
    void LocateProblem(Dictionary<string,object> msg) {
        string field=msg.ContainsKey("field")?msg["field"] as string:"";
        string stage=msg.ContainsKey("failedStage")?msg["failedStage"] as string:
            msg.ContainsKey("cause")?((string)msg["cause"]).Split('.')[0]:"";
        if(mode.Items.Count==3 && details.Text.Contains("Mihomo")) Problem(mode,"选择外部代理");
        else if(field=="profile") Problem(pickProfile,"重新选择档案");
        else if(field=="fixed") Problem(configure,"核对固定代理");
        else if(field=="node" && selectedNode!=null) Problem(library,"打开节点库");
        else if(field=="node") Problem(node,"检查第一跳");
        else if(field=="port") Problem(port,"检查本机端口");
        else if(stage=="switch" || stage=="vm" ||
                (String.IsNullOrEmpty(stage) && (details.Text.Contains("VMnet") || details.Text.Contains("DHCP"))))
            Problem(network,"核对专网",false);
        else if(stage=="firstHop" || stage=="secondHop" || stage=="exit" || stage=="kernel" ||
                stage=="dns" || details.Text.Contains("第一跳") || details.Text.Contains("第二跳") ||
                details.Text.Contains("Mihomo") || details.Text.Contains("出口")) {
            if(mode.SelectedIndex==0) Problem(pickProfile,"重新选择档案");
            else if(stage=="secondHop" || (String.IsNullOrEmpty(stage) && details.Text.Contains("第二跳")) || mode.SelectedIndex==2)
                Problem(configure,"核对固定代理");
            else if(mode.SelectedIndex==1) Problem(port,"检查本机端口");
            else if(selectedNode!=null || node.TextLength==0) Problem(library,"打开节点库");
            else Problem(node,"检查第一跳");
        } else if(details.Text.Contains("网卡") || details.Text.Contains("虚拟机"))
            Problem(pickMachine,"重新选择来宾");
        else Problem(mode,"检查链路");
    }
    void Buttons(bool running) {
        recent.Enabled=!running && !choicesUnavailable;
        pickMachine.Enabled=deploy.Enabled=restore.Enabled=network.Enabled=mode.Enabled=
        pickProfile.Enabled=port.Enabled=node.Enabled=library.Enabled=configure.Enabled=inspect.Enabled=
        autoConnect.Enabled=options.Enabled=!running;
        start.Enabled=stopping==null && !(running && editing);
        start.Text=stopping!=null?"正在确认…":running?
            (browsingNodes?"关闭节点库":editing?"正在处理网卡…":checking?"取消检查":"立即锁网"):"验证并开启";
        DesktopLayout.Emphasis(start,running && !editing && !checking?DesktopLayout.Danger:DesktopLayout.Accent);
    }
    // This is a display deadline only. A stalled pipe cannot keep an old online
    // result on screen. Only fresh reports from the same child may restore it.
    bool ReportExpired() {
        if(elapsed.ElapsedMilliseconds-lastReport<5000) return false;
        ShowState("unknown","未收到新的网关状态。可以立即锁网，或等待本次网关重新报告。","");
        return true;
    }
    void CheckStatus() {
        if(stopping!=null) {
            bool exited=false;
            try {exited=stopping.HasExited;}
            catch(InvalidOperationException) {}
            catch(System.ComponentModel.Win32Exception) {}
            if(exited) {
                stopping.Dispose();
                stopping=null;
                Buttons(false);
                ShowState("locked","本次网关进程已退出。虚拟网卡可能仍显示连接，其他网卡不受本窗口控制。","");
            } else if(phase=="confirming" && elapsed.ElapsedMilliseconds-lastReport>=2000)
                ShowState("unknown","尚未确认本次进程退出。请保持来宾网卡断开，等待确认。","");
        } else if(phase=="online") ReportExpired();
    }
    void Halt(bool notify) {
        // Closing the Job Object revokes the entire tree immediately, including
        // blocked handshakes. Never report a manual lock before observing exit.
        var old=worker;
        worker=null;
        if(lifetime!=null) {
            lifetime.Dispose();
            lifetime=null;
        }
        CloseFlows();
        editing=false;
        bool wasBrowsing=browsingNodes;
        browsingNodes=false;
        if(notify && !checking && old!=null) {
            stopping=old;
            lastReport=elapsed.ElapsedMilliseconds;
            Buttons(true);
            ShowState("confirming","已请求终止本次网关，正在等待进程退出。","");
            return;
        }
        if(old!=null) old.Dispose();
        Buttons(stopping!=null);
        if(notify) ShowState("idle",wasBrowsing?"节点库已关闭，当前选择保持不变。":"本次检查已取消。","");
        checking=false;
    }
    int? PreferredNetwork() {
        return network.SelectedIndex==0 ? (int?)null : int.Parse(network.Text.Substring(5));
    }
    void EditNetwork(bool undo) {
        if(worker!=null || stopping!=null) return;
        if(vmx.Tag==null) Browse(true);
        if(vmx.Tag==null) return;
        string title=undo?"恢复原网卡":"自动部署网卡";
        string body=undo?"仅恢复原网络类型和网络编号，保持开机断开。原网络可能允许直连。":
            "将唯一网卡改接空闲的独立 VMnet，关闭开机自动连接。原网络配置将加密保存在本机。"+
            (PreferredNetwork().HasValue?"首次部署优先使用 "+network.Text+"。":"");
        if(MessageBox.Show(this,body+"\n\n"+(string)vmx.Tag+"\n\n请确认虚拟机已关机，且已退出 VMware。是否继续？",
            title,MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
        checking=false;
        editing=true;
        RunWorker(new {action=undo?"restore":"deploy", vmx=(string)vmx.Tag,vmnet=PreferredNetwork()});
    }
    void Launch(bool checkOnly) {
        if(worker!=null || stopping!=null) return;
        if(vmx.Tag==null) {
            ShowState("error","请先选择虚拟机的 .vmx 配置文件。","");Problem(pickMachine,"选择 .vmx");return;
        }
        int p=0;
        if(!checkOnly && mode.SelectedIndex==1 && (!int.TryParse(port.Text,out p) || p<1 || p>65535)) {
            ShowState("error","请填写 1 至 65535 的有效本机代理端口。","");Problem(port,"检查本机端口");return;
        }
        if(!checkOnly && mode.SelectedIndex==3 && selectedNode==null && node.Text.Trim().Length==0) {
            ShowState("error","请从节点库选择第一跳，或粘贴单节点链接。","");Problem(library,"打开节点库");return;
        }
        if(!checkOnly && mode.SelectedIndex==0 && profile.Tag==null) {
            ShowState("error","请选择代理档案的 config.json。","");Problem(pickProfile,"选择档案");return;
        }
        if(!checkOnly && mode.SelectedIndex!=0 && fixedHop==null) {
            ShowState("error","请填写固定境外代理。","");Problem(configure,"核对固定代理");return;
        }
        checking=checkOnly;
        var request=new {action=checkOnly?"check":"open", vmx=(string)vmx.Tag,
            autoConnect=!checkOnly && autoConnect.Checked,
            vmnet=PreferredNetwork(),proxy=new string[]{"profile","dual","https","mihomo"}[mode.SelectedIndex],
            node=(!checkOnly && mode.SelectedIndex==3)?node.Text.Trim():null,
            nodeId=(!checkOnly && mode.SelectedIndex==3)?selectedNode:null,
            port=p, @fixed=checkOnly?null:fixedHop, profile=(!checkOnly && mode.SelectedIndex==0)?(string)profile.Tag:null};
        RunWorker(request);
    }
    void RunWorker(object request) {
        elapsed.Restart();
        disconnecting.Clear();
        startTime=timingLine=liveStats=dnsStats="";
        var process = new Process();
        process.StartInfo=new ProcessStartInfo(Path.Combine(root,"runtime","python.exe"),
            "-I -B -m experimental.agentless --pipe") {
            WorkingDirectory=root, UseShellExecute=false, CreateNoWindow=true,
            RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true
        };
        bool created = false;
        try {
            lifetime=new Lifetime();
            worker=process;
            Buttons(true);
            ShowState(editing?"editing":browsingNodes?"library":"checking","正在启动本次独立检查。","");
            created=process.Start();
            if(!created) throw new InvalidOperationException();
            lifetime.Add(process);
            if(!checking && !editing && autoConnect.Checked)
                AllowSetForegroundWindow(process.Id);
            process.ErrorDataReceived += delegate { /* no raw paths or credentials in the UI */ };
            process.BeginErrorReadLine();
            byte[] line=Encoding.UTF8.GetBytes(json.Serialize(request)+"\n");
            process.StandardInput.BaseStream.Write(line,0,line.Length);
            process.StandardInput.BaseStream.Flush();
            Array.Clear(line,0,line.Length);
            ThreadPool.QueueUserWorkItem(delegate { ReadWorker(process); });
        } catch(Exception) {
            if(created) try { if(!process.HasExited) process.Kill(); } catch(InvalidOperationException) {}
            Halt(false);
            ShowState("error","控制进程未能启动。请修复安装或完整解压便携包，并检查程序权限。","");
        }
    }
    void ReadWorker(Process child) {
        try {
            var output=child.StandardOutput;
            string line;
            while((line=output.ReadLine())!=null) {
                string message=line;
                long received=elapsed.ElapsedMilliseconds;
                BeginInvoke((Action)delegate {
                    if(child!=worker) return;
                    ReceiveAt(message,received);
                });
            }
        } catch (IOException) {
        } catch (InvalidOperationException) {
        } finally {
            try {
                BeginInvoke((Action)delegate {
                    if(child!=worker) return;
                    bool wasEditing=editing, wasLibrary=browsingNodes;
                    Halt(false);
                    if(wasEditing && phase!="error" && phase!="deployed" && phase!="restored")
                        ShowState("error","网卡操作中断。请保持关机，重新执行相同操作或恢复网卡。","");
                    else if(wasLibrary) ShowState("error","节点库服务已中断。请重新打开节点库，原链路未更改。","");
                    else if(!wasEditing && phase!="error" && phase!="locked" && phase!="checked")
                        ShowState("unknown","控制通道已中断，无法确认转发状态。请检查来宾网卡并重新验证。","");
                });
            } catch(InvalidOperationException) {}
        }
    }
    void Receive(string line) {
        ReceiveAt(line,elapsed.ElapsedMilliseconds);
    }
    void ReceiveAt(string line,long received) {
        try {
            var message=json.Deserialize<Dictionary<string,object>>(line);
            string state=(string)message["phase"];
            if(browsingNodes && state=="library") {
                string url=(string)message["entry"];
                if(!System.Text.RegularExpressions.Regex.IsMatch(url,@"\Ahttp://127\.0\.0\.1:[0-9]{1,5}/open\?key=[A-Za-z0-9_-]{40,50}\z"))
                    throw new InvalidOperationException();
                Process.Start(new ProcessStartInfo(url){UseShellExecute=true});
                ShowState("idle","节点库已在浏览器打开。选用后会返回这里，也可以随时关闭节点库。","");
                return;
            }
            if(browsingNodes && (state=="selected" || state=="closed")) {
                Halt(false);
                if(state=="selected") {
                    node.Clear();
                    selectedNode=(string)message["id"];
                    selectedName=(string)message["name"];
                    note.Text=ManagedNote();
                }
                ShowState("idle","节点库已关闭。请确认固定第二跳，再验证并开启。","");
                return;
            }
            if(state=="flows") {
                if(phase=="online" && flowForm!=null) RenderFlows(message);
                return;
            }
            if(state=="online") {
                if(worker==null || checking || editing) throw new InvalidDataException();
                lastReport=received;
                if(ReportExpired()) return;
                if(startTime.Length==0) RecordStartup(message);
            }
            if(state=="locked" || state=="error") Halt(false);
            if(state=="deployed" || state=="checked" || state=="waiting" || state=="connecting" || state=="leasing")
                network.SelectedItem="VMnet"+Convert.ToString(message["vmnet"]);
            if(state=="restored") network.SelectedIndex=0;
            string info=state=="online" ? String.Format("启动 {0}    心跳 {1}    活动 {2}",
                startTime,message["probes"],message["active"]) : "";
            if(state=="online") UpdateStats(message);
            ShowState(state,(string)message["detail"],info);
            if(state=="error" || state=="locked") LocateProblem(message);
        } catch(Exception) {
            Halt(false);
            ShowState("unknown","无法读取网关状态。已请求停止转发，请检查来宾网卡并重新验证。","");
        }
    }
    [STAThread] public static void Main() {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        try { using(var window=new Agentless()) Application.Run(window); }
        catch(InvalidDataException e) {
            MessageBox.Show(e.Message,"VMGate",MessageBoxButtons.OK,MessageBoxIcon.Error);
            Environment.ExitCode=1;
        }
    }
}
