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

public sealed partial class Agentless : Form {
    static readonly string Version = "v" + Application.ProductVersion;
    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int processId);
    static readonly Color Ink = Color.FromArgb(28,48,47), Green = Color.FromArgb(9,123,101),
        Muted = Color.FromArgb(78,103,99), Dark = Color.FromArgb(20,54,49),
        Mint = Color.FromArgb(155,236,205), Tint = Color.FromArgb(229,244,238),
        Danger = Color.FromArgb(177,54,42);
    readonly TextBox vmx = new TextBox(), profile = new TextBox(), port = new TextBox();
    readonly ComboBox network = new ComboBox(), mode = new ComboBox();
    readonly CheckBox autoConnect = new CheckBox { Text="验证后自动接线", Checked=true,
        AccessibleName="验证后自动接线", AccessibleDescription="仅操作本机自动部署的网卡。已连接时会先断开再连接。取消勾选可手动接线。"};
    readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 16384 };
    readonly string root = AppDomain.CurrentDomain.BaseDirectory;
    readonly float scale;
    readonly Panel sheet = new Panel();
    Panel vmBox, linkBox;
    Button pickProfile, configure, inspect, start, deploy, restore, library;
    string selectedNode, selectedName;
    bool browsingNodes;
    Label manualHint, cableHint;
    object fixedHop;
    readonly TextBox node = new TextBox { AccessibleName="单节点链接或 JSON", UseSystemPasswordChar=true, MaxLength=4096 };
    Label headline, details, metrics, note;
    Lifetime lifetime;
    Process worker;
    bool checking, editing;
    string phase = "idle";

    int Px(int units) { return (int)Math.Round(units * scale); }
    T Place<T>(Control parent, T item, int x, int y, int width, int height) where T: Control {
        item.SetBounds(Px(x), Px(y), Px(width), Px(height));
        parent.Controls.Add(item);
        return item;
    }
    Label Txt(Control parent, string value, int x, int y, int width, int height,
              int size, Color color, bool bold = false) {
        var label = new Label {Text=value, UseMnemonic=false, ForeColor=color, AutoEllipsis=true,
            TextAlign=ContentAlignment.MiddleLeft, BackColor=Color.Transparent,
            Font=new Font(Font.FontFamily, Px(size), bold ? FontStyle.Bold : FontStyle.Regular, GraphicsUnit.Pixel)};
        return Place(parent, label, x, y, width, height);
    }
    Button Btn(Control parent, string label, int x, int y, int w, int h, Action run) {
        var b = new Button { Text=label, BackColor=Tint, ForeColor=Green, Cursor=Cursors.Hand,
                             FlatStyle=FlatStyle.Flat, UseVisualStyleBackColor=false };
        b.FlatAppearance.BorderSize = 0;
        b.Click += delegate {run();};
        return Place(parent, b, x, y, w, h);
    }
    void FileRow(Control box, TextBox input, string hint, int x, int y, int w) {
        input.ReadOnly = true;
        input.BackColor = Color.White;
        input.ForeColor = Muted;
        input.Text = input==vmx ? "选择虚拟机的 .vmx 文件" : "选择已保存的 config.json";
        input.AccessibleName = hint;
        input.BorderStyle = BorderStyle.FixedSingle;
        Place(box, input,x,y,w,30);
    }
    public Agentless() : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                         "VMGate-Preview","choices.dat")) {}
    internal Agentless(string recentFile) {
        choicesPath = recentFile;
        using (var g = Graphics.FromHwnd(IntPtr.Zero)) scale = g.DpiX / 96f;
        Text = "VMGate   ·   免 Guest   " + Version;
        Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        Font = new Font("Microsoft YaHei UI", Px(15), FontStyle.Regular, GraphicsUnit.Pixel);
        ForeColor = Ink;
        BackColor = Color.FromArgb(244,247,246);
        AutoScaleMode = AutoScaleMode.None;
        AutoScroll = true;
        StartPosition = FormStartPosition.CenterScreen;
        Size area = Screen.FromPoint(Cursor.Position).WorkingArea.Size;
        int viewHeight = Math.Min(Px(622),area.Height - Px(72));
        ClientSize = new Size(Math.Min(Px(732)+(viewHeight<Px(622)?SystemInformation.VerticalScrollBarWidth:0),
                                      area.Width - Px(28)),viewHeight);
        MinimumSize = new Size(Math.Min(Width,Px(600)),Math.Min(Height,Px(400)));
        MaximizeBox = false;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        Place(this,sheet,0,0,732,622);
        var title = Place(sheet, new Panel {BackColor=Dark}, 0,0,732,99);
        Txt(title,"VMGate",26,12,126,37,26,Color.White,true);
        Txt(title,Version + "   /   免 Guest",153,17,300,30,14,Mint);
        Txt(title,"仅转发网页。关闭窗口即断开，其他网卡不受保护。",27,53,555,29,16,Color.White);
        recent=Btn(title,"常用配置",588,50,116,34,ShowChoices);
        recent.BackColor=Color.FromArgb(39,81,72);
        recent.ForeColor=Color.White;
        var badge=Txt(title,"地区封锁  ·  断线保护",480,18,224,28,14,Mint,true);
        badge.TextAlign = ContentAlignment.MiddleRight;
        vmBox = Place(sheet, new Panel {BackColor=Color.White},20,115,692,137);
        Txt(vmBox,"1   部署虚拟机网卡",18,11,326,32,18,Ink,true);
        restore=Btn(vmBox,"恢复网卡",442,10,104,34,delegate {EditNetwork(true);});
        deploy=Btn(vmBox,"自动部署",555,10,117,34,delegate {EditNetwork(false);});
        deploy.BackColor=Green;
        deploy.ForeColor=Color.White;
        Txt(vmBox,"首次部署前请关机并退出 VMware。已部署过可直接选文件，保持网卡断开并启动来宾。",18,46,666,25,14,Muted);
        FileRow(vmBox,vmx,"虚拟机配置文件",18,88,360);
        Btn(vmBox,"选择 .vmx",388,82,108,37,delegate {Browse(true);});
        Txt(vmBox,"网络",504,84,48,30,14,Muted);
        network.AccessibleName = "部署优先选择或手动核对的独立 VMnet";
        network.DropDownStyle = ComboBoxStyle.DropDownList;
        network.Items.Add("自动");
        for(int i=3;i<=19;i++) if(i!=8) network.Items.Add("VMnet"+i);
        network.SelectedIndex = 0;
        Place(vmBox,network,555,87,117,30);
        linkBox = Place(sheet,new Panel {BackColor=Color.White},20,264,692,129);
        Txt(linkBox,"2   设置出网链路",18,10,480,32,18,Ink,true);
        mode.AccessibleName="代理来源";
        mode.DropDownStyle=ComboBoxStyle.DropDownList;
        mode.Items.AddRange(new object[]{"读取已有档案","本机 + 固定二跳","固定 HTTPS 单跳"});
        if (File.Exists(Path.Combine(root,"app","components","mihomo.exe"))) mode.Items.Add("独立 Mihomo 双跳");
        Place(linkBox,mode,18,52,174,31);
        FileRow(linkBox,profile,"代理档案路径",204,52,355);
        pickProfile=Btn(linkBox,"选配置",569,46,102,37,delegate {Browse(false);});
        port.AccessibleName = "127.0.0.1 代理端口";
        port.MaxLength=5;
        Place(linkBox,port,204,52,98,30);
        Place(linkBox,node,204,52,207,30);
        library=Btn(linkBox,"节点库",421,46,102,37,delegate {
            if(worker!=null || mode.SelectedIndex!=3) return;
            checking=browsingNodes=true;
            RunWorker(new {action="nodes", nodeId=selectedNode, node=node.Text.Trim(), @fixed=fixedHop});
        });
        node.TextChanged += delegate {
            selectedNode=selectedName=null;
            if(mode.SelectedIndex==3) note.Text=ManagedNote();
            ResetHint();
        };
        manualHint=Txt(linkBox,"",314,47,215,34,14,Muted);
        configure=Btn(linkBox,"填写第二跳",536,46,135,37,Configure);
        note=Txt(linkBox,"",18,90,660,25,14,Muted);
        var status = Place(sheet,new Panel {BackColor=Tint},20,406,692,100);
        headline=Txt(status,"未开启",18,9,242,35,19,Dark,true);
        details=Txt(status,"",18,46,655,45,14,Ink);
        metrics=Txt(status,"",238,11,309,30,14,Green,true);
        metrics.TextAlign=ContentAlignment.MiddleRight;
        observe=Btn(status,"实时连接",563,9,108,36,ShowFlows);
        observe.BackColor=Color.White;
        observe.Enabled=false;
        autoConnect.ForeColor=Green;
        autoConnect.Cursor=Cursors.Hand;
        Place(sheet,autoConnect,22,512,164,32);
        cableHint=Txt(sheet,"",190,513,525,30,14,Muted);
        autoConnect.CheckedChanged += delegate {CableHint();ResetHint();};
        CableHint();
        inspect=Btn(sheet,"只检查隔离",20,551,215,48,delegate {Launch(true);});
        start=Btn(sheet,"验证并开启",249,551,463,48,delegate {
            if (worker == null) Launch(false);
            else Halt(true);
        });
        start.BackColor=Green;
        start.ForeColor=Color.White;
        mode.SelectedIndexChanged += delegate {ChangeRoute();};
        network.SelectedIndexChanged += delegate {ResetHint();};
        port.TextChanged += delegate {ResetHint();};
        mode.SelectedIndex=0;
        LoadChoices();
        FormClosing += delegate(object sender, FormClosingEventArgs e) {
            if(editing && worker!=null && e.CloseReason==CloseReason.UserClosing) {
                e.Cancel=true;return;
            }
            Halt(false);
        };
    }
    void CableHint() {
        cableHint.Text=autoConnect.Checked ?
            "请在 VMware 显示目标来宾。已接线会重新连接，不改开机设置。" :
            "看到“请连接网卡”后，在 VMware 手动连接独立网卡。不要切到 NAT。";
    }
    void ResetHint() {
        if (worker == null) ShowState("idle",vmx.Tag==null ?
            "先选 .vmx，首次使用请点“自动部署”。来宾 IPv4 和 DNS 需自动获取。" :
            "选择链路后点击“验证并开启”。发现多张网卡时将停止转发，其他网卡仍可能联网。","");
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
        bool dual=mode.SelectedIndex==1 || mode.SelectedIndex==3;
        using(var form=new Form()) {
            form.Font=Font;
            form.Text=dual?"设置固定第二跳":"设置 HTTPS 单跳";
            form.AutoScaleMode=AutoScaleMode.None;
            form.BackColor=Color.White;
            form.ShowInTaskbar=false;
            form.FormBorderStyle=FormBorderStyle.FixedDialog;
            form.StartPosition=FormStartPosition.CenterParent;
            form.AutoScroll=true;
            form.MaximizeBox=form.MinimizeBox=false;
            form.ClientSize=new Size(Px(480),Math.Min(Px(376),Screen.FromControl(this).WorkingArea.Height-Px(68)));
            Txt(form,"固定境外代理",22,13,426,35,19,Ink,true);
            Txt(form,"凭据仅供当前会话使用，关闭网关窗口后不会保存。",22,51,435,28,14,Muted);
            var scheme=Place(form,new ComboBox {DropDownStyle=ComboBoxStyle.DropDownList,
                AccessibleName="代理协议"},20,94,152,30);
            if(dual) scheme.Items.AddRange(new object[]{"SOCKS5","HTTPS","HTTP Basic","HTTP"});
            else scheme.Items.Add("HTTPS");
            scheme.SelectedIndex=0;
            scheme.Enabled=dual;
            Txt(form,"代理端口",205,94,100,28,14,Ink);
            var remote=Place(form,new TextBox {Text=dual?"1080":"443",MaxLength=5,
                AccessibleName="固定代理端口"},306,94,150,28);
            Txt(form,"公网 IP",21,141,108,28,14,Ink);
            var ip=Place(form,new TextBox {MaxLength=64,AccessibleName="固定公网 IP"},137,141,319,30);
            var userLabel=Txt(form,"用户名（可选）",21,187,115,28,14,Ink);
            var user=Place(form,new TextBox {MaxLength=255,AccessibleName="用户名"},137,187,319,30);
            var passLabel=Txt(form,"密码（可选）",21,233,115,28,14,Ink);
            var password=Place(form,new TextBox {MaxLength=255,UseSystemPasswordChar=true,
                AccessibleName="代理密码"},137,233,319,30);
            var error=Txt(form,"",20,271,437,28,14,Danger);
            scheme.SelectedIndexChanged+=delegate {
                string suffix=scheme.Text=="HTTP Basic" ? "（必填）" : "（可选）";
                userLabel.Text="用户名"+suffix;
                passLabel.Text="密码"+suffix;
                error.Text="";
            };
            form.AcceptButton=Btn(form,"使用此代理",20,309,437,43,delegate {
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
            if(form.ShowDialog(this)==DialogResult.OK)ResetHint();
        }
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
        input.ForeColor=Ink;
        input.Text=guest ? Path.GetFileName(path) :
            Path.GetFileName(Path.GetDirectoryName(path)) + "  /  " + Path.GetFileName(path);
        input.SelectionStart=input.TextLength;
        input.ScrollToCaret();
        ResetHint();
    }
    void ShowState(string state, string detail, string stats) {
        phase=state;
        if(worker==null && start!=null) start.Text=state=="locked"?"重新验证并开启":"验证并开启";
        observe.Enabled=state=="online";
        switch(state) {
            case "checking": headline.Text = "正在检查隔离"; break;
            case "editing": headline.Text = "正在处理网卡"; break;
            case "deployed": headline.Text = "部署成功 · 未连接"; break;
            case "restored": headline.Text = "已恢复 · 未连接"; break;
            case "checked": headline.Text = "隔离通过 · 未开启"; break;
            case "starting": headline.Text = "正在验证链路"; break;
            case "connecting": headline.Text = "正在自动接线"; break;
            case "leasing": headline.Text = "等待来宾获取地址"; break;
            case "waiting": headline.Text = "等待地址 · 请连接网卡"; break;
            case "online": headline.Text = "网关已开启"; break;
            case "locked": headline.Text = "网关已关闭"; break;
            case "error": headline.Text = "未开启 · 需要检查"; break;
            default: headline.Text = "未开启"; break;
        }
        headline.ForeColor = state=="error" || state=="locked" ? Danger : Dark;
        if(state=="online") cableHint.Text="仅转发本轮网页连接。检测到多张网卡会关闭网关。";
        else if(state=="locked") cableHint.Text="保持关闭，手动重新验证通过后才会恢复转发。";
        else CableHint();
        details.Text=detail;
        metrics.Text=stats;
    }
    void Buttons(bool running) {
        recent.Enabled = !running && !choicesUnavailable;
        vmBox.Enabled = linkBox.Enabled = inspect.Enabled = autoConnect.Enabled = !running;
        recent.BackColor=running ? Tint : Color.FromArgb(39,81,72);
        deploy.BackColor=running ? Tint : Green;
        start.Enabled = !(running && editing);
        start.Text = running ? (browsingNodes?"关闭节点库":editing?"正在处理网卡…":checking?"取消检查":"立即断开"):"验证并开启";
        start.BackColor = running && !editing ? Danger : Green;
    }
    void Halt(bool notify) {
        // Revoke the whole process tree, even if a DNS or handshake is blocked.
        var old = worker;
        worker=null;
        if(lifetime!=null) {
            lifetime.Dispose();
            lifetime=null;
        }
        if(old!=null) old.Dispose();
        CloseFlows();
        editing=false;
        bool wasBrowsing=browsingNodes;
        browsingNodes=false;
        Buttons(false);
        if(notify) ShowState(checking?"idle":"locked",wasBrowsing?"节点库已关闭，当前选择保持不变。":
            checking?"本次检查已取消。":"已停止转发。虚拟网卡可能仍显示连接，重新开启前会再次验证。","");
        checking=false;
    }
    int? PreferredNetwork() {
        return network.SelectedIndex==0 ? (int?)null : int.Parse(network.Text.Substring(5));
    }
    void EditNetwork(bool undo) {
        if(worker!=null) return;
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
        if(worker!=null) return;
        if(vmx.Tag==null) {
            ShowState("error","请先选择虚拟机的 .vmx 配置文件。","");return;
        }
        int p=0;
        if(!checkOnly && mode.SelectedIndex==1 && (!int.TryParse(port.Text,out p) || p<1 || p>65535)) {
            ShowState("error","请填写 1 至 65535 的有效本机代理端口。","");port.Focus();return;
        }
        if(!checkOnly && mode.SelectedIndex==3 && selectedNode==null && node.Text.Trim().Length==0) {
            ShowState("error","请从节点库选择第一跳，或粘贴单节点链接。","");library.Focus();return;
        }
        if(!checkOnly && mode.SelectedIndex==0 && profile.Tag==null) {
            ShowState("error","请选择代理档案的 config.json。","");pickProfile.Focus();return;
        }
        if(!checkOnly && mode.SelectedIndex!=0 && fixedHop==null) {
            ShowState("error","请填写固定境外代理。","");configure.Focus();return;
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
            ShowState(editing?"editing":"checking","正在启动本次独立检查。","");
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
                BeginInvoke((Action)delegate { if(child==worker) Receive(message); });
            }
        } catch (IOException) {
        } catch (InvalidOperationException) {
        } finally {
            try {
                BeginInvoke((Action)delegate {
                    if(child!=worker) return;
                    bool wasEditing=editing;
                    Halt(false);
                    if(wasEditing && phase!="error" && phase!="deployed" && phase!="restored")
                        ShowState("error","网卡操作中断。请保持关机，重新执行相同操作或恢复网卡。","");
                    else if(!wasEditing && phase!="error" && phase!="locked" && phase!="checked")
                        ShowState("locked","控制进程已退出，网关已关闭。请重新检查。","");
                });
            } catch(InvalidOperationException) {}
        }
    }
    void Receive(string line) {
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
            if(state=="online" && startTime.Length==0) RecordStartup(message);
            if(state=="locked" || state=="error") Halt(false);
            if(state=="deployed" || state=="checked" || state=="waiting" || state=="connecting" || state=="leasing")
                network.SelectedItem="VMnet"+Convert.ToString(message["vmnet"]);
            if(state=="restored") network.SelectedIndex=0;
            string info=state=="online" ? String.Format("启动 {0}    心跳 {1}    活动 {2}",
                startTime,message["probes"],message["active"]) : "";
            if(state=="online") UpdateStats(message);
            ShowState(state,(string)message["detail"],info);
            if(state=="error" && message.ContainsKey("field")) {
                switch((string)message["field"]) {
                    case "fixed": configure.Focus(); break;
                    case "profile": pickProfile.Focus(); break;
                    case "port": port.Focus(); break;
                    case "node": node.Focus(); break;
                }
            }
        } catch(Exception) {
            Halt(false);
            ShowState("locked","无法获取有效状态，已停止网关转发。请重新检查。","");
        }
    }
    [STAThread] public static void Main() {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        using (var window = new Agentless()) Application.Run(window);
    }
}
