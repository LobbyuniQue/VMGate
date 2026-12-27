// Test-only entry point. The deployment binary never includes this file.
// No physical display, system DPI, browser, VMware or gateway is changed.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Kind = VMGateSetup.ActionKind;

// These identities exist only in this probe. The fixture injects the inspection
// and execution callbacks, never invoking Windows Installer or elevation.
internal static class ProductIdentity {
    internal const string Version="1.6.0", Code="fixture", Family="fixture-family";
}
internal static class Payload {
    internal const string Hash="fixture", Files="fixture";
    internal const int Count=1;
    internal const long Size=1;
}

internal sealed class NativeWindowsTests : Form {
    [DllImport("user32.dll",SetLastError=true)]
    static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
    [DllImport("user32.dll")]
    static extern IntPtr GetForegroundWindow();
    static string folder, sample;
    static DesktopLayout ui;

    // Display child HWNDs off-screen without activating them or using global input.
    protected override bool ShowWithoutActivation {get{return true;}}
    protected override CreateParams CreateParams {
        get {var p=base.CreateParams; p.ExStyle|=0x08000000;return p;} // WS_EX_NOACTIVATE
    }
    internal static void Require(bool result,string failure) {
        if(!result) throw new InvalidOperationException(sample+" "+failure);
    }
    internal static NativeWindowsTests Mount(Form f) {
        var host=new NativeWindowsTests {StartPosition=FormStartPosition.Manual,
            Location=new Point(-24000,-24000),ClientSize=f.Size,ShowInTaskbar=false,
            FormBorderStyle=FormBorderStyle.None,AutoScaleMode=AutoScaleMode.None};
        f.TopLevel=false;f.ShowInTaskbar=false;
        host.Controls.Add(f);
        host.Show();f.Show();Application.DoEvents();
        Require(GetForegroundWindow()!=host.Handle,"probe activated desktop");
        Require(f.Width<=ui.Area.Width && f.Height<=ui.Area.Height,"window outside working area");
        return host;
    }
    static IEnumerable<Control> Walk(Control c) {
        foreach(Control child in c.Controls) {
            if(!child.Visible) continue;
            yield return child;
            foreach(var nested in Walk(child))yield return nested;
        }
    }
    static void CheckText(Control c) {
        if(DesktopText.English && (c.FindForm() is VMGateSetup.Wizard || c is Button && c.Text.StartsWith("G")))
            Require(!c.Text.Any(ch=>ch>=0x4e00 && ch<=0x9fff),"unreadable fallback: "+c.Text);
        if(c.Text.Length==0 || c is TextBoxBase || c is ListBox || c is ListView) return;
        var flags=TextFormatFlags.NoPrefix|TextFormatFlags.WordBreak|TextFormatFlags.TextBoxControl;
        int padding=c is CheckBox || c is ComboBox?ui.Px(24):c is Button?ui.Px(8):0;
        int width=c.ClientSize.Width-padding;
        Size measured=TextRenderer.MeasureText(c.Text,c.Font,new Size(width,0),flags);
        Require(measured.Height<=c.ClientSize.Height+1 && measured.Width<=width+1,
            "text clips: "+c.Text+" "+measured+" in "+c.ClientSize);
    }
    internal static void CaptureWindow(Form f,string name,bool scrolled=false) {
        Application.DoEvents();
        Require(f.Visible && !f.HorizontalScroll.Visible && !f.VerticalScroll.Visible,"unexpected form scroll");
        Require(GetForegroundWindow()!=f.Parent.Handle,"interactive desktop was activated");
        foreach(var c in Walk(f)) {
            if(c.Parent is Panel && ((Panel)c.Parent).AutoScroll && scrolled) continue;
            Require(c.Parent.ClientRectangle.Contains(c.Bounds),"control outside parent: "+c.Name+" "+c.Text+" "+c.Bounds);
            CheckText(c);
        }
        string path=Path.Combine(folder,sample+"-"+name+".png");
        using(var image=new Bitmap(f.Width,f.Height)) {
            f.DrawToBitmap(image,new Rectangle(Point.Empty,image.Size));
            image.Save(path,ImageFormat.Png);
        }
        Console.WriteLine("  {0} {1}x{2}",name,f.Width,f.Height);
    }
    internal static void TabStops(Form f,params Control[] required) {
        var hit=new HashSet<Control>();
        Control current=null;
        while(f.SelectNextControl(current,true,true,true,false)) {
            current=f.ActiveControl;
            if(current==null || !hit.Add(current))break;
        }
        foreach(var c in required)
            Require(hit.Contains(c),"Tab did not reach "+c.GetType().Name+" "+c.AccessibleName+" "+c.Text);
    }
    static void SetupMatrix() {
        var upgrade=VMGateSetup.Decide("old","1.5.0",true,null);
        var repair=VMGateSetup.Decide(ProductIdentity.Code,ProductIdentity.Version,true,null);
        var busy=VMGateSetup.Decide("old","1.5.0",true,"vmgate-vmnet.exe");
        Require(upgrade.Kind==Kind.Upgrade && repair.Kind==Kind.Repair,"version selection");
        Require(VMGateSetup.Decide(null,"",false,null).Kind==Kind.Install,"clean install");
        Require(VMGateSetup.Decide(null,"",true,null).Kind==Kind.Blocked,"existing independent files");
        Require(VMGateSetup.Decide("bad","1.6.0",true,null).Kind==Kind.Blocked,"unrelated code");
        Require(VMGateSetup.Decide("new","1.10.0",true,null).Kind==Kind.Blocked,"downgrade");
        Require(VMGateSetup.Decide("bad","unknown",true,null).Kind==Kind.Blocked,"invalid version");
        Require(busy.Error==1618,"busy not blocked");
        int invoked=0;
        var state=busy;
        using(var wizard=new VMGateSetup.Wizard(ui,()=>state,action=>{
            if(action!=Kind.Upgrade) throw new InvalidOperationException();
            invoked++;
            return invoked==1 ? 1602 : 0;
        }))
        using(var host=Mount(wizard)) {
            TabStops(wizard,wizard.submit,wizard.cancel);
            CaptureWindow(wizard,"setup-busy");
            state=upgrade;
            wizard.submit.PerformClick();
            Require(invoked==0 && wizard.submit.Text==DesktopText.Pick("升级 VMGate","Upgrade"),"scan launched installation");
            CaptureWindow(wizard,"setup-upgrade");
            foreach(int expected in new[]{1602,0}) {
                wizard.submit.PerformClick();
                Require(!wizard.submit.Enabled && !wizard.cancel.Enabled,"duplicate submission");
                wizard.submit.PerformClick();
                var clock=Stopwatch.StartNew();
                while(!wizard.submit.Enabled && clock.ElapsedMilliseconds<2500) {
                    Application.DoEvents();System.Threading.Thread.Sleep(5);
                }
                Require(wizard.submit.Enabled && wizard.Result==expected,"unexpected completion");
                CaptureWindow(wizard,expected==1602?"setup-cancel":"setup-success");
            }
            Require(invoked==2 && wizard.submit.Text==DesktopText.Pick("完成","Finish"),"unexpected retry");
        }
        using(var wizard=new VMGateSetup.Wizard(ui,()=>repair,action=>action==Kind.Remove?0:87))
        using(var host=Mount(wizard)) {
            TabStops(wizard,wizard.submit,wizard.cancel,wizard.remove);
            CaptureWindow(wizard,"setup-repair");
            wizard.cancel.PerformClick();
            Require(!wizard.Visible && wizard.Result==1602,"user cancellation failed");
        }
    }
    static void EntryPoints(string label,DesktopLayout layout) {
        sample=label;ui=layout;
        Console.WriteLine("{0}, window constraint {1}, DPI {2}",sample,ui.Area,ui.Px(96));
        SetupMatrix();
        using(var wizard=new VMGateSetup.Wizard(ui,()=>VMGateSetup.Decide(null,"",false,null),a=>87))
        using(var host=Mount(wizard)) CaptureWindow(wizard,"setup-new");
        using(var selector=VMGateLauncher.Selector(ui))
        using(var host=Mount(selector)) {
            var routes=selector.Controls.OfType<Button>().ToArray();
            Require(routes.Length==3,"missing route");
            TabStops(selector,routes);
            CaptureWindow(selector,"launcher");
            foreach(var button in routes) {
                var expected=button.Text.StartsWith("G6")?DialogResult.OK:
                    button.Text.StartsWith("G7")?DialogResult.Yes:DialogResult.Retry;
                button.PerformClick();
                Require(selector.DialogResult==expected,"wrong route");
            }
            Console.WriteLine("  PASS keyboard traversal and G6/G7/agentless selection");
        }
    }
    static void Matrix(string label,DesktopLayout layout) {
        bool previous=DesktopText.English;
        try {
            DesktopText.English=true;
            foreach(var code in new[]{1602,1605,1618,1620,1638,1392,112,740,5,3010,1603})
                Require(!VMGateSetup.Explain(code).Any(ch=>ch>=0x4e00 && ch<=0x9fff),"unreadable error");
            EntryPoints(label+"-en",layout);
        } finally {DesktopText.English=previous;}
        EntryPoints(label,layout);
        var path=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,sample,"choices.dat");
        using(var main=new Agentless(path,ui))
        using(var host=Mount(main)) main.Exercise();
        using(var next=new Agentless(path,ui)) next.CheckReopen();
    }
    static void VerifyFlavor(string name,bool? expected) {
        bool? result=null;
        try {result=VMGateLauncher.HasKernel(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,name));}
        catch(InvalidDataException) {}
        Require(result==expected,"unexpected package acceptance "+name);
    }
    [STAThread] static int Main(string[] args) {
        if(args.Length==1 && args[0]=="--pipe-fixture") {
            // No forwarding or credentials. Only echo one test control line.
            Console.WriteLine(Console.ReadLine());
            Console.ReadLine();
            return 0;
        }
        try {
            bool virtual96=args[1]=="virtual96";
            if(virtual96 && SetThreadDpiAwarenessContext(new IntPtr(-1))==IntPtr.Zero)
                throw new InvalidOperationException("Cannot start a 96-DPI test thread");
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            folder=args[0];
            var current=DesktopLayout.Current();
            Console.WriteLine("Thread {0}, desktop {1}, working area {2}, DPI {3}",
                args[1],Screen.FromPoint(Cursor.Position).Bounds,current.Area,current.Px(96));
            if(virtual96) Require(current.Px(96)==96,"Windows did not supply 96 DPI");
            if(args[1]=="lite") {
                sample="lite";ui=current;
                using(var view=new Agentless(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"choices.dat"),ui))
                using(var host=Mount(view)) view.CheckLite();
                Console.WriteLine("PASS Lite unavailable kernel, explicit choice, preserved profile");
                return 0;
            }
            VerifyFlavor("lite",false);
            VerifyFlavor("full",true);
            foreach(var bad in new[]{"mixed","legacy-components","legacy-yaml","legacy-picker","legacy-html","wrong","incomplete","unmarked","folder-marker"})
                VerifyFlavor(bad,null);
            if(!virtual96) Matrix("desktop",current);
            if(current.Px(96)==96) Matrix("1366x768-100",new DesktopLayout(current.Scale,new Size(1366,720)));
            else if(current.Px(96)==144) {
                Matrix("1920x1080-150",new DesktopLayout(current.Scale,new Size(1920,1008)));
                Matrix("1366x768-150",new DesktopLayout(current.Scale,new Size(1366,696)));
            }
            Console.WriteLine("PASS native controls, navigation, package guards, state and pipe fixtures");
            return 0;
        } catch(Exception error) {
            Console.Error.WriteLine(error.ToString());
            return 1;
        }
    }
}

public sealed partial class Agentless {
    const string Machine=@"C:\VMGate Demo\网络测试\Windows 11.vmx";
    const string Profile=@"C:\VMGate Demo\固定链路\config.json";
    static void Test(bool result,string failure) {NativeWindowsTests.Require(result,failure);}
    static void Shot(Form f,string name,bool scroll=false) {NativeWindowsTests.CaptureWindow(f,name,scroll);}
    static Button ActionButton(Form f,string caption) {
        return f.Controls.OfType<Button>().Single(b=>b.Text==caption);
    }
    void Feed(object state) {Receive(json.Serialize(state));}
    internal void CheckLite() {
        Test(mode.Items.Count==3 && !library.Visible,"Lite exposed the managed kernel");
        Choose(true,Machine);Choose(false,Profile);
        Feed(new {phase="error",field="profile",detail="未找到匹配的 Mihomo 内核。请使用完整版或选择外部代理。"});
        Test(phase=="error" && problem==mode && mode.SelectedIndex==0,"Lite changed the route");
        fix.PerformClick();
        Test(mode.SelectedIndex==0 && profile.Text==Profile && worker==null,"repair silently changed the profile");
        Shot(this,"missing-kernel");
        mode.SelectedIndex=1;
        Test(port.Visible && !library.Visible && worker==null,"external proxy was not available");
        mode.SelectedIndex=0;
        Test(profile.Text==Profile && !File.Exists(choicesPath),"profile was overwritten");
    }
    internal void CheckReopen() {
        Test(choices.Count==2 && vmx.Text==Machine && profile.Text==Profile && autoConnect.Checked,
            "encrypted shortcut did not restore the first choice");
        Test(worker==null && phase=="idle","shortcut triggered a connection");
    }
    internal void Exercise() {
        Test(mode.Items.Count==4 && worker==null && !File.Exists(choicesPath),"unexpected startup");
        NativeWindowsTests.TabStops(this,recent,vmx,pickMachine,deploy,mode,profile,pickProfile,autoConnect,inspect,options,start);
        Shot(this,"main");
        start.PerformClick();
        Test(phase=="error" && problem==pickMachine && worker==null,"missing VMX did not block opening");
        options.PerformClick();
        Test(advanced.Visible && sheet.VerticalScroll.Visible && start.Enabled,"advanced panel");
        Test(sheet.ClientRectangle.Contains(advanced.Bounds),"advanced controls clipped on expansion "+advanced.Bounds);
        NativeWindowsTests.TabStops(this,network,restore,start);
        Test(sheet.ClientRectangle.Contains(advanced.Bounds),"advanced controls clipped "+advanced.Bounds+" rect "+sheet.ClientRectangle);
        Shot(this,"advanced",true);
        network.SelectedIndex=2;
        options.PerformClick();
        Test(!advanced.Visible && PreferredNetwork()==4 && options.Text.Contains("VMnet4"),"collapsed setting was lost");
        using(var f=ChoicesWindow())
        using(var host=NativeWindowsTests.Mount(f)) {
            ActionButton(f,"保存当前组合").PerformClick();
            Test(!File.Exists(choicesPath) && !ActionButton(f,"选用").Enabled,"empty shortcut accepted");
            Shot(f,"choices-empty");
        }
        string longPath=@"D:\虚拟机测试资料\"+String.Concat(Enumerable.Repeat(@"完整路径演练0123456789\",12));
        Choose(true,longPath+"测试机.vmx");
        start.PerformClick();
        Test(problem==pickProfile && worker==null,"profile not required");
        string legacy=longPath+new string('a',110)+@"\config.json";
        Choose(false,legacy);
        Test(profile.Text==legacy,"long display path was truncated");
        LocalPath(legacy,false); // Classic .NET may reject > MAX_PATH, but must never throw in a click handler.
        Choose(false,longPath+new string('a',1900)+@"\config.json");
        using(var f=ChoicesWindow())
        using(var host=NativeWindowsTests.Mount(f)) {
            ActionButton(f,"保存当前组合").PerformClick();
            Test(!File.Exists(choicesPath) && f.Controls.OfType<Label>().Any(l=>l.Text.Contains("路径过长")),
                "invalid path did not produce an actionable error");
        }
        Choose(false,longPath+"config.json");
        autoConnect.Checked=false;
        foreach(var box in new[]{vmx,profile}) {
            box.SelectAll();
            Test(box.SelectedText==(string)box.Tag && box.TextLength>200,"path cannot be reviewed intact");
        }
        using(var f=ChoicesWindow())
        using(var host=NativeWindowsTests.Mount(f)) ActionButton(f,"保存当前组合").PerformClick();
        Test(File.Exists(choicesPath),"encrypted shortcut not saved");
        Choose(true,Machine);Choose(false,Profile);autoConnect.Checked=true;
        using(var f=ChoicesWindow())
        using(var host=NativeWindowsTests.Mount(f)) ActionButton(f,"保存当前组合").PerformClick();
        using(var f=ChoicesWindow())
        using(var host=NativeWindowsTests.Mount(f)) {
            var list=f.Controls.OfType<ListBox>().Single();
            var use=ActionButton(f,"选用");
            NativeWindowsTests.TabStops(f,list,use,ActionButton(f,"移除选中"),ActionButton(f,"保存当前组合"));
            Test(list.Items.Count==2,"shortcut count");
            Shot(f,"choices");
            list.SelectedIndex=1;
            foreach(var path in f.Controls.OfType<TextBox>()) {
                path.SelectAll();
                Test(path.SelectedText.StartsWith(longPath),"shortcut path is incomplete");
            }
            Shot(f,"choices-long");
            use.PerformClick();
            Test(vmx.Text.StartsWith(longPath) && !autoConnect.Checked && worker==null,"shortcut applied incorrectly");
        }
        UseChoice(choices[0]);
        Console.WriteLine("  PASS saved shortcuts, complete paths, validation and explicit selection");
        Feed(new {phase="deployed",detail="部署演练",vmnet=19});
        Test(phase=="deployed" && PreferredNetwork()==19 && !observe.Enabled,"deployed incorrectly became online");
        Feed(new {phase="restored",detail="恢复演练"});
        Test(PreferredNetwork()==null && phase=="restored","restore retained the wrong VMnet");
        mode.SelectedIndex=1;port.Text="65536";
        start.PerformClick();
        Test(problem==port && worker==null,"invalid port");
        port.Text="8001";start.PerformClick();
        Test(problem==configure && worker==null,"missing second hop");
        using(var f=ProxyWindow())
        using(var host=NativeWindowsTests.Mount(f)) {
            var protocol=f.Controls.OfType<ComboBox>().Single();
            var address=f.Controls.OfType<TextBox>().Single(b=>b.AccessibleName=="固定公网 IP");
            var password=f.Controls.OfType<TextBox>().Single(b=>b.AccessibleName=="代理密码");
            var apply=ActionButton(f,"使用此代理");
            NativeWindowsTests.TabStops(f,protocol,address,password,apply);
            Test(password.UseSystemPasswordChar && protocol.Items.Count==4,"fixed proxy choices or password masking");
            protocol.SelectedItem="HTTP Basic";
            address.Text="127.0.0.1";
            apply.PerformClick();
            Test(fixedHop==null && f.Controls.OfType<Label>().Any(l=>l.Text.Contains("规范的固定公网 IP")),
                "loopback did not block proxy selection");
            address.Text="192.0.2.2";apply.PerformClick();
            Test(fixedHop==null && f.Controls.OfType<Label>().Any(l=>l.Text.Contains("HTTP Basic 需要")),
                "missing credentials did not block HTTP Basic");
            Shot(f,"fixed-proxy");
        }
        mode.SelectedIndex=2;
        Test(configure.Visible && !port.Visible && !library.Visible,"single-hop layout");
        mode.SelectedIndex=3;
        NativeWindowsTests.TabStops(this,node,library,configure,start);
        start.PerformClick();
        Test(problem==library && worker==null,"missing node did not block opening");
        node.Text="placeholder";
        Feed(new {phase="error",detail="第一跳代理验证失败。请检查链路后重新开启。",failedStage="firstHop"});
        Test(problem==node && fix.Visible && worker==null,"first-hop error target");
        fix.PerformClick();
        Test(node.SelectionLength==node.TextLength,"first-hop action did not select the field");
        browsingNodes=true;
        Feed(new {phase="selected",name="演练节点 02",id="00000000000000000000000000000002"});
        Shot(this,"managed");
        Feed(new {phase="error",detail="第一跳代理验证失败，未操作 VMnet。连接超时，请检查链路。",failedStage="firstHop"});
        Test(problem==library && fix.Visible && !observe.Visible,"selected node has no repair action");
        Shot(this,"first-hop");
        Feed(new {phase="locked",detail="第二跳拒绝认证，请检查凭据。",cause="secondHop.auth"});
        Test(problem==configure && phase=="locked","second-hop error target");
        Feed(new {phase="error",detail=String.Concat(Enumerable.Repeat("测试用长错误消息。",18)),field="fixed"});
        Test(details.ScrollBars==ScrollBars.Vertical && details.TextLength>140,"long status cannot scroll");
        Console.WriteLine("  PASS deployment and restore messages, proxy validation, first/second-hop targets");
        mode.SelectedIndex=0;
        CheckCommands();
        CheckControlLoss();
        Console.WriteLine("  PASS real fixture pipe, targeted disconnect, stale state, recovery, job exit and EOF");
        Feed(new {phase="unsupported",detail="unknown phase"});
        Test(phase=="unknown" && !observe.Enabled,"unsupported phase reported success");
        Receive("not JSON");
        Test(phase=="unknown" && !observe.Enabled && !headline.Text.Contains("锁定"),"bad data reported a lock");
        Shot(this,"unknown");
    }
    void Online() {
        Feed(new {phase="online",detail="来宾 192.0.2.100    DNS 192.0.2.1    出口 演练",probes=12,active=2,dns=9,
            timings=new {isolation=39,upstream=531,recheck=242,connect=138,dhcp=200},
            pulseHealth=new {reserved=2,started=12,selected=1},
            dnsHealth=new {lastMs=13,reopens=0,servfail=1,timeouts=0,warmFailures=0}});
    }
    void Rows() {
        Feed(new {phase="flows",session="0123456789abcdef01234567",
            rows=Enumerable.Range(1,24).Select(i=>new {
                id=i,host=i==2?new string('a',62)+"."+new string('b',62)+".example.test":"demo-"+i+".example.test",
                ip="192.0.2."+i,port=443,state=i==1?"active":i==2?"blocked":"closed",
                connectMs=i*3,firstByteMs=i*8,stage=i==2?"policy":null,uploaded=391,downloaded=i*4608
            }).ToArray()});
    }
    Process EchoChild() {
        var info=new ProcessStartInfo(Application.ExecutablePath,"--pipe-fixture") {
            UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,CreateNoWindow=true};
        return Process.Start(info);
    }
    void CheckControlLoss() {
        using(var child=EchoChild()) {
            lifetime=new Lifetime();
            try {
                lifetime.Add(child);worker=child;Buttons(true);
                Online();
                child.StandardInput.WriteLine("{\"phase\":\"flows\"}");
                child.StandardInput.WriteLine();
                Test(child.WaitForExit(3000),"fixture pipe failed to close");
                ReadWorker(child);
                Application.DoEvents();
                Test(worker==null && phase=="unknown" && !observe.Enabled && metrics.Text.Contains("未确认"),
                     "worker EOF retained a previous success or claimed a lock");
                Shot(this,"lost-control");
            } finally {if(lifetime!=null) Halt(false);}
        }
    }
    void CheckCommands() {
        // Attach only our echo fixture, never the gateway's real process entry point.
        using(var child=EchoChild()) {
            try {
                lifetime=new Lifetime();lifetime.Add(child);
                worker=child;elapsed.Restart();Buttons(true);
                Feed(new {phase="leasing",detail="等待本轮租约。",vmnet=19});
                Test(!observe.Enabled && start.Text=="立即锁网","premature online display");
                ReceiveAt("{\"phase\":\"online\"}",elapsed.ElapsedMilliseconds-6000);
                Test(phase=="unknown" && worker==child && !observe.Enabled,"delayed status became visible");
                Online();
                Test(phase=="online" && observe.Enabled && !mode.Enabled,"online report");
                Shot(this,"online");
                using(var f=FlowWindow())
                using(var host=NativeWindowsTests.Mount(f)) {
                    Feed(new {phase="flows",session="0123456789abcdef01234567",rows=new object[0]});
                    Shot(f,"flows-empty");
                    Rows();
                    Test(table.Items.Count==24,"flow count");
                    table.Items[1].Selected=true;
                    Test(!disconnect.Enabled && endpoint.Text.Length>128 && flowDetail.Text.Contains("访问策略"),"policy rejection detail");
                    table.Items[0].Selected=true;
                    Rows();
                    NativeWindowsTests.TabStops(f,table,endpoint,disconnect,ActionButton(f,"立即锁网"));
                    Test(disconnect.Enabled,"active flow not selectable");
                    Shot(f,"flows");
                    disconnect.PerformClick();
                    var line=child.StandardOutput.ReadLineAsync();
                    Test(line.Wait(2000) && line.Result=="x0123456789abcdef01234567/1","wrong disconnect command");
                    Rows();
                    Test(!disconnect.Enabled && worker==child,"duplicate disconnect or whole gateway stopped");
                    lastReport=elapsed.ElapsedMilliseconds-6000;
                    CheckStatus();
                    Test(phase=="unknown" && !observe.Enabled && flowForm==null && worker==child,
                        "stale online result or stale connections");
                }
                Online();
                Test(phase=="online" && observe.Enabled,"fresh report not accepted");
                start.PerformClick();
                Test(phase=="confirming" && !start.Enabled,"unconfirmed lock was presented as final");
                Test(child.WaitForExit(3000),"test child did not exit");
                CheckStatus();
                Test(phase=="locked" && !observe.Enabled && start.Enabled,"confirmed manual lock missing");
                Shot(this,"locked");
            } finally {
                if(worker!=null) Halt(false);
                if(stopping==null && phase!="locked") {
                    try {if(!child.HasExited) child.Kill();} catch(InvalidOperationException) {}
                }
            }
        }
    }
}
