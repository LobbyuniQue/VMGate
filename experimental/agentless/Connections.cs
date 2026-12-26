// Optional, non-modal connection view for the current worker only.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Text;
using System.Windows.Forms;

public sealed partial class Agentless {
    readonly Stopwatch elapsed = new Stopwatch();
    string startTime="", timingLine="", liveStats="", dnsStats="";
    TimeSpan onlineAt;
    Button observe, disconnect;
    Form flowForm;
    ListView table;
    Label count, empty, dnsLine, flowDetail;
    TextBox endpoint;
    readonly HashSet<string> disconnecting=new HashSet<string>();
    const string FlowHint="选择连接可查看首字节耗时和失败环节。最多显示 24 条网页连接，免 Guest 无法识别来宾进程。";
    bool updating;

    void RecordStartup(Dictionary<string,object> msg) {
        onlineAt=elapsed.Elapsed;
        startTime=onlineAt.TotalSeconds.ToString("0.0")+" 秒";
        var times=(Dictionary<string,object>)msg["timings"];
        timingLine=String.Format("隔离 {0} ms    上游 {1} ms    ",times["isolation"],times["upstream"]);
        timingLine+=times.ContainsKey("recheck") ?
            String.Format("接线前复核 {0} ms    接线 {1} ms",times["recheck"],times["connect"]) : "手动接线";
        if(times["dhcp"]!=null) timingLine+="    DHCP "+times["dhcp"]+" ms";
    }
    void UpdateStats(Dictionary<string,object> msg) {
        var pulse=(Dictionary<string,object>)msg["pulseHealth"];
        liveStats=String.Format("活动 {0}    解析成功 {1}    心跳通过 {2}    备用 {3}/{4}",
            msg["active"],msg["dns"],msg["probes"],pulse["reserved"],pulse["started"]);
        var health=(Dictionary<string,object>)msg["dnsHealth"];
        var up=elapsed.Elapsed-onlineAt;
        string ms=health["lastMs"]==null?"等待应答":health["lastMs"]+" ms";
        dnsStats=String.Format("在线 {0:00}:{1:00}:{2:00}    最近解析 {3}    重建尝试 {4}    解析失败 {5}    超时 {6}    预热失败 {7}    备用选用 {8}",
            (int)up.TotalHours,up.Minutes,up.Seconds,ms,health["reopens"],health["servfail"],health["timeouts"],
            health["warmFailures"],pulse["selected"]);
        if(flowForm!=null) {
            count.Text=liveStats;
            dnsLine.Text=dnsStats;
        }
    }
    void WriteControl(string value) {
        if(worker==null)return;
        try {
            var data=Encoding.ASCII.GetBytes(value);
            var input=worker.StandardInput.BaseStream;
            input.Write(data,0,data.Length);
            input.Flush();
        } catch(Exception) {
            Halt(false);
            ShowState("unknown","控制指令发送失败。已请求停止转发，请检查来宾网卡并重新验证。","");
        }
    }
    void CloseFlows() {
        var old=flowForm;
        flowForm=null;
        if(old!=null)old.Close();
        table=null;count=empty=dnsLine=flowDetail=null;endpoint=null;disconnect=null;
    }
    void ShowFlows() {
        if(worker==null || phase!="online")return;
        if(flowForm!=null){flowForm.Activate();return;}
        var f=FlowWindow();
        f.Show(this);
        WriteControl("+");
    }
    Form FlowWindow() {
        bool compact=ui.Area.Height<ui.Px(600);
        int height=compact?412:526, bottom=height-62;
        var f=Supplement("实时连接",848,height);
        flowForm=f;
        ui.Txt(f,"实时连接",24,10,174,36,21,DesktopLayout.Ink,true);
        count=ui.Txt(f,liveStats,206,12,618,32,15,DesktopLayout.Accent,true);
        count.TextAlign=ContentAlignment.MiddleRight;
        ui.Txt(f,timingLine,24,48,800,26,14,DesktopLayout.Muted);
        dnsLine=ui.Txt(f,dnsStats,24,74,800,40,14,DesktopLayout.Ink);
        table=ui.Place(f,new ListView {View=View.Details,FullRowSelect=true,MultiSelect=false,HideSelection=false,
            HeaderStyle=ColumnHeaderStyle.Nonclickable,BorderStyle=BorderStyle.FixedSingle,ShowItemToolTips=true,
            AccessibleName="当前和最近的网页连接"},24,120,800,bottom-206);
        table.Columns.Add("域名",ui.Px(192));
        table.Columns.Add("目标 IP",ui.Px(144));
        table.Columns.Add("端口",ui.Px(64));
        table.Columns.Add("状态",ui.Px(80));
        table.Columns.Add("建立耗时",ui.Px(108));
        table.Columns.Add("上传",ui.Px(94));
        table.Columns.Add("下载",ui.Px(94));
        empty=ui.Txt(f,"等待本次会话的网页连接…",30,(bottom+34)/2-6,782,42,15,DesktopLayout.Muted);
        empty.BackColor=DesktopLayout.Paper;
        empty.TextAlign=ContentAlignment.MiddleCenter;
        table.Visible=false;
        ui.Txt(f,"连接目标",24,bottom-76,88,28,14,DesktopLayout.Ink,true);
        endpoint=ui.Readout(f,new TextBox(),"选中连接的完整域名、目标 IP 和端口",118,bottom-76,706);
        flowDetail=ui.Txt(f,FlowHint,24,bottom-42,800,32,14,DesktopLayout.Muted);
        ui.Txt(f,"关闭面板不影响转发。断开单条连接后，应用可能重连。",24,bottom,446,40,14,DesktopLayout.Muted);
        disconnect=ui.Btn(f,"断开选中连接",478,bottom,162,40,delegate {
            if(table.SelectedItems.Count!=1 || !disconnect.Enabled)return;
            string token=(string)table.SelectedItems[0].Tag;
            if(token!=null && disconnecting.Add(token)) {
                disconnect.Enabled=false;
                disconnect.Text="正在断开…";
                WriteControl("x"+token+"\n");
            }
        });
        disconnect.Enabled=false;
        var stop=ui.Btn(f,"立即锁网",652,bottom,172,40,delegate {Halt(true);});
        stop.AccessibleDescription="停止整个网关的全部转发";
        DesktopLayout.Emphasis(stop,DesktopLayout.Danger);
        table.SelectedIndexChanged+=delegate {if(!updating)UpdateSelection();};
        f.FormClosed+=delegate {
            if(flowForm==f) {
                flowForm=null;
                table=null;count=empty=dnsLine=flowDetail=null;endpoint=null;disconnect=null;
                if(worker!=null)WriteControl("-");
                if(!IsDisposed)observe.Focus();
            }
        };
        f.ResumeLayout();
        return f;
    }
    void UpdateSelection() {
        if(disconnect==null) return;
        var row=table.SelectedItems.Count==1?table.SelectedItems[0]:null;
        bool pending=row!=null && row.Tag!=null && disconnecting.Contains(row.Name);
        disconnect.Enabled=row!=null && row.Tag!=null && !pending;
        disconnect.Text=pending?"正在断开…":"断开选中连接";
        flowDetail.Text=row==null?FlowHint:row.ToolTipText;
        string shown=row==null?"选中一条连接可核对完整目标":row.Text+"    "+row.SubItems[1].Text+"    端口 "+row.SubItems[2].Text;
        if(endpoint.Text!=shown) endpoint.Text=shown;
    }
    internal static string FlowTiming(Dictionary<string,object> data) {
        string timing=data["firstByteMs"]==null?"尚无记录":Convert.ToDouble(data["firstByteMs"]).ToString("0.#")+" ms";
        string stage;
        switch((string)data["stage"]) {
            case "dns":stage="域名解析";break;
            case "connect":stage="建立隧道";break;
            case "firstHop":stage="第一跳";break;
            case "secondHop":stage="第二跳";break;
            case "request":stage="请求检查";break;
            case "policy":stage="访问策略";break;
            case "ech":stage="加密主机名检查";break;
            case "transfer":stage="数据传输";break;
            default:stage=null;break;
        }
        return "隧道首字节 "+timing+(stage==null?"    建立耗时包含代理握手。":"    停止环节  "+stage)+
            "    HTTPS 首字节可能是握手数据。";
    }
    static string Volume(object size) {
        double n=Convert.ToDouble(size);
        if(n<1024)return n+" B";
        if(n<1048576)return (n/1024).ToString("0.#")+" KB";
        return (n/1048576).ToString("0.#")+" MB";
    }
    void RenderFlows(Dictionary<string,object> msg) {
        string selected=table.SelectedItems.Count==1?table.SelectedItems[0].Name:null;
        string session=(string)msg["session"];
        int top=table.TopItem==null?0:table.TopItem.Index;
        updating=true;
        table.BeginUpdate();
        try {
            table.Items.Clear();
            foreach(object item in (System.Collections.IEnumerable)msg["rows"]) {
                var data=(Dictionary<string,object>)item;
                string state=(string)data["state"];
                string text=state=="connecting"?"建立中":state=="active"?"传输中":state=="disconnected"?"已断开":
                    state=="closed"?"已结束":state=="blocked"?"已阻断":"失败";
                string id=session+"/"+Convert.ToString(data["id"]);
                var row=new ListViewItem(new string[]{(string)data["host"],(string)data["ip"]??"—",
                    Convert.ToString(data["port"]),text,data["connectMs"]==null?"—":
                    Convert.ToDouble(data["connectMs"]).ToString("0.#")+" ms",
                    Volume(data["uploaded"]),Volume(data["downloaded"])});
                row.Name=id;
                row.ToolTipText=FlowTiming(data);
                if(state=="connecting" || state=="active")row.Tag=id;
                row.ForeColor=state=="closed" || state=="disconnected"?DesktopLayout.Muted:
                    row.Tag!=null?DesktopLayout.Accent:DesktopLayout.Danger;
                table.Items.Add(row);
                if(id==selected) {row.Selected=true;row.Focused=true;}
            }
            disconnecting.RemoveWhere(id=>!table.Items.ContainsKey(id) || table.Items[id].Tag==null);
            table.Visible=table.Items.Count!=0;
            empty.Visible=table.Items.Count==0;
            if(empty.Visible)empty.Text="本轮暂无网页连接。可以在来宾中打开一个网页。";
        } finally {
            table.EndUpdate();
            if(top>0 && top<table.Items.Count) table.TopItem=table.Items[top];
            updating=false;
        }
        UpdateSelection();
    }
}
