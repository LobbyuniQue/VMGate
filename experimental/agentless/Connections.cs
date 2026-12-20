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
            ShowState("locked","无法发送控制指令，已停止网关转发。请重新开启。","");
        }
    }
    void CloseFlows() {
        var old=flowForm;
        flowForm=null;
        if(old!=null)old.Close();
        table=null;count=empty=dnsLine=flowDetail=null;disconnect=null;
    }
    void ShowFlows() {
        if(worker==null || phase!="online")return;
        if(flowForm!=null){flowForm.Activate();return;}
        var f=Supplement("VMGate  ·  实时连接",846,505);
        flowForm=f;
        Txt(f,"实时连接",22,13,310,36,21,Dark,true);
        count=Txt(f,liveStats,339,16,484,30,15,Green,true);
        count.TextAlign=ContentAlignment.MiddleRight;
        Txt(f,timingLine,22,55,805,32,14,Muted);
        dnsLine=Txt(f,dnsStats,22,86,805,32,14,Ink);
        table=Place(f,new ListView{View=View.Details,FullRowSelect=true,MultiSelect=false,HideSelection=false,
            HeaderStyle=ColumnHeaderStyle.Nonclickable,BorderStyle=BorderStyle.FixedSingle,
            AccessibleName="当前和最近的网页连接"},22,124,802,259);
        table.Columns.Add("域名",Px(215));
        table.Columns.Add("目标 IP",Px(148));
        table.Columns.Add("端口",Px(54));
        table.Columns.Add("状态",Px(75));
        table.Columns.Add("建立耗时",Px(98));
        table.Columns.Add("上传",Px(90));
        table.Columns.Add("下载",Px(90));
        empty=Txt(f,"等待本次会话的网页连接…",24,222,796,50,16,Muted);
        empty.BackColor=Color.White;
        empty.TextAlign=ContentAlignment.MiddleCenter;
        empty.BringToFront();
        flowDetail=Txt(f,FlowHint,22,392,803,29,14,Muted);
        disconnect=Btn(f,"断开选中连接",478,441,162,42,delegate {
            if(table.SelectedItems.Count!=1 || !disconnect.Enabled)return;
            string token=(string)table.SelectedItems[0].Tag;
            if(token!=null) {
                disconnect.Enabled=false;
                WriteControl("x"+token+"\n");
            }
        });
        disconnect.Enabled=false;
        var stop=Btn(f,"关闭整个网关",652,441,172,42,delegate{Halt(true);});
        stop.BackColor=Danger;stop.ForeColor=Color.White;
        Txt(f,"应用可能自行重连。关闭此面板不影响网关。",22,444,448,35,14,Muted);
        table.SelectedIndexChanged+=delegate{if(!updating)UpdateSelection();};
        f.FormClosed+=delegate {
            if(flowForm==f) {
                flowForm=null;
                table=null;count=empty=dnsLine=flowDetail=null;disconnect=null;
                if(worker!=null)WriteControl("-");
                if(!IsDisposed)observe.Focus();
            }
        };
        f.Show(this);
        WriteControl("+");
    }
    void UpdateSelection() {
        if(disconnect==null)return;
        var row=table.SelectedItems.Count==1?table.SelectedItems[0]:null;
        disconnect.Enabled=row!=null && row.Tag!=null;
        flowDetail.Text=row==null?FlowHint:row.ToolTipText;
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
                row.ForeColor=state=="closed" || state=="disconnected"?Muted:row.Tag!=null?Green:Danger;
                table.Items.Add(row);
                if(id==selected)row.Selected=true;
            }
            empty.Visible=table.Items.Count==0;
            if(empty.Visible)empty.Text="本轮暂无网页连接。可以在来宾中打开一个网页。";
        } finally {
            table.EndUpdate();
            updating=false;
        }
        UpdateSelection();
    }
}
