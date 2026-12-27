// Optional local shortcuts. Never serialize the launch request or credentials.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

public sealed partial class Agentless {
    sealed class Choice {
        public string Machine {get;set;}
        public string Profile {get;set;}
        public bool Auto {get;set;}
        public override string ToString() {
            return Path.GetFileName(Machine)+"     /     "+Path.GetFileName(Path.GetDirectoryName(Profile))+
                (Auto?"     ·     自动接线":"     ·     手动接线");
        }
    }
    const int ChoiceCount = 6;
    readonly string choicesPath;
    readonly List<Choice> choices = new List<Choice>();
    Button recent;
    bool choicesInvalid, choicesUnavailable;

    static bool LocalPath(string name, bool machine) {
        try {
            return !String.IsNullOrEmpty(name) && name.Length>3 && name.Length<2048 &&
                name[1]==':' && name[2]=='\\' &&
                String.Equals(Path.GetFullPath(name),name,StringComparison.OrdinalIgnoreCase) &&
                (machine? String.Equals(Path.GetExtension(name),".vmx",StringComparison.OrdinalIgnoreCase) :
                          String.Equals(Path.GetFileName(name),"config.json",StringComparison.OrdinalIgnoreCase));
        } catch(PathTooLongException) {return false;}
          catch(ArgumentException) {return false;}
          catch(NotSupportedException) {return false;}
    }
    void UseChoice(Choice item) {
        if(worker!=null || stopping!=null)return;
        mode.SelectedIndex=0;
        Choose(true,item.Machine);
        Choose(false,item.Profile);
        autoConnect.Checked=item.Auto;
        ShowState("idle","已选常用配置。请核对虚拟机和链路，手动点击“验证并开启”。","");
    }
    void LoadChoices() {
        try {
            var file=new FileInfo(choicesPath);
            if(file.Length>65536 || (file.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new InvalidDataException();
            byte[] data=ProtectedData.Unprotect(File.ReadAllBytes(choicesPath),null,DataProtectionScope.CurrentUser);
            var items=json.Deserialize<Choice[]>(Encoding.UTF8.GetString(data));
            if(items==null || items.Length>ChoiceCount)throw new InvalidDataException();
            foreach(var item in items) {
                if(item==null || !LocalPath(item.Machine,true) || !LocalPath(item.Profile,false))
                    throw new InvalidDataException();
            }
            choices.AddRange(items);
            if(choices.Count!=0)UseChoice(choices[0]);
        } catch(FileNotFoundException) {
            // First start with an existing settings folder.
        } catch(DirectoryNotFoundException) {
            // First start with no settings folder.
        } catch(UnauthorizedAccessException) {
            choicesUnavailable=true;
            recent.Enabled=false;
            ShowState("error","当前权限无法读取常用配置。请用原用户和原权限打开 VMGate，原记录会保留。","");
        } catch(Exception) {
            choices.Clear();
            choicesInvalid=true;
            ShowState("error","常用配置无法读取。可以手动选文件，或在“常用配置”中清空失效记录。","");
        }
    }
    bool SaveChoices(Form owner, List<Choice> next) {
        string tmp=null;
        try {
            if(next.Count==0) {
                File.Delete(choicesPath);
            } else {
                byte[] plain=Encoding.UTF8.GetBytes(json.Serialize(next));
                byte[] data=ProtectedData.Protect(plain,null,DataProtectionScope.CurrentUser);
                string parent=Path.GetDirectoryName(choicesPath);
                Directory.CreateDirectory(parent);
                string candidate=Path.Combine(parent,Path.GetRandomFileName());
                using(var stream=new FileStream(candidate,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                    tmp=candidate;
                    stream.Write(data,0,data.Length);stream.Flush(true);
                }
                if(File.Exists(choicesPath)) File.Replace(tmp,choicesPath,null);
                else File.Move(tmp,choicesPath);
            }
            choices.Clear();
            choices.AddRange(next);
            choicesInvalid=false;
            return true;
        } catch(Exception) {
            MessageBox.Show(owner,"未能写入常用配置。原虚拟机和代理档案不受影响。请核对当前用户目录权限。",
                "无法保存",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            return false;
        } finally {
            if(tmp!=null && File.Exists(tmp)) {
                try { File.Delete(tmp); } catch(IOException) {} catch(UnauthorizedAccessException) {}
            }
        }
    }

    Form Supplement(string caption,int width,int height) {
        var f=new Form();
        ui.Window(f,"VMGate  ·  "+caption,width,height,true);
        f.KeyPreview=true;
        f.KeyDown+=delegate(object sender,KeyEventArgs e) {
            if(e.KeyCode==Keys.Escape) {f.Close();e.Handled=true;}
        };
        return f;
    }
    void ShowChoices() {
        if(worker!=null || stopping!=null) return;
        using(var f=ChoicesWindow()) f.ShowDialog(this);
    }
    Form ChoicesWindow() {
        bool compact=ui.Area.Height<ui.Px(560);
        int height=compact?404:464, bottom=height-64;
        var f=Supplement("常用配置",712,height);
        ui.Txt(f,"常用配置",24,12,350,36,21,DesktopLayout.Ink,true);
        ui.Txt(f,"已保存 "+choices.Count+" / "+ChoiceCount,510,14,178,32,15,DesktopLayout.Accent,true)
            .TextAlign=ContentAlignment.MiddleRight;
        ui.Txt(f,"仅加密保存文件路径和接线偏好。下次预填首项，仍需手动验证并开启。",24,48,664,28,14,DesktopLayout.Muted);
        var list=ui.Place(f,new ListBox {AccessibleName="已保存的配置",IntegralHeight=false,
            BorderStyle=BorderStyle.FixedSingle,HorizontalScrollbar=true,ForeColor=DesktopLayout.Ink},
            24,88,664,bottom-220);
        var emptyList=ui.Txt(f,"",32,94,644,bottom-234,15,DesktopLayout.Muted);
        emptyList.TextAlign=ContentAlignment.MiddleCenter;
        list.Visible=choices.Count!=0;
        emptyList.Visible=choices.Count==0;
        emptyList.Text=choicesInvalid?"当前用户无法读取原记录。清空失效记录后可重新保存。":
            "尚未保存配置。请先在主窗口选择 .vmx 文件和 config.json。";
        ui.Txt(f,"虚拟机",24,bottom-120,80,28,14,DesktopLayout.Ink,true);
        var machinePath=ui.Readout(f,new TextBox(),"虚拟机完整路径",110,bottom-120,578);
        ui.Txt(f,"代理档案",24,bottom-82,80,28,14,DesktopLayout.Ink,true);
        var profilePath=ui.Readout(f,new TextBox(),"代理档案完整路径",110,bottom-82,578);
        var detail=ui.Txt(f,"",24,bottom-47,664,36,14,DesktopLayout.Muted);
        var add=ui.Btn(f,"保存当前组合",24,bottom,154,40,delegate {
            string machine=(string)vmx.Tag, saved=(string)profile.Tag;
            if(mode.SelectedIndex!=0 || !LocalPath(machine,true) || !LocalPath(saved,false)) {
                detail.ForeColor=DesktopLayout.Danger;
                detail.Text=mode.SelectedIndex==0 && machine!=null && saved!=null?
                    "文件路径过长或格式无效。请核对本机 .vmx 和 config.json 的路径。":
                    "请先在主窗口选择 .vmx 和 config.json。手填代理仅保留在当前窗口。";
                return;
            }
            var copy=new List<Choice>(choices);
            copy.RemoveAll(c=>String.Equals(machine,c.Machine,StringComparison.OrdinalIgnoreCase) &&
                              String.Equals(saved,c.Profile,StringComparison.OrdinalIgnoreCase));
            if(copy.Count==ChoiceCount) {
                detail.ForeColor=DesktopLayout.Danger;
                detail.Text="已保存 6 组，请先移除一组再保存。";
                return;
            }
            copy.Insert(0,new Choice{Machine=machine,Profile=saved,Auto=autoConnect.Checked});
            if(SaveChoices(f,copy)) {
                UseChoice(choices[0]);
                ShowState("idle","当前组合已保存，下次打开将预填。开启前仍会核对实际网卡及出口。","");
                f.Close();
            }
        });
        var remove=ui.Btn(f,choicesInvalid?"清空失效记录":"移除选中",190,bottom,140,40,delegate {
            if(list.SelectedIndex<0 && !choicesInvalid)return;
            if(MessageBox.Show(f,"只移除常用配置中的快捷记录，不会删除 VMX、代理档案或回退记录。继续吗？",
                "移除记录",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
            var copy=new List<Choice>(choices);
            if(list.SelectedIndex>=0)copy.RemoveAt(list.SelectedIndex);
            if(SaveChoices(f,copy)) f.Close();
        });
        remove.ForeColor=DesktopLayout.Danger;
        var use=ui.Btn(f,"选用",544,bottom,144,40,delegate {
            if(list.SelectedIndex<0)return;
            UseChoice(choices[list.SelectedIndex]);
            f.Close();
        });
        add.Enabled=!choicesInvalid;
        DesktopLayout.Emphasis(use,choices.Count>0?DesktopLayout.Accent:DesktopLayout.Line);
        Action describe=delegate {
            bool picked=list.SelectedIndex>=0;
            use.Enabled=picked;
            remove.Enabled=picked || choicesInvalid;
            var selected=picked?choices[list.SelectedIndex]:null;
            machinePath.Text=picked?selected.Machine:(string)vmx.Tag;
            profilePath.Text=picked?selected.Profile:mode.SelectedIndex==0?(string)profile.Tag:"";
            detail.ForeColor=DesktopLayout.Muted;
            detail.Text=picked?"路径可完整复制。选用后可在主窗口重新核对接线方式。":
                choicesInvalid?"清空快捷记录不会删除原文件。":"保存当前组合后，可在这里选择已有配置。";
        };
        list.SelectedIndexChanged+=delegate {describe();};
        list.DoubleClick+=delegate {if(use.Enabled)use.PerformClick();};
        foreach(var c in choices) list.Items.Add(c);
        if(list.Items.Count>0) list.SelectedIndex=0;
        describe();
        f.AcceptButton=use;
        f.ResumeLayout();
        return f;
    }
}
