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
        return !String.IsNullOrEmpty(name) && name.Length>3 && name.Length<2048 &&
            name[1]==':' && name[2]=='\\' &&
            String.Equals(Path.GetFullPath(name),name,StringComparison.OrdinalIgnoreCase) &&
            (machine? String.Equals(Path.GetExtension(name),".vmx",StringComparison.OrdinalIgnoreCase) :
                      String.Equals(Path.GetFileName(name),"config.json",StringComparison.OrdinalIgnoreCase));
    }
    void UseChoice(Choice item) {
        if(worker!=null)return;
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
        f.Font=Font;f.Text=caption;f.ForeColor=Ink;
        f.StartPosition=FormStartPosition.CenterParent;
        f.BackColor=Color.White;f.FormBorderStyle=FormBorderStyle.FixedDialog;
        f.MaximizeBox=f.MinimizeBox=f.ShowInTaskbar=false;
        f.AutoScaleMode=AutoScaleMode.None;f.AutoScroll=true;
        var bounds=Screen.FromControl(this).WorkingArea;
        f.ClientSize=new Size(Math.Min(Px(width),bounds.Width-Px(48)),Math.Min(Px(height),bounds.Height-Px(72)));
        return f;
    }
    void ShowChoices() {
        if(worker!=null)return;
        using(var f=Supplement("VMGate  ·  常用配置",620,443)) {
            Txt(f,"常用配置",22,13,340,36,21,Dark,true);
            Txt(f,"最多 6 组，只加密保存文件路径和接线偏好。下次预填首项，仍需手动开启。",22,52,580,30,14,Muted);
            var list=Place(f,new ListBox{AccessibleName="已保存的配置",IntegralHeight=false,
                BorderStyle=BorderStyle.FixedSingle,HorizontalScrollbar=true},22,96,576,165);
            var detail=Txt(f,"",22,273,576,89,14,Muted);
            var use=Btn(f,"选用",466,378,132,42,delegate {
                if(list.SelectedIndex<0)return;
                UseChoice(choices[list.SelectedIndex]);
                f.Close();
            });
            use.BackColor=Green;use.ForeColor=Color.White;
            var remove=Btn(f,choicesInvalid?"清空失效记录":"移除选中",185,378,139,42,delegate {
                if(list.SelectedIndex<0 && !choicesInvalid)return;
                if(MessageBox.Show(f,"只移除常用配置中的快捷记录，不会删除 VMX、代理档案或回退记录。继续吗？",
                    "移除记录",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.Yes)return;
                var copy=new List<Choice>(choices);
                if(list.SelectedIndex>=0)copy.RemoveAt(list.SelectedIndex);
                if(SaveChoices(f,copy)) f.Close();
            });
            var add=Btn(f,"保存当前组合",22,378,152,42,delegate {
                string machine=(string)vmx.Tag, saved=(string)profile.Tag;
                if(mode.SelectedIndex!=0 || !LocalPath(machine,true) || !LocalPath(saved,false)) {
                    detail.Text="请先在主窗口选择 .vmx 和 config.json。手填代理仅保留在当前窗口。";
                    return;
                }
                var copy=new List<Choice>(choices);
                copy.RemoveAll(c=>String.Equals(machine,c.Machine,StringComparison.OrdinalIgnoreCase) &&
                                  String.Equals(saved,c.Profile,StringComparison.OrdinalIgnoreCase));
                if(copy.Count==ChoiceCount) {
                    detail.Text="已保存 6 组，请先移除一组再保存。";return;
                }
                copy.Insert(0,new Choice{Machine=machine,Profile=saved,Auto=autoConnect.Checked});
                if(SaveChoices(f,copy)) {
                    UseChoice(choices[0]);
                    ShowState("idle","当前组合已保存，下次打开将预填。开启前仍会核对实际网卡及出口。","");
                    f.Close();
                }
            });
            add.Enabled=!choicesInvalid;
            Action describe=delegate {
                bool picked=list.SelectedIndex>=0;
                use.Enabled=picked;
                remove.Enabled=picked || choicesInvalid;
                if(!picked)detail.Text=choicesInvalid?"此用户无法读取原记录，清空后可以重新保存。":
                    "暂未保存组合。在主窗口选择 .vmx 与 config.json，再点这里的“保存当前组合”。";
                else {
                    var c=choices[list.SelectedIndex];
                    detail.Text="虚拟机    "+c.Machine+"\n链路        "+c.Profile;
                }
            };
            list.SelectedIndexChanged+=delegate{describe();};
            list.DoubleClick+=delegate{if(use.Enabled)use.PerformClick();};
            foreach(var c in choices) list.Items.Add(c);
            if(list.Items.Count>0)list.SelectedIndex=0;
            describe();
            f.AcceptButton=use;
            f.ShowDialog(this);
        }
    }
}
