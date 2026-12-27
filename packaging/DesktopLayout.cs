using System;
using System.Drawing;
using System.Windows.Forms;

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
