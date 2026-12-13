// Local, offline release pair. No elevation, downloaded code or firewall changes.
using System;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Windows.Forms;

sealed class ReleaseSwitch {
    const string Portable = "VMGate-Windows-x64";
    internal const string Previous = "v1.2", CurrentRelease = "v1.3.1";
    const string PreviousZip = "715F3901B8E56E3CE71B5474216F56336DF459E94C90BECFBD983A599FC2CB34";
    const string CurrentZip = ReleasePin.Candidate;
    readonly string root, folder, profile, backups, stages;
    readonly Action<string,string> move;
    internal readonly string Install;

    internal ReleaseSwitch(string location, string userProfile, Action<string,string> moveDirectory) {
        var here = new DirectoryInfo(location);
        if (here.Name != CurrentRelease || here.Parent == null || here.Parent.Name != "04-发布" ||
                here.Parent.Parent == null || here.Parent.Parent.Name != "工作区" ||
                here.Parent.Parent.Parent == null || !Path.IsPathRooted(userProfile))
            throw new IOException("请在原发行目录中打开版本切换工具。");
        var work = here.Parent.Parent;
        string project = work.Parent.FullName;
        InspectPath(project);
        InspectPath(work.FullName);
        InspectPath(here.Parent.FullName);
        root = Path.Combine(project, "release");
        folder = here.FullName;
        stages = Path.Combine(work.FullName, "02-构建", CurrentRelease, "切换准备");
        backups = Path.Combine(project, "备份区", "05-切换前副本", CurrentRelease);
        InspectPath(root);
        InspectPath(folder);
        Install = Path.Combine(root, Portable);
        profile = userProfile;
        move = moveDirectory;
    }

    static void InspectPath(string name) {
        if ((File.GetAttributes(name) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("发现链接或重解析点，已停止切换。");
    }

    static void CheckFolders(string name, bool create) {
        // Check the base first. Never create a folder through a link.
        var dir = new DirectoryInfo(name);
        if (dir.Parent != null) CheckFolders(dir.Parent.FullName, create);
        if (create && !dir.Exists) dir.Create();
        if (dir.Exists || create) InspectPath(name);
    }

    static string Hash(Stream source) {
        using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(source)).Replace("-", "");
    }

    // Hash and read the very same open ZIP. Only pinned entries can become executable files.
    Dictionary<string,string> ReadBundle(string version, string stage) {
        string path = Path.Combine(version == CurrentRelease ? folder : root, Portable + ".zip");
        InspectPath(path);
        var files = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        using (var input = File.OpenRead(path)) {
            if (Hash(input) != (version == CurrentRelease ? CurrentZip : PreviousZip))
                throw new IOException(version + " 原始压缩包校验失败，已停止切换。");
            input.Position = 0;
            using (var zip = new ZipArchive(input, ZipArchiveMode.Read)) {
                foreach (var item in zip.Entries) {
                    if (!item.FullName.StartsWith(Portable + "/", StringComparison.Ordinal))
                        throw new IOException("压缩包目录无效。");
                    string rel = item.FullName.Substring(Portable.Length + 1).Replace('/', '\\');
                    if (Path.IsPathRooted(rel) || rel.Contains("..") || rel.Contains(":"))
                        throw new IOException("压缩包路径无效。");
                    using (var source = item.Open()) files.Add(rel, Hash(source));
                    if (stage != null) {
                        string dest = Path.GetFullPath(Path.Combine(stage, rel));
                        if (!dest.StartsWith(stage + "\\", StringComparison.OrdinalIgnoreCase))
                            throw new IOException("解压路径不在准备目录中。");
                        Directory.CreateDirectory(Path.GetDirectoryName(dest));
                        using (var source = item.Open())
                        using (var output = new FileStream(dest, FileMode.CreateNew, FileAccess.Write))
                            source.CopyTo(output);
                    }
                }
            }
        }
        return files;
    }

    static void InspectTree(string dir, string prefix, Dictionary<string,string> files,
                            HashSet<string> seen, bool allowCache) {
        InspectPath(dir);
        foreach (string entry in Directory.EnumerateFileSystemEntries(dir)) {
            InspectPath(entry);
            string rel = prefix + Path.GetFileName(entry);
            if (Directory.Exists(entry)) {
                string sub = rel + "\\";
                bool known = allowCache && (sub == @"app\__pycache__\" || sub == @"app\deploy\__pycache__\");
                foreach (string key in files.Keys)
                    if (key.StartsWith(sub, StringComparison.OrdinalIgnoreCase)) { known = true; break; }
                if (!known) throw new IOException("安装目录中有额外文件夹，请先保留并移出该文件夹。\n" + rel);
                InspectTree(entry, sub, files, seen, allowCache);
                continue;
            }
            if (allowCache && prefix.EndsWith(@"\__pycache__\", StringComparison.Ordinal) &&
                    rel.EndsWith(".pyc", StringComparison.OrdinalIgnoreCase)) continue;
            string expected;
            using (var source = File.OpenRead(entry)) {
                if (!files.TryGetValue(rel, out expected) || !seen.Add(rel) || Hash(source) != expected)
                    throw new IOException("发现额外文件或本地修改，已停止切换。\n" + rel);
            }
        }
    }

    static void Verify(string dir, Dictionary<string,string> files, bool allowCache) {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        InspectTree(dir, "", files, seen, allowCache);
        if (seen.Count != files.Count) throw new IOException("程序文件不完整，已停止切换。");
    }

    internal string Current() {
        CheckFolders(backups, false);
        if (!Directory.Exists(Install)) {
            if (File.Exists(Install) || !Directory.Exists(backups) || (Directory.GetDirectories(backups, "backup-" + Previous + "-*").Length == 0 &&
                    Directory.GetDirectories(backups, "backup-" + CurrentRelease + "-*").Length == 0))
                throw new IOException("未找到原安装目录，无法切换。");
            // A power loss between the two renames. Restore only from the pinned archive.
            ReadBundle(Previous, null);
            return "missing";
        }
        InspectPath(Install);
        string exe = Path.Combine(Install, "VMGate.exe");
        InspectPath(exe);
        string launcher;
        using (var source = File.OpenRead(exe)) launcher = Hash(source);
        string main = Path.Combine(Install, "app", "controller.py");
        InspectPath(Path.GetDirectoryName(main));
        InspectPath(main);
        string controller;
        using (var source = File.OpenRead(main)) controller = Hash(source);
        var previous = ReadBundle(Previous, null);
        var next = ReadBundle(CurrentRelease, null);
        foreach (string version in new [] {Previous, CurrentRelease}) {
            var files = version == CurrentRelease ? next : previous;
            if (launcher != files["VMGate.exe"] || controller != files[@"app\controller.py"]) continue;
            Verify(Install, files, true);
            return version;
        }
        throw new IOException("当前安装与这两个发行包都不匹配，已停止切换。");
    }

    FileStream Exclusive() {
        try {
            InspectPath(profile);
            if (File.Exists(Path.Combine(profile, "console.url.txt"))) throw new IOException();
            string lockPath = Path.Combine(profile, "instance.lock");
            if (File.Exists(lockPath)) InspectPath(lockPath);
            return new FileStream(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        } catch (IOException) {
            throw new IOException("请在 VMGate 控制台锁网并退出程序后重试。若上次异常退出，请先从原目录打开再正常退出。");
        }
    }

    internal string Apply(string expected) {
        using (Exclusive()) {
            string old = Current();
            if (old != expected) throw new IOException("安装状态已变动，请重新打开切换工具。");
            string id = DateTime.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N").Substring(0, 8);
            CheckFolders(stages, true);
            CheckFolders(backups, true);
            string stage = Path.Combine(stages, "stage-" + id);
            string backup = Path.Combine(backups, "backup-" + old + "-" + id);
            if (Directory.Exists(stage) || Directory.Exists(backup)) throw new IOException("准备目录已存在。");
            var files = ReadBundle(old == Previous ? CurrentRelease : Previous, stage);
            Verify(stage, files, false);
            if (Current() != old) throw new IOException("安装状态已变动，请检查原目录。");
            if (old != "missing") move(Install, backup);
            try {
                move(stage, Install);
            } catch {
                if (old != "missing") {
                    try { move(backup, Install); }
                    catch (IOException) { throw new IOException("无法自动恢复，请重新打开切换工具。原目录保留在\n" + backup); }
                }
                throw;
            }
            return old == "missing" ? "" : backup;
        }
    }
}

class SwitchWindow {
    [STAThread]
    static int Main(string[] args) {
        const string title = "VMGate  ·  本机版本切换";
        bool check = args.Length == 1 && args[0] == "--check";
        if (args.Length > 0 && !check) return 2;
        try {
            var swap = new ReleaseSwitch(AppDomain.CurrentDomain.BaseDirectory,
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "VMGate"),
                Directory.Move);
            string old = swap.Current();
            if (check) return old == ReleaseSwitch.Previous ? 0 : old == ReleaseSwitch.CurrentRelease ? 10 : 11;
            string question = old == "missing" ? "安装目录缺失。要从已校验的原始压缩包恢复 v1.2 吗？" :
                old == ReleaseSwitch.Previous ? "当前为 v1.2。要切换到 " + ReleaseSwitch.CurrentRelease + " 正式版吗？" :
                "当前为 " + ReleaseSwitch.CurrentRelease + " 正式版。要恢复 v1.2 旧版吗？";
            string note = "\n\n请先锁网并退出 VMGate。切换会保留当前程序副本、配置、回执和放行表。" +
                "防火墙规则保持原样。此工具只切换宿主程序。来宾降级需断线并先运行配套卸载包。切换后需要自己打开网关。\n" +
                (old == ReleaseSwitch.Previous ? "新版启用前需确认 VMware 来宾身份。" :
                 "旧版只读取原默认档案，不执行新版身份核对或体检锁定。请重新核对来宾与地区策略。") +
                "\n\n安装位置\n" + swap.Install;
            if (MessageBox.Show(question + note, title, MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                                MessageBoxDefaultButton.Button2) != DialogResult.Yes) return 0;
            string backup = swap.Apply(old);
            MessageBox.Show("版本已就绪。请从原目录打开 VMGate.exe，检查宿主隔离和上游后再开启网关。\n\n" +
                swap.Install + (backup.Length == 0 ? "" : "\n\n已保留切换前的目录\n" + backup) +
                "\n\n重新打开本工具即可切回。", title, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        } catch (Exception e) {
            if (!check) MessageBox.Show(e.Message, title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return 1;
        }
    }
}
