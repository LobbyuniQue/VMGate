// Optional Windows guest tray app. Only answer queries about this guest's
// active TCP connections to its own VMGate proxy. No services or persistence.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

internal sealed class Observer
{
    // https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable
    [DllImport("iphlpapi.dll", SetLastError = false)]
    private static extern uint GetExtendedTcpTable([Out] byte[] buffer, ref int size,
        bool ordered, int family, int tableClass, uint reserved);

    private readonly IPAddress guest, gateway;
    private readonly int port;
    private readonly byte[] key;
    private volatile bool stopping;
    private static readonly bool Chinese =
        System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "zh";
    private static string TextFor(string zh, string en) { return Chinese ? zh : en; }
    private static readonly string Online = TextFor("已连接 · 正在识别应用", "Connected - reporting applications");
    private volatile string status = TextFor("正在连接网关", "Connecting to gateway");
    private readonly ManualResetEvent quit = new ManualResetEvent(false);
    private volatile TcpClient current;

    private static bool Private(IPAddress addr)
    {
        byte[] b = addr.GetAddressBytes();
        return b.Length == 4 && (b[0] == 10 || (b[0] == 192 && b[1] == 168) ||
            (b[0] == 172 && b[1] >= 16 && b[1] <= 31));
    }

    internal Observer(IPAddress local, IPAddress remote, int number, byte[] secret)
    {
        guest = local;
        gateway = remote;
        port = number;
        key = secret;
    }

    internal static Observer FromSettings(string[] settings)
    {
        if (settings.Length != 4) throw new InvalidDataException();
        var gateway = IPAddress.Parse(settings[0]);
        var guest = IPAddress.Parse(settings[1]);
        int port = Int32.Parse(settings[2]);
        if (!Private(gateway) || !Private(guest) || gateway.Equals(guest) || port < 1024 ||
            port > 65535 || settings[3].Length != 64) throw new InvalidDataException();
        byte[] key = new byte[32];
        for (int i = 0; i < key.Length; ++i) key[i] = Convert.ToByte(settings[3].Substring(2 * i, 2), 16);
        return new Observer(guest, gateway, port, key);
    }

    private static string Hex(byte[] bytes)
    {
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }

    private string Mac(string nonce, string direction, long seq, string body)
    {
        string message = nonce + "|" + direction + "|" +
            seq.ToString(System.Globalization.CultureInfo.InvariantCulture) + "|" + body;
        using (var h = new HMACSHA256(key)) return Hex(h.ComputeHash(Encoding.ASCII.GetBytes(message)));
    }

    private static bool Equal(string a, string b)
    {
        if (a.Length != b.Length) return false;
        int diff = 0;
        for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
        return diff == 0;
    }

    private static int NetPort(byte[] b, int offset) { return (b[offset] << 8) | b[offset + 1]; }

    internal string Lookup(string query, int ownPort)
    {
        if (query == "-") return "-";
        var wanted = new HashSet<int>();
        foreach (string value in query.Split(',')) {
            int n;
            if (!Int32.TryParse(value, out n) || n < 1 || n > 65535 || n == ownPort ||
                !wanted.Add(n) || wanted.Count > 64) throw new InvalidDataException();
        }
        // AF_INET, TCP_TABLE_OWNER_PID_ALL. The owner-PID record has six DWORDs.
        // Address bytes and the first two bytes of each port are in network order.
        int size = 0;
        uint rc = GetExtendedTcpTable(null, ref size, false, 2, 5, 0);
        byte[] table = null;
        for (int tries = 0; rc == 122 && tries < 3; ++tries) {
            if (size < 4 || size > 16 * 1024 * 1024) return "-";
            table = new byte[size];
            rc = GetExtendedTcpTable(table, ref size, false, 2, 5, 0);
        }
        if (rc != 0 || table == null) return "-";
        int count = BitConverter.ToInt32(table, 0);
        if (count < 0 || count > (table.Length - 4) / 24) return "-";
        uint local = BitConverter.ToUInt32(guest.GetAddressBytes(), 0);
        uint remote = BitConverter.ToUInt32(gateway.GetAddressBytes(), 0);
        List<string> result = new List<string>();
        // Windows may enumerate processes for every ProcessName read. Reuse only
        // within this one TCP snapshot. A later request must recheck the PID.
        var labels = new Dictionary<int, string>();
        for (int i = 0; i < count && wanted.Count != 0; ++i) {
            int at = 4 + i * 24;
            int source = NetPort(table, at + 8);
            if (!wanted.Contains(source) || BitConverter.ToInt32(table, at) != 5 ||
                BitConverter.ToUInt32(table, at + 4) != local ||
                BitConverter.ToUInt32(table, at + 12) != remote || NetPort(table, at + 16) != port) continue;
            int pid = BitConverter.ToInt32(table, at + 20);
            if (pid <= 0) continue;
            string label;
            if (!labels.TryGetValue(pid, out label)) {
                try {
                    using (var p = Process.GetProcessById(pid)) {
                        string name = p.ProcessName.Trim();
                        if (name.Length == 0) continue;
                        if (!name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) name += ".exe";
                        if (name.Length > 96 || Encoding.UTF8.GetByteCount(name) > 192) continue;
                        label = Convert.ToBase64String(Encoding.UTF8.GetBytes(name));
                        labels.Add(pid, label);
                    }
                } catch (Exception) { continue; } // The owner may already have exited.
            }
            result.Add(source + ":" + pid + ":" + label);
            wanted.Remove(source);
        }
        return result.Count == 0 ? "-" : String.Join(",", result);
    }

    private static string ReadLine(StreamReader reader)
    {
        StringBuilder line = new StringBuilder();
        while (line.Length < 512) {
            int c = reader.Read();
            if (c == '\n') return line.ToString();
            if (c < 32 || c > 126) throw new IOException();
            line.Append((char)c);
        }
        throw new InvalidDataException();
    }

    internal void Connect()
    {
        using (var client = new TcpClient(new IPEndPoint(guest, 0))) {
            current = client;
            client.NoDelay = true;
            client.ReceiveTimeout = 12000;
            client.SendTimeout = 3000;
            client.Connect(gateway, port);
            int ownPort = ((IPEndPoint)client.Client.LocalEndPoint).Port;
            using (NetworkStream stream = client.GetStream())
            using (var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, true))
            using (var writer = new StreamWriter(stream, Encoding.ASCII, 1024, true)) {
                writer.AutoFlush = true;
                byte[] random = new byte[16];
                using (var rng = RandomNumberGenerator.Create()) rng.GetBytes(random);
                string nonce = Hex(random);
                writer.Write("VMGATE-OBSERVER/1\r\nNonce: " + nonce + "\r\n\r\n");
                string server = ReadLine(reader);
                if (server.Length != 32) throw new InvalidDataException();
                nonce += server;
                for (long seq = 0; !stopping; ++seq) {
                    string message = ReadLine(reader);
                    if (message.Length < 66 || message[64] != ' ') throw new InvalidDataException();
                    string query = message.Substring(65);
                    if (!Equal(message.Substring(0, 64), Mac(nonce, "S", seq, query)) ||
                        (seq == 0 && query != "-")) throw new InvalidDataException();
                    string reply = Lookup(query, ownPort);
                    writer.Write(Mac(nonce, "C", seq, reply) + " " + reply + "\n");
                    status = Online;
                }
            }
        }
    }

    private void Worker()
    {
        int delay = 2;
        while (!stopping) {
            try { Connect(); }
            catch (Exception) { /* Reconnect to this exact IP and port only. */ }
            current = null;
            if (status == Online) delay = 2;
            status = TextFor("等待网关 · 请核对识别包", "Waiting for gateway - check pairing");
            if (quit.WaitOne(delay * 1000)) break;
            delay = Math.Min(15, delay + 3);
        }
    }

    private void Show()
    {
        using (var icon = new NotifyIcon())
        using (var menu = new ContextMenuStrip())
        using (var timer = new System.Windows.Forms.Timer()) {
            icon.Icon = SystemIcons.Information;
            var line = menu.Items.Add(status);
            line.Enabled = false;
            menu.Items.Add(TextFor("网关  ", "Gateway  ") + gateway + ":" + port).Enabled = false;
            menu.Items.Add(TextFor("退出应用识别", "Exit VMGate Observer"), null, delegate { Application.ExitThread(); });
            icon.ContextMenuStrip = menu;
            icon.Text = "VMGate · " + status;
            icon.Visible = true;
            icon.ShowBalloonTip(3500, TextFor("VMGate · 应用识别", "VMGate Observer"),
                TextFor("仅识别连接此网关的应用。右击托盘图标可退出。",
                        "Only apps using this gateway are identified. Right-click the tray icon to exit."), ToolTipIcon.Info);
            timer.Interval = 1000;
            timer.Tick += delegate { line.Text = status; icon.Text = "VMGate · " + status; };
            timer.Start();
            var thread = new Thread(Worker);
            thread.IsBackground = true;
            thread.Start();
            try { Application.Run(); }
            finally {
                stopping = true;
                quit.Set();
                TcpClient c = current;
                if (c != null) c.Close();
                icon.Visible = false;
            }
        }
    }

    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        bool created;
        using (var unique = new Mutex(true, @"Local\VMGate.WindowsObserver.v1", out created)) {
            if (!created) {
                MessageBox.Show(TextFor("已有应用识别组件正在运行。请从托盘退出后再打开新版。",
                    "VMGate Observer is running. Exit it from the tray before starting a new version."), "VMGate");
                return;
            }
            try {
                var app = FromSettings(File.ReadAllLines(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "observer.ini")));
                app.Show();
            } catch (Exception) {
                MessageBox.Show(TextFor("无法载入识别配置。请重新解压完整的 Windows 应用识别包。",
                    "Could not load the configuration. Extract the entire Windows Observer package."), "VMGate");
            }
        }
    }
}
