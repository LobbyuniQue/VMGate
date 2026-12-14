// VMGate G7. Foreground-user tray application. No service, automatic startup,
// remote endpoint selection, command execution or firewall changes.
using System;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

internal sealed class G7Switch
{
    const string KeyPath = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const string OwnerName = "VMGateG7SwitchOwner";
    const int Interval = 440, TimeoutMs = 800, RestoreMs = 2200;
    readonly IPAddress guest, gateway;
    readonly string mac, endpoint, owner;
    readonly byte[] key;
    readonly ManualResetEvent quit = new ManualResetEvent(false);
    volatile string status = "正在检查来宾";

    static void Require(bool ok) { if (!ok) throw new InvalidDataException(); }
    static string Hex(byte[] bytes) { return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant(); }

    static bool IsHex(string value, int length)
    {
        if (value == null || value.Length != length) return false;
        foreach (char c in value)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        return true;
    }

    static IPAddress PrivateV4(string value)
    {
        IPAddress ip = IPAddress.Parse(value);
        byte[] b = ip.GetAddressBytes();
        Require(ip.ToString() == value && b.Length == 4 &&
            (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168)));
        return ip;
    }

    internal G7Switch(string[] lines)
    {
        Require(lines.Length == 5 && lines[0] == "VMGATE-G7-MODE-1");
        guest = PrivateV4(lines[1]);
        gateway = PrivateV4(lines[2]);
        mac = lines[3];
        Require(!guest.Equals(gateway) && IsHex(mac, 12) && mac != "000000000000" &&
                (Convert.ToByte(mac.Substring(0, 2), 16) & 1) == 0 && IsHex(lines[4], 64));
        key = new byte[32];
        for (int i = 0; i < key.Length; i++) key[i] = Convert.ToByte(lines[4].Substring(i * 2, 2), 16);
        endpoint = gateway + ":80";
        owner = Sign("G7|owner|" + guest + "|" + gateway + "|" + mac);
    }

    string Sign(string value)
    {
        using (var h = new HMACSHA256(key)) return Hex(h.ComputeHash(Encoding.ASCII.GetBytes(value)));
    }

    internal byte[] Request(string nonce, string challenge, string actual)
    {
        Require(IsHex(nonce, 32) && (challenge == "-" || IsHex(challenge, 32)) &&
                (actual == "transparent" || actual == "proxy" || actual == "blocked"));
        string text = "G7|poll|" + nonce + "|" + challenge + "|" + actual;
        return Encoding.ASCII.GetBytes("POST /_vmgate/v1/mode HTTP/1.1\r\nHost: " + gateway +
            "\r\nX-VMGate: " + text + "|" + Sign(text) + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    }

    internal string Reply(string text, string nonce, out string challenge)
    {
        string[] a = text.Split('|');
        Require(a.Length == 6 && a[0] == "G7" && a[1] == "mode" && a[2] == nonce &&
                IsHex(a[2], 32) && IsHex(a[3], 32) && (a[4] == "transparent" || a[4] == "proxy") &&
                IsHex(a[5], 64));
        string expected = Sign(text.Substring(0, text.Length - 65));
        int diff = 0;
        for (int i = 0; i < expected.Length; i++) diff |= expected[i] ^ a[5][i];
        Require(diff == 0);
        challenge = a[3];
        return a[4];
    }

    // One bounded HTTP/1.1 response per connection. No redirects, alternate
    // framing, decompression or OS proxy discovery. The total deadline also
    // bounds a peer that keeps delivering partial headers.
    internal static string ReadBody(Stream stream, Stopwatch elapsed)
    {
        byte[] b = new byte[2048];
        int n = 0, end = -1, size = -1;
        while (end < 0 || n < end + size) {
            int left = TimeoutMs - (int)elapsed.ElapsedMilliseconds;
            Require(left > 0 && n < b.Length);
            if (stream.CanTimeout) stream.ReadTimeout = left;
            int count = stream.Read(b, n, b.Length - n);
            Require(count > 0);
            int start = Math.Max(n - 3, 0);
            n += count;
            if (end >= 0) continue;
            for (int i = start; i <= n - 4; i++)
                if (b[i] == 13 && b[i+1] == 10 && b[i+2] == 13 && b[i+3] == 10) { end = i+4; break; }
            if (end < 0) continue;
            string[] lines = Encoding.ASCII.GetString(b, 0, end - 4).Split(new[] { "\r\n" }, StringSplitOptions.None);
            Require(lines[0] == "HTTP/1.1 200 OK");
            for (int i = 1; i < lines.Length; i++) {
                int sep = lines[i].IndexOf(':');
                Require(sep > 0);
                string name = lines[i].Substring(0, sep).ToLowerInvariant();
                foreach (char c in name) Require((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-');
                Require(name != "transfer-encoding" && name != "content-encoding");
                if (name == "content-length") {
                    int length;
                    Require(size < 0);
                    Require(Int32.TryParse(lines[i].Substring(sep+1).Trim(), NumberStyles.None,
                                          CultureInfo.InvariantCulture, out length));
                    Require(length > 0 && length <= 192);
                    size = length;
                }
            }
            Require(size > 0);
        }
        Require(n == end + size && elapsed.ElapsedMilliseconds <= TimeoutMs);
        for (int i = end; i < n; i++) Require(b[i] >= 33 && b[i] <= 126);
        return Encoding.ASCII.GetString(b, end, size);
    }

    string Exchange(string actual, ref string challenge, RandomNumberGenerator rng)
    {
        var random = new byte[16];
        rng.GetBytes(random);
        string nonce = Hex(random);
        byte[] request = Request(nonce, challenge, actual);
        var elapsed = Stopwatch.StartNew();
        using (var client = new TcpClient(new IPEndPoint(guest, 0))) {
            client.NoDelay = true;
            client.SendTimeout = 350;
            Require(client.ConnectAsync(gateway, 80).Wait(350));
            using (var stream = client.GetStream()) {
                stream.Write(request, 0, request.Length);
                return Reply(ReadBody(stream, elapsed), nonce, out challenge);
            }
        }
    }

    // Same IP Helper rows as link_guard.py. Check both families, including
    // on-link defaults that a list of configured gateway addresses can miss.
    [StructLayout(LayoutKind.Sequential)]
    struct Address { public ushort family, port; public uint a, b, c, d, e, f; }
    [StructLayout(LayoutKind.Sequential)]
    struct Route
    {
        public ulong luid;
        public uint index;
        public Address destination;
        public byte prefix;
        public Address next;
        public byte site;
        public uint valid, preferred, metric, protocol, flags, age, origin;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Table { public uint count; public Route first; }
    [DllImport("iphlpapi.dll")] static extern uint GetIpForwardTable2(ushort family, out IntPtr table);
    [DllImport("iphlpapi.dll")] static extern void FreeMibTable(IntPtr table);

    internal static bool NoDefaultRoutes(IntPtr table)
    {
        int count = Marshal.ReadInt32(table);
        if (count <= 0 || count > 65536) return false;
        int row = Marshal.OffsetOf(typeof(Table), "first").ToInt32();
        int family = Marshal.OffsetOf(typeof(Route), "destination").ToInt32();
        int length = Marshal.OffsetOf(typeof(Route), "prefix").ToInt32();
        int stride = Marshal.SizeOf(typeof(Route));
        for (int i = 0; i < count; ++i, row += stride) {
            short af = Marshal.ReadInt16(table, row + family);
            byte prefix = Marshal.ReadByte(table, row + length);
            if (prefix <= 1 || prefix > (af == 2 ? 32 : af == 23 ? 128 : 0)) return false;
        }
        return true;
    }

    bool Isolated()
    {
        int up = 0, ips = 0, dns = 0;
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces()) {
            if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            if (++up != 1 || Hex(nic.GetPhysicalAddress().GetAddressBytes()) != mac ||
                nic.Description.StartsWith("VMware Virtual Ethernet Adapter for VMnet", StringComparison.OrdinalIgnoreCase)) return false;
            IPInterfaceProperties props = nic.GetIPProperties();
            if (props.GatewayAddresses.Count != 0 || props.GetIPv4Properties().IsDhcpEnabled) return false;
            foreach (IPAddress d in props.DnsAddresses)
                if (d.AddressFamily == AddressFamily.InterNetwork && (++dns != 1 || !d.Equals(gateway))) return false;
            foreach (UnicastIPAddressInformation ip in props.UnicastAddresses) {
                if (ip.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                if (++ips != 1 || !guest.Equals(ip.Address) ||
                        ip.DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred) return false;
                byte[] mask = ip.IPv4Mask.GetAddressBytes(), a = guest.GetAddressBytes(), b = gateway.GetAddressBytes();
                if (mask[0] != 255) return false;
                for (int i = 0; i < 4; i++) if ((a[i] & mask[i]) != (b[i] & mask[i])) return false;
            }
        }
        if (up != 1 || ips != 1 || dns != 1) return false;
        IntPtr table;
        if (GetIpForwardTable2(0, out table) != 0 || table == IntPtr.Zero) return false;
        try { return NoDefaultRoutes(table); }
        finally { FreeMibTable(table); }
    }

    [DllImport("wininet.dll", SetLastError=true)]
    static extern bool InternetSetOption(IntPtr handle, int option, IntPtr buffer, int size);
    [DllImport("dnsapi.dll")] static extern bool DnsFlushResolverCache();

    static void RefreshDns()
    {
        try { DnsFlushResolverCache(); } catch (Exception) { /* Cache flush is best effort. */ }
    }

    static bool Notify()
    {
        bool changed = InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        bool refresh = InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
        RefreshDns();
        return changed && refresh;
    }

    // The marker is a keyed tag, never the key. It distinguishes our own
    // values (including an interrupted write) from a user-supplied proxy.
    internal enum Proxy { Other, Off, Marked, Staged, On }

    internal Proxy Classify(object enabled, object server, object pac, object bypass, object tag)
    {
        if (!(enabled is int) || !Empty(pac) || !Empty(bypass)) return Proxy.Other;
        if ((int)enabled == 0 && Empty(server)) {
            if (owner.Equals(tag)) return Proxy.Marked;
            // Reinstall clears proxy settings but can leave this app's old tag.
            // It cannot prove ownership after re-pairing. Only a new signed
            // request can replace it, and only while all settings remain off.
            if (tag == null || IsHex(tag as string, 64)) return Proxy.Off;
        }
        if (!owner.Equals(tag) || !endpoint.Equals(server)) return Proxy.Other;
        return (int)enabled == 1 ? Proxy.On : (int)enabled == 0 ? Proxy.Staged : Proxy.Other;
    }

    static bool Empty(object value) { return value == null || String.Empty.Equals(value); }
    static object Read(RegistryKey k, string name)
    {
        return k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }
    Proxy Inspect(RegistryKey k)
    {
        object tag = Read(k, OwnerName);
        if (tag != null && k.GetValueKind(OwnerName) != RegistryValueKind.String) return Proxy.Other;
        return Classify(Read(k,"ProxyEnable"), Read(k,"ProxyServer"), Read(k,"AutoConfigURL"),
                        Read(k,"ProxyOverride"), tag);
    }
    Proxy Current()
    {
        using (var k = Registry.CurrentUser.OpenSubKey(KeyPath)) return Inspect(k);
    }

    bool SetMode(bool useProxy)
    {
        // Re-read each precondition before the next write. Stop on manual edits.
        using (var k = Registry.CurrentUser.OpenSubKey(KeyPath, true)) {
            if (useProxy) {
                if (Inspect(k) != Proxy.Off) return false;
                k.SetValue(OwnerName, owner, RegistryValueKind.String);
                if (Inspect(k) != Proxy.Marked) return false;
                k.SetValue("ProxyServer", endpoint, RegistryValueKind.String);
                if (Inspect(k) != Proxy.Staged) return false;
                k.SetValue("ProxyEnable", 1, RegistryValueKind.DWord);
            } else {
                if (Inspect(k) == Proxy.On) k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                if (Inspect(k) == Proxy.Staged) k.DeleteValue("ProxyServer", false);
                if (Inspect(k) == Proxy.Marked) k.DeleteValue(OwnerName, false);
            }
        }
        return Notify() && Current() == (useProxy ? Proxy.On : Proxy.Off);
    }

    bool Restore()
    {
        try {
            Proxy state = Current();
            return state == Proxy.Off || (state != Proxy.Other && SetMode(false));
        }
        catch (Exception) { return false; }
    }

    void Worker()
    {
        string challenge = "-";
        var last = Stopwatch.StartNew();
        using (var rng = RandomNumberGenerator.Create()) {
            try {
                Restore();
                while (!quit.WaitOne(0)) {
                    var timer = Stopwatch.StartNew();
                    bool again = false;
                    try {
                        if (!Isolated()) {
                            challenge = "-";
                            Restore();
                            status = "请检查唯一网卡、地址、DNS 和默认路由";
                        } else {
                            Proxy current = Current();
                            string actual = current == Proxy.Off ? "transparent" : current == Proxy.On ? "proxy" : "blocked";
                            bool first = challenge == "-";
                            string wanted = Exchange(actual, ref challenge, rng);
                            if (quit.WaitOne(0)) break;
                            last.Restart();
                            if (actual == "blocked") {
                                status = "检测到其他代理设置，未接管";
                            } else if (wanted != actual) {
                                again = Isolated() && SetMode(wanted == "proxy");
                                if (!again) Restore();
                                status = again ? "正在确认模式" : "系统代理切换未通过";
                            } else {
                                if (first && actual == "transparent") RefreshDns();
                                again = first;
                                status = actual == "proxy" ? "系统代理已确认" : "透明网关已确认";
                            }
                        }
                    } catch (Exception) {
                        challenge = "-";
                        status = "等待宿主网关或核对配对";
                        if (last.ElapsedMilliseconds >= RestoreMs && !Restore())
                            status = "未更改已有代理，请核对设置";
                    }
                    int delay = again ? 35 : Math.Max(80, Interval - (int)timer.ElapsedMilliseconds);
                    if (quit.WaitOne(delay)) break;
                }
            } finally { Restore(); }
        }
    }

    void Show()
    {
        using (var icon = new NotifyIcon())
        using (var menu = new ContextMenuStrip())
        using (var timer = new System.Windows.Forms.Timer()) {
            icon.Icon = SystemIcons.Information;
            var line = menu.Items.Add(status);
            line.Enabled = false;
            menu.Items.Add("宿主网关  " + endpoint).Enabled = false;
            menu.Items.Add("退出并还原 G7", null, delegate { Application.ExitThread(); });
            icon.ContextMenuStrip = menu;
            icon.Visible = true;
            timer.Interval = 500;
            timer.Tick += delegate { line.Text = status; icon.Text = "VMGate G7 · " + status; };
            timer.Start();
            var thread = new Thread(Worker) { IsBackground = true };
            thread.Start();
            try { Application.Run(); }
            finally {
                quit.Set();
                thread.Join(3000);
                icon.Visible = false;
            }
        }
    }

    [STAThread]
    static void Main()
    {
        Application.EnableVisualStyles();
        bool created;
        using (var unique = new Mutex(true, @"Local\VMGate.G7.Switch.v1", out created)) {
            if (!created) {
                MessageBox.Show("G7 切换助手已运行，请查看系统托盘。", "VMGate G7");
                return;
            }
            try {
                string vendor = Registry.GetValue(@"HKEY_LOCAL_MACHINE\HARDWARE\DESCRIPTION\System\BIOS",
                                                    "SystemManufacturer", null) as string;
                if (!Environment.UserInteractive || vendor == null ||
                    !vendor.StartsWith("VMware", StringComparison.OrdinalIgnoreCase)) {
                    MessageBox.Show("仅支持已配对的 VMware 来宾。", "VMGate G7");
                    return;
                }
                string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "G7Switch.ini");
                Require(new FileInfo(path).Length <= 512);
                new G7Switch(File.ReadAllLines(path, Encoding.ASCII)).Show();
            } catch (Exception) {
                MessageBox.Show("请在来宾中完整解压 G7 切换助手和配对文件后再运行。", "VMGate G7");
            }
        }
    }
}
