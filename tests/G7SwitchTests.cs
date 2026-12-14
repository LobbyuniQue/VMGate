// Compile with experimental/G7Switch.cs /main:G7SwitchTests /target:exe.
// No system registry access, host network packets, UI, or proxy changes.
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

internal static class G7SwitchTests
{
    const string nonce = "0123456789abcdef0123456789abcdef";
    const string challenge = "fedcba9876543210fedcba9876543210";
    // Test vector with the bytes 00 through 1f, independent of any deployment.
    const string owner = "e08790d5934aa1997b253c0eab6b3738eb443d166ec8f5ec121c0d5c01aaac67";
    const string server = "192.168.77.1:80";
    static int assertions;

    static void Assert(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
        assertions++;
    }
    static void Reject(Action check, string message)
    {
        try { check(); }
        catch (InvalidDataException) { assertions++; return; }
        catch (FormatException) { assertions++; return; }
        throw new Exception(message);
    }
    static G7Switch Fixture(string guest="192.168.77.20", string mac="020000000001")
    {
        return new G7Switch(new[] { "VMGATE-G7-MODE-1", guest, "192.168.77.1", mac,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" });
    }
    static string Parse(string bytes)
    {
        using (var stream = new MemoryStream(Encoding.ASCII.GetBytes(bytes)))
            return G7Switch.ReadBody(stream, Stopwatch.StartNew());
    }
    static void Main()
    {
        Reject(delegate { Fixture("192.168.77.1"); }, "self");
        Reject(delegate { Fixture("127.0.0.1"); }, "local");
        Reject(delegate { Fixture("8.8.8.8"); }, "global");
        Reject(delegate { Fixture("192.168.77.020"); }, "ambiguous IP");
        Reject(delegate { Fixture("localhost"); }, "domain");
        Reject(delegate { Fixture("192.168.77.20", "010000000001"); }, "non-unicast");
        Reject(delegate { Fixture("192.168.77.20", "000000000000"); }, "all zero");
        Reject(delegate { Fixture("192.168.77.20", "02:00:00:00:00:01"); }, "noncanonical MAC");
        var app = Fixture();
        string expected = "POST /_vmgate/v1/mode HTTP/1.1\r\nHost: 192.168.77.1\r\nX-VMGate: G7|poll|" +
            nonce + "|-|transparent|4d2b13ec65aaf0ff458e6ba93229365d7f92fbede6bebd23cabfdcf47340fc1e" +
            "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        Assert(Encoding.ASCII.GetString(app.Request(nonce, "-", "transparent")) == expected, "poll signature");
        Reject(delegate { app.Request(nonce, "invalid", "proxy"); }, "challenge");
        Reject(delegate { app.Request(nonce, challenge, "wrong"); }, "mode");
        string prefix = "G7|mode|" + nonce + "|" + challenge + "|";
        string body = prefix + "proxy|e94f73b0b8ae9510ea2aad43a1148acc211c5f1c133ea0945849aa936f40886d";
        string packet = "HTTP/1.1 200 OK\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n" + body;
        string got;
        Assert(app.Reply(Parse(packet), nonce, out got) == "proxy" && got == challenge, "valid proxy reply");
        Assert(app.Reply(prefix + "transparent|22b7e8f6bc434347e4b8d80697c7d5333af8f61f0040f40ed84ea8312671f326",
                         nonce, out got) == "transparent", "valid transparent reply");
        Reject(delegate { app.Reply(body, challenge, out got); }, "nonce replay");
        Reject(delegate { app.Reply(body.Replace("proxy", "transparent"), nonce, out got); }, "modified reply");
        Reject(delegate { app.Reply(body.Replace("mode", "poll"), nonce, out got); }, "reflected request");
        Reject(delegate { app.Reply(prefix + "wrong|5edc503e8480d01804f922e68c119d55a5e8850cdb5b03b62d9820f680b7fe85",
                                    nonce, out got); }, "unexpected signed value");
        Reject(delegate { Parse(packet.Replace("200 OK", "302 Found")); }, "redirect");
        Reject(delegate { Parse(packet.Replace("Content-Length:", "Bad-Length:")); }, "no size");
        Reject(delegate { Parse(packet.Replace("Connection:", "Content-Length: 5\r\nConnection:")); }, "two lengths");
        Reject(delegate { Parse(packet.Replace("Connection: close", "Transfer-Encoding: chunked")); }, "transfer coding");
        Reject(delegate { Parse(packet.Remove(packet.Length - 1)); }, "short body");
        Reject(delegate { Parse(packet + "x"); }, "trailing byte");
        Reject(delegate { Parse(new string('a', 4096)); }, "unbounded header");

        Assert(app.Classify(0, null, null, null, null) == G7Switch.Proxy.Off, "G7 transparent");
        Assert(app.Classify(0, null, null, null, owner) == G7Switch.Proxy.Marked, "partial tag");
        Assert(app.Classify(0, server, null, null, owner) == G7Switch.Proxy.Staged, "partial server");
        Assert(app.Classify(1, server, null, null, owner) == G7Switch.Proxy.On, "owned proxy");
        Assert(app.Classify(1, server, null, null, null) == G7Switch.Proxy.Other, "untagged same proxy");
        Assert(app.Classify(1, "127.0.0.1:80", null, null, owner) == G7Switch.Proxy.Other, "manual change");
        Assert(app.Classify(1, server, "custom", null, owner) == G7Switch.Proxy.Other, "PAC");
        Assert(app.Classify(1, server, null, "local", owner) == G7Switch.Proxy.Other, "bypass");
        Assert(app.Classify(0, "127.0.0.1:80", null, null, null) == G7Switch.Proxy.Other, "saved settings");

        // Same guest and gateway, a different key. The old tag must never
        // allow a new pairing to take ownership of existing proxy settings.
        var paired = new G7Switch(new[] { "VMGATE-G7-MODE-1", "192.168.77.20", "192.168.77.1",
            "020000000001", "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100" });
        Assert(paired.Classify(0, null, null, null, owner) == G7Switch.Proxy.Off, "reinstalled");
        Assert(paired.Classify(0, "", "", "", owner) == G7Switch.Proxy.Off, "cleared");
        Assert(paired.Classify(1, null, null, null, owner) == G7Switch.Proxy.Other, "still enabled");
        Assert(paired.Classify(0, server, null, null, owner) == G7Switch.Proxy.Other, "old saved server");
        Assert(paired.Classify(1, server, null, null, owner) == G7Switch.Proxy.Other, "old active server");
        Assert(paired.Classify(0, "127.0.0.1:80", null, null, owner) == G7Switch.Proxy.Other, "user server");
        Assert(paired.Classify(0, null, "custom", null, owner) == G7Switch.Proxy.Other, "saved PAC");
        Assert(paired.Classify(0, null, null, "local", owner) == G7Switch.Proxy.Other, "saved bypass");
        Assert(paired.Classify("0", null, null, null, owner) == G7Switch.Proxy.Other, "wrong enabled type");
        foreach (object badTag in new object[] { "", owner.Substring(1), owner.ToUpperInvariant(),
                                                owner + "0", new byte[64], "g" + owner.Substring(1) })
            Assert(paired.Classify(0, null, null, null, badTag) == G7Switch.Proxy.Other, "invalid old tag");

        // Windows MIB_IPFORWARD_TABLE2 layout, with synthetic IPv4/IPv6 rows.
        IntPtr t = Marshal.AllocHGlobal(8 + 104 * 2);
        try {
            Marshal.WriteInt32(t, 2);
            Marshal.WriteInt16(t, 8 + 12, 2);
            Marshal.WriteInt16(t, 8 + 104 + 12, 23);
            Marshal.WriteByte(t, 8 + 40, 24);
            Marshal.WriteByte(t, 8 + 104 + 40, 64);
            Assert(G7Switch.NoDefaultRoutes(t), "valid routes");
            Marshal.WriteByte(t, 8 + 104 + 40, 0);
            Assert(!G7Switch.NoDefaultRoutes(t), "v6 default");
            Marshal.WriteByte(t, 8 + 104 + 40, 64);
            Marshal.WriteByte(t, 8 + 40, 0);
            Assert(!G7Switch.NoDefaultRoutes(t), "v4 default");
            Marshal.WriteByte(t, 8 + 40, 1);
            Assert(!G7Switch.NoDefaultRoutes(t), "split default");
        } finally { Marshal.FreeHGlobal(t); }
        Console.WriteLine("G7Switch: " + assertions + " checks passed.");
    }
}
