"""Read-only fixtures for the libvirt/systemd/nftables deployment adapter."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy import linux_host as host

IDENT = "11c7e54f-104b-437f-a78d-46c87ea4795b"
XML = ('<network><name>private</name><uuid>'+IDENT+'</uuid><bridge name="virbr9"/>'
       '<ip address="192.168.77.1" netmask="255.255.255.0"/></network>')
CFG = dict(interfaceAlias="virbr9", listenIp="192.168.77.1", guestIp="192.168.77.10",
           prefixLength=24, listenPort=18443)


class TopologyTests(unittest.TestCase):
    def test_only_native_isolated_xml(self):
        self.assertEqual(host._isolated(XML)["prefixLength"], 24)
        for tag in ('<forward mode="nat"/>', '<forward mode="route"/>', '<forward/>',
                    '<virtualport type="openvswitch"/>', '<ip family="ipv6" address="fd00::1" prefix="64"/>'):
            with self.subTest(tag=tag):
                self.assertIsNone(host._isolated(XML.replace("</network>", tag + "</network>")))

    def test_persistent_xml_must_match_runtime(self):
        def virsh(*args):
            if args[0] == "net-list":
                return IDENT
            return XML.replace("</network>", "<forward/></network>") if "--inactive" in args else XML
        with mock.patch.object(host, "_linux"), mock.patch.object(host, "_virsh", side_effect=virsh):
            self.assertEqual(host._interfaces(), [])

    def test_bridge_refuses_physical_or_non_tap_port(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bridge = root / "virbr9"
            (bridge / "bridge").mkdir(parents=True)
            (bridge / "brif").mkdir()
            (bridge / "brif" / "vnet3").touch()
            (root / "vnet3").mkdir()
            (root / "vnet3" / "tun_flags").write_text("0x1002")
            host._tap_only(root, "virbr9")
            (root / "vnet3" / "tun_flags").write_text("0x1001")
            with self.assertRaises(ValueError):
                host._tap_only(root, "virbr9")
            (root / "vnet3" / "tun_flags").write_text("0x1002")
            (root / "vnet3" / "device").mkdir()
            with self.assertRaises(ValueError):
                host._tap_only(root, "virbr9")

    def test_mismatch_route_or_wrong_prefix_fails(self):
        with mock.patch.object(host, "_interfaces", return_value=[host._isolated(XML)]), mock.patch.object(
                host, "_exec", return_value=SimpleNamespace(stdout=json.dumps([
                    {"flags":["UP"], "addr_info":[{"family":"inet","local":"192.168.77.1","prefixlen":16}]}
                ]))):
            with self.assertRaises(ValueError):
                host._live(CFG)

    def test_static_address_outside_dhcp(self):
        xml = XML.replace('netmask="255.255.255.0"/>', 'netmask="255.255.255.0"><dhcp>'
                          '<range start="192.168.77.3" end="192.168.77.25"/></dhcp></ip>')
        with mock.patch.object(host, "_interfaces", return_value=[host._isolated(xml)]):
            with self.assertRaisesRegex(ValueError, "DHCP"):
                host._live(CFG)

    def test_shell_metacharacters_and_bad_ranges_rejected(self):
        for patch in [dict(interfaceAlias='br0;bad'),dict(guestIp="192.168.77.255"),
                      dict(guestIp="192.168.78.6"),dict(listenPort=0)]:
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                host._cfg({**CFG, **patch})

    def test_enforcement_scoped_to_one_bridge_and_one_tuple(self):
        text = host._policy(host._cfg(CFG))
        self.assertIn('meta ibrname "virbr9" ether type ip ip saddr 192.168.77.10 ip daddr 192.168.77.1 tcp dport 18443 accept', text)
        self.assertIn('iifname "virbr9" ip saddr 192.168.77.10 ip daddr 192.168.77.1 tcp dport 18443 tcp flags & syn == syn socket mark 0x564d4701 ct mark set 0x564d4701 accept', text)
        self.assertIn('tcp flags & syn == 0 ct state established ct mark 0x564d4701 accept', text)
        self.assertNotIn('iifname "virbr9" ip saddr 192.168.77.10 ip daddr 192.168.77.1 tcp dport 18443 accept', text)
        self.assertIn('meta ibrname "virbr9" drop', text)
        self.assertIn('meta obrname "virbr9" drop', text)
        self.assertIn('iifname "virbr9" drop', text)
        self.assertIn('oifname "virbr9" drop', text)
        self.assertNotIn("flush ruleset", text)
        self.assertNotIn("policy drop", text)
        self.assertNotIn("masquerade", text)
        self.assertNotIn("ip6 accept", text)

    def test_effective_listener_overlap_and_ownership(self):
        def row(addr, owners):
            return f"LISTEN 0 128 {addr}:18443 *:* {owners}"
        own = 'users:(("python",pid=42,fd=5))'
        other = 'users:(("other",pid=73,fd=3))'
        for val in ("", row("192.168.77.1",own), row("[::]",own), row("127.0.0.1", other),
                    row("[::1]", other), row("[::ffff:127.0.0.1]", other)):
            host._port_owners(val,"192.168.77.1",18443,42)
        for addr in ("192.168.77.1","0.0.0.0","[::]","*", "[::ffff:192.168.77.1]","[::ffff:0.0.0.0]"):
            for owners in (other, "", 'users:(("shared",pid=42,fd=4),("other",pid=73,fd=5))',
                           'users:(("hidden"),("python",pid=42,fd=5))'):
                with self.subTest(addr=addr,owners=owners), self.assertRaises(ValueError):
                    host._port_owners(row(addr,owners),"192.168.77.1",18443,42)

    def test_never_hardens_unsupported_host(self):
        with mock.patch.object(host, "_root", side_effect=ValueError("no root")), mock.patch.object(host, "_exec") as cmd:
            self.assertFalse(host.harden_host(CFG)["ok"])
            cmd.assert_not_called()

    def test_drift_and_disabled_boot_unit_fail_audit(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            live = host._isolated(XML)
            paths = (directory/"guard.json", directory/"rules.nft", directory/"guard.service")
            paths[0].write_text(json.dumps(dict(id=host._ident(CFG), bridge="virbr9", config=CFG, uuid=IDENT, signature="known")))
            paths[1].write_text(host._policy(CFG))
            paths[2].write_text("unit")
            with mock.patch.object(host,"_root"), mock.patch.object(host,"_live",return_value=live), \
                 mock.patch.object(host,"_location",return_value=paths), mock.patch.object(host,"_secure"), \
                 mock.patch.object(host,"_unit",return_value="unit"), mock.patch.object(host,"_signature") as sig, \
                 mock.patch.object(host,"_exec") as call:
                sig.return_value="changed"
                self.assertFalse(host.audit_host(CFG)["ok"])
                sig.return_value="known"
                call.return_value=SimpleNamespace(stdout="disabled")
                self.assertFalse(host.audit_host(CFG)["ok"])
                def systemctl(_name, *args):
                    vals={"is-enabled":"enabled","is-active":"active"}
                    if args[0]=="show":
                        return SimpleNamespace(stdout=str(paths[2]) if "FragmentPath" in args else "")
                    return SimpleNamespace(stdout=vals[args[0]])
                call.side_effect=systemctl
                self.assertTrue(host.audit_host(CFG)["ok"])


if __name__ == "__main__":
    unittest.main()
