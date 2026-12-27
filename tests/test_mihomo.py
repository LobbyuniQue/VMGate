"""No system proxy, VM, live endpoint or imported credentials required."""
import asyncio
import base64
from dataclasses import replace
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import changes
import controller
import core
import mihomo
import node_import
import settings
from experimental.agentless import __main__ as ui, gateway
from test_control import configured, FakeDeploy, FakeEngine
from test_expiry import enroll


NODE = "trojan://sample-secret@1.1.1.1:443?security=tls&type=tcp&sni=example.org#test"
UID = "00112233-4455-4677-8899-aabbccddeeff"
SECOND = dict(scheme="socks5", host="8.8.8.8", port=1080, username="sample-account", password="sample-key")
US = SimpleNamespace(lookup=lambda ip: "US")
REAL = sys.platform == "win32" and bool(os.getenv("VMGATE_TEST_CORE"))


def draft(node=NODE):
    return dict(configured(), upstream=dict(scheme="mihomo", node=node), secondHop=dict(SECOND))


@unittest.skipUnless(sys.platform == "win32", "Windows edition markers")
class Edition(unittest.TestCase):
    def test_lite_never_uses_an_overlaid_binary_or_corrupt_edition(self):
        with tempfile.TemporaryDirectory() as folder:
            top = Path(folder)
            app = top / "app"
            exe = app / "components" / "mihomo.exe"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"only simulate existence")
            lite = app / "VMGate-Lite.txt"
            full = app / "VMGate-Full.txt"
            with patch.object(mihomo, "EXE", exe), patch.object(mihomo, "_spawn") as spawn:
                self.assertTrue(mihomo.installed())
                (top / "runtime").mkdir()
                (top / "runtime" / "python314._pth").touch()
                self.assertFalse(mihomo.installed())
                full.write_bytes(b"VMGate Full\n")
                self.assertTrue(mihomo.installed())
                lite.write_bytes(b"VMGate Lite\n")
                self.assertFalse(mihomo.installed())
                with self.assertRaisesRegex(ValueError, "完整包"), mihomo._verified_image():
                    self.fail("mixed markers admitted")
                full.unlink()
                self.assertFalse(mihomo.installed())
                lite.unlink()
                full.write_bytes(b"VMGate Lite\n")
                self.assertFalse(mihomo.installed())
                full.unlink()
                full.mkdir()
                self.assertFalse(mihomo.installed())
                spawn.assert_not_called()


class Parsing(unittest.TestCase):
    def test_policy_failure_identifies_the_rejected_hop(self):
        cfg = settings.validate(draft())
        for addr, label in (("1.1.1.1", "第一跳节点"), ("8.8.8.8", "固定第二跳")):
            db = SimpleNamespace(lookup=lambda ip: "HK" if str(ip) == addr else "US")
            with self.subTest(label=label), self.assertRaisesRegex(core.PolicyDenied, label + ".*HK"):
                mihomo.check_route(cfg, db)

    def test_supported_credentials_and_tls(self):
        user = "aes-256-gcm:my:secret"
        for link in ("ss://" + base64.urlsafe_b64encode(user.encode()).decode().rstrip("=") + "@1.1.1.1:1234#local",
                     "ss://" + base64.b64encode((user + "@1.1.1.1:1234").encode()).decode()):
            self.assertEqual(node_import.parse(link),
                             dict(type="ss", cipher="aes-256-gcm", password="my:secret", server="1.1.1.1", port=1234))
        self.assertEqual(node_import.parse(NODE.replace("sample-secret", "a%40b%3Ac"))["password"], "a@b:c")
        self.assertEqual(node_import.parse(f"vless://{UID}@1.1.1.1:443?security=tls&sni=Example.org"),
                         dict(type="vless", tls=True, servername="example.org", uuid=UID, server="1.1.1.1", port=443))
        value = dict(type="socks5", server="1.1.1.1", port=443)
        self.assertEqual(node_import.parse(json.dumps(dict(value, udp=True, name="DIRECT"))), value)
        self.assertEqual(node_import.parse(node_import.parse(NODE)), node_import.parse(NODE))

    def test_reject_other_transports_policies_injections_and_unbounded_input(self):
        node = node_import.parse(NODE)
        for item in ("", None, "subscription: https://example.org", "https://example.org", "ss://invalid",
                     "trojan://secret@1.1.1.1:0", NODE.replace("1.1.1.1", "host.example"),
                     NODE.replace("type=tcp", "type=ws"), NODE.replace("security=tls", "security=none"),
                     NODE.replace("type=tcp", "allowInsecure=1"), NODE.replace("sni=", "sni=a.com&sni="),
                     NODE.replace("sample-secret", "a%0db"), NODE.replace("#test", "\nsecret"),
                     NODE.replace("sample-secret", "bad%0"), NODE + "a" * 4097,
                     "vless://" + UID + "@1.1.1.1:443", dict(node, **{"skip-cert-verify": True}),
                     dict(node, server="127.0.0.1"), dict(node, server="192.168.163.20"),
                     dict(node, server="::ffff:1.1.1.1"), dict(node, server="224.0.0.1"), dict(node, port=True),
                     dict(node, type="direct"), dict(node, type="reject"), dict(node, rules=["MATCH,DIRECT"]),
                     dict(node, **{"dialer-proxy": "DIRECT"}), dict(node, plugin="x"), dict(node, password=""),
                     '{"type":"socks5","server":"1.1.1.1","port":80,"port":90}',
                     dict(type="socks5", server="1.1.1.1", port=8080, username="only")):
            with self.subTest(item=type(item).__name__), self.assertRaises(ValueError) as error:
                node_import.parse(item)
            self.assertEqual(str(error.exception), node_import.INVALID)

    def test_managed_is_only_a_first_hop_and_never_converts_an_external_config(self):
        valid = draft()
        keep = dict(scheme="mihomo", keepNode=True)
        for item in (dict(valid, secondHop=None), dict(valid, blockRegions=False),
                     dict(valid, secondHop=dict(SECOND, scheme="mihomo")),
                     dict(valid, upstream=dict(valid["upstream"], host="2.2.2.2")),
                     dict(valid, upstream=dict(keep, node=NODE)),
                     dict(valid, upstream=keep), dict(valid, upstream=dict(keep, keepNode=1)),
                     dict(valid, secondHop=dict(SECOND, host="1.1.1.1", port=443))):
            with self.assertRaises(ValueError):
                settings.validate(item, configured())
        original = settings.validate(valid)
        self.assertEqual(settings.validate(dict(valid, upstream=keep), original), original)
        for protocol in ("http", "https"):
            external = configured()
            external["upstream"]["scheme"] = protocol
            self.assertEqual(settings.validate(external, original), external)
        with self.assertRaises(core.Denied):
            core.Config.read(original)  # no external fallback when the component is missing

    def test_both_endpoints_use_the_same_region_database_and_fail_closed(self):
        cfg = settings.validate(draft())
        for country in ("CN", "HK", "MO", "ZZ", "XX", "UN", "AP", "EU"):
            for target in ("1.1.1.1", "8.8.8.8"):
                db = SimpleNamespace(lookup=lambda ip: country if str(ip) == target else "US")
                with self.subTest(country=country, ip=target), self.assertRaises(core.PolicyDenied):
                    mihomo.check_route(cfg, db)
        with self.assertRaises(ValueError):
            mihomo.check_route(cfg, None)
        node, peer = mihomo.check_route(cfg, US)
        self.assertEqual(peer.scheme, "socks5")
        self.assertEqual(node["type"], "trojan")

    def test_closed_ruleset_no_manager_or_providers(self):
        node, peer = mihomo.check_route(settings.validate(draft()), US)
        data = json.loads(mihomo._payload(node, peer, 12345, "u", "p"))
        self.assertEqual(data["rules"], [
            "AND,((NETWORK,TCP),(DST-PORT,1080),(IP-CIDR,8.8.8.8/32,no-resolve)),VMGATE", "MATCH,REJECT"])
        self.assertEqual(data["authentication"], ["u:p"])
        self.assertFalse(data["allow-lan"] or data["proxies"][0]["udp"])
        self.assertEqual(data["bind-address"], "127.0.0.1")
        self.assertEqual(data["proxies"], [dict(node, name="VMGATE", udp=False)])
        self.assertFalse(any(data[k]["enable"] for k in ("tun", "dns", "sniffer")))
        self.assertFalse({"external-controller", "proxy-providers", "proxy-groups", "hosts"} & data.keys())
        self.assertNotIn(SECOND["password"], json.dumps(data))

    def test_no_secrets_in_review_or_status(self):
        cfg = settings.validate(draft())
        plan = changes.describe("save", configured(), cfg, draft())
        public = json.dumps([plan, settings.display(cfg)])
        self.assertFalse(plan["rebind"])
        self.assertIn("Mihomo / TROJAN", public)
        for value in ("sample-secret", "example.org", "sample-key", "sample-account", NODE):
            self.assertNotIn(value, public)
        self.assertNotIn("node", settings.display(cfg)["upstream"])

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI")
    def test_encrypted_profile_roundtrip_and_ciphertext_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "config.json"
            valid = settings.validate(draft())
            pair = "abc" * 8
            settings.save(f, valid, pair)
            raw = f.read_text("utf8")
            for word in ("sample-secret", "sample-account", "sample-key", "example.org", "1.1.1.1"):
                self.assertNotIn(word, raw)
            self.assertEqual(settings.load(f), (valid, pair))
            doc = json.loads(raw)
            upstream = doc["config"]["upstream"]
            self.assertEqual(set(upstream), {"scheme", "encryptedNode"})
            upstream["node"] = node_import.parse(NODE)
            f.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ValueError):
                settings.load(f)
            del upstream["node"]
            upstream["encryptedNode"] = "AAA="
            f.write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ValueError):
                settings.load(f)


class Transport(unittest.TestCase):
    def test_wait_for_process_exit_while_monitoring_transport(self):
        transport, process, lost = Mock(), Mock(), Mock()
        hop = mihomo.FirstHop(entry_transport=transport)
        hop.proc = process
        process.poll.return_value = None
        process.wait.side_effect = [mihomo.subprocess.TimeoutExpired("test", .25), 1]
        transport.available.side_effect = [True, True, False]
        with patch.object(hop.closed, "wait") as sleep:
            hop._watch(lost)
        sleep.assert_not_called()
        self.assertEqual(process.wait.call_count, 2)
        self.assertEqual(transport.available.call_count, 2)
        lost.assert_called_once_with()

    def test_expected_shutdown_during_wait_is_not_a_failure(self):
        hop = mihomo.FirstHop(entry_transport=Mock())
        hop.proc, lost = Mock(), Mock()
        hop.proc.poll.return_value = None
        hop.proc.wait.side_effect = lambda **kwargs: hop.closed.set()
        with patch.object(hop.closed, "wait", side_effect=AssertionError):
            hop._watch(lost)
        lost.assert_not_called()

    def setUp(self):
        self.node, self.relay = mihomo.check_route(settings.validate(draft()), US)
        self.upstream = dict(scheme="http", host="127.0.0.1", port=9191,
                             username="transport-user", password="transport-key")
        self.owner = 322
        self.listeners = self.enterContext(patch.object(mihomo, "_owners",
            return_value=((bytes([127, 0, 0, 1]), self.owner),)))

    def test_explicit_transport_can_only_carry_the_checked_tls_entry(self):
        local = mihomo.EntryTransport(self.upstream, self.owner, self.node)
        direct = json.loads(mihomo._payload(self.node, self.relay, 5678, "u", "p"))
        body = mihomo._payload(self.node, self.relay, 5678, "u", "p", entry_transport=local)
        routed = json.loads(body)
        self.assertEqual(routed["rules"], direct["rules"])
        first, transport = routed["proxies"]
        self.assertEqual(first.pop("dialer-proxy"), transport["name"])
        self.assertEqual(first, direct["proxies"][0])
        self.assertEqual(transport, dict(name="VMGATE-TRANSPORT", type="http", server="127.0.0.1",
            port=9191, udp=False, username="transport-user", password="transport-key"))
        self.assertNotIn("transport-key", repr(local))
        self.assertNotIn(SECOND["password"].encode(), body)
        self.assertNotIn("dialer-proxy", self.node)
        self.assertNotIn("transport-key", json.dumps(direct))
        for change in (dict(type="hysteria2"), dict(server="1.0.0.1"), dict(port=444),
                       dict(sni="example.net"), {"skip-cert-verify": True}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                mihomo._payload(dict(self.node, **change), self.relay, 5678, "u", "p", entry_transport=local)

    def test_no_untrusted_or_replaced_listener_no_fallback(self):
        for change in (dict(host="1.1.1.1"), dict(scheme="socks5"), dict(port=0),
                       dict(password=""), dict(username=""), dict(username="in:valid")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                mihomo.EntryTransport(dict(self.upstream, **change), self.owner, self.node)
        local = mihomo.EntryTransport(self.upstream, self.owner, self.node)
        for changed in ((), ((bytes(4), self.owner),), ((bytes([127, 0, 0, 1]), self.owner + 1),)):
            self.listeners.return_value = changed
            self.assertFalse(local.available())
            with self.assertRaises(ValueError):
                mihomo._payload(self.node, self.relay, 5678, "u", "p", entry_transport=local)
            with patch.object(mihomo, "installed", return_value=True), patch.object(mihomo, "_spawn") as launch:
                with self.assertRaises(ValueError):
                    mihomo.FirstHop(entry_transport=local).start(settings.validate(draft()), US)
                launch.assert_not_called()


class Guard(unittest.IsolatedAsyncioTestCase):
    @unittest.skipUnless(REAL, "opt-in Windows component")
    async def test_entry_transport_refuses_without_fallback_and_loss_revokes(self):
        requests, bypasses = [], []
        async def refuse(reader, writer):
            try:
                requests.append(await reader.readuntil(b"\r\n\r\n"))
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
            finally:
                writer.close()
        async def trap(reader, writer):
            bypasses.append(True)
            writer.close()
        host = "127.0.0.1"
        async with (await asyncio.start_server(refuse, host, 0) as proxy,
                    await asyncio.start_server(trap, host, 0) as direct):
            port = proxy.sockets[0].getsockname()[1]
            target = direct.sockets[0].getsockname()[1]
            up = dict(scheme="http", host=host, port=port, username="local", password="temporary")
            cfg = settings.validate(draft())
            transport = mihomo.EntryTransport(up, os.getpid(), cfg["upstream"]["node"])
            hop, lost = mihomo.FirstHop(entry_transport=transport), threading.Event()
            generate = mihomo._payload
            def loopback(*args, **kwargs):
                # Keep the generated dialer & rules intact. Redirect any real
                # attempt at bypassing CONNECT to our loopback trap.
                data = json.loads(generate(*args, **kwargs))
                data["proxies"][0].update(server=host, port=target)
                return json.dumps(data).encode()
            try:
                with (patch.object(mihomo, "EXE", Path(os.environ["VMGATE_TEST_CORE"])),
                      patch.object(mihomo, "_payload", loopback)):
                    runtime = hop.start(cfg, US, lost.set)
                self.assertTrue(hop.owns_port())
                session = core.Session(core.Config.read(runtime))
                session.countries = US
                try:
                    with self.assertRaises((core.Denied, OSError, asyncio.IncompleteReadError)):
                        await asyncio.wait_for(core._open_chain(session, ("9.9.9.9", 443)), 6)
                finally:
                    session.cancel()
                self.assertTrue(requests)
                for header in requests:
                    self.assertTrue(header.startswith(f"CONNECT {host}:{target} ".encode()))
                    self.assertIn(core._credentials(up), header)
                    self.assertNotIn(SECOND["password"].encode(), header)
                self.assertFalse(bypasses)
                self.assertFalse(lost.is_set())
                proxy.close()
                await proxy.wait_closed()
                self.assertTrue(await asyncio.to_thread(lost.wait, 1.5))
                self.assertFalse(hop.owns_port())
            finally:
                hop.close()

    async def test_changed_listener_does_not_receive_either_password(self):
        kernel = Mock()
        kernel.owns_port.return_value = False
        kernel.alive.return_value = True
        cfg = dict(settings.validate(draft()), upstream=dict(scheme="http", host="127.0.0.1", port=1234,
                   username="ephemeral", password="ephemeral-secret"), _local_core=kernel)
        session = core.Session(core.Config.read(cfg))
        session.countries = US
        writer = Mock()
        with patch("asyncio.open_connection", return_value=(None, writer)):
            with self.assertRaisesRegex(core.Denied, "监听身份"):
                await core._open_chain(session, ("9.9.9.9", 443))
        writer.write.assert_not_called()
        self.assertFalse(session.writers)
        for changed in (replace(session.config, regional=False), replace(session.config, second=None)):
            with self.assertRaises(core.Denied):
                core._check_chain(core.Session(changed))


class ManagedControl(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.c = controller.Controller(self.directory, FakeDeploy(), FakeEngine, False)
        self.addCleanup(self.c.close)
        self.enterContext(patch.object(controller, "Countries", return_value=US))
        self.enterContext(patch.object(mihomo, "EXE", Path(os.environ["VMGATE_TEST_CORE"])
                                if REAL else self.directory / "absent.exe"))

    def save(self):
        before = self.c.pairing
        self.c.perform("save", dict(draft(), revision=self.c.revision))
        self.assertEqual(before, self.c.pairing)

    def test_missing_or_altered_image_preserves_previous_profile(self):
        c = self.c
        enroll(c)
        original = c.config_path.read_bytes()
        bad = self.directory / "mihomo.exe"
        with patch.object(mihomo, "EXE", bad):
            with self.assertRaisesRegex(ValueError, "未找到"):
                self.save()
            bad.write_bytes(b"not a component")
            with self.assertRaises(ValueError):
                self.save()
        self.assertEqual(c.config_path.read_bytes(), original)
        self.assertFalse(c.online or c.kernel)

    def test_external_has_no_dependency_on_managed_component(self):
        c = self.c
        with patch.object(mihomo, "FirstHop", side_effect=AssertionError("external must not launch")):
            enroll(c)
            c.perform("start", dict(revision=c._start_revision()))
            self.assertTrue(c.online)
            c.perform("stop", {})
            self.assertFalse(c.online)

    @unittest.skipUnless(REAL, "opt-in Windows component")
    def test_real_component_offline_probe_active_reuse_and_unexpected_exit(self):
        self.save()
        c = self.c
        enroll(c)
        self.assertNotIn("node", json.dumps(c.deploy.spec))
        self.assertNotIn("sample-secret", c.public_error("sample-secret"))
        raw = json.dumps(c.state())
        self.assertNotIn("sample-secret", raw)
        self.assertNotIn("sample-key", raw)
        with self.assertRaisesRegex(ValueError, "强制"):
            c.perform("region", dict(revision=c.revision, enabled=False))
        captured = []
        def probe(cfg):
            captured.append(cfg["_local_core"])
            self.assertTrue(captured[-1].owns_port())
            return {"ok": True}
        c.engine.probe = probe
        c.perform("probe", {})
        self.assertFalse(c.kernel or captured[0].alive())
        c.perform("start", dict(revision=c._start_revision()))
        self.assertTrue(c._admit())
        current = c.kernel
        c.perform("probe", {})
        self.assertIs(captured[-1], current)
        self.assertTrue(c.state()["kernel"]["running"])
        stopped = threading.Event()
        original = c.engine.stop
        def stop():
            original()
            stopped.set()
        c.engine.stop = stop
        current.proc.kill()
        self.assertTrue(stopped.wait(2))
        self.assertFalse(c.online or c._admit() or c.engine.live)
        self.assertIn("Mihomo", c.last_lock["message"])
        self.assertIsNotNone(current.proc.poll())
        deadline = time.monotonic() + 2
        while c.stopping and time.monotonic() < deadline:
            time.sleep(.005)
        self.assertFalse(c.kernel or c.stopping)
        self.assertFalse(mihomo._owners(current.port))

    @unittest.skipUnless(REAL, "opt-in Windows component")
    def test_preflight_failure_and_manual_stop_clean_up_without_restarting(self):
        self.save()
        c = self.c
        enroll(c)
        with patch.object(c.engine, "start", side_effect=ValueError("offline")) as start:
            with self.assertRaisesRegex(ValueError, "offline"):
                c.perform("start", dict(revision=c._start_revision()))
        self.assertEqual(start.call_count, 1)
        self.assertFalse(c.kernel or c.online)
        c.perform("start", dict(revision=c._start_revision()))
        kernel = c.kernel
        c.perform("stop", {})
        self.assertFalse(kernel.alive() or c.kernel or c._admit())
        self.assertFalse(mihomo._owners(kernel.port))
        c.perform("save", dict(configured(), revision=c.revision))
        self.assertFalse(mihomo.enabled(c.config))
        self.assertNotIn("encryptedNode", c.config_path.read_text("utf8"))

    @unittest.skipUnless(REAL, "opt-in Windows component")
    def test_all_supported_protocols_can_bind_without_a_provider(self):
        for node in (NODE, f"vless://{UID}@1.1.1.1:443?security=tls&sni=example.org",
                     *(f"ss://{cipher}:test@1.1.1.1:443" for cipher in node_import.CIPHERS),
                     json.dumps(dict(type="socks5", server="1.1.1.1", port=443))):
            with self.subTest(kind=node.split(":", 2)[1] if node.startswith("ss:") else node[:4]):
                cfg = settings.validate(draft(node))
                kernel = mihomo.FirstHop()
                try:
                    runtime = kernel.start(cfg, US)
                    self.assertTrue(kernel.owns_port())
                    self.assertEqual(runtime["secondHop"], SECOND)
                    self.assertFalse(any(str(secret) in str(kernel.proc.args) for secret in ("sample-secret", UID, "sample-key")))
                finally:
                    kernel.close()
                self.assertIsNone(kernel.config)


class Agentless(unittest.TestCase):
    def setUp(self):
        self.target = SimpleNamespace(device="vmnet19", number=19, guest="192.168.30.20", service="192.168.30.1")
        self.request = dict(proxy="mihomo", node=NODE, fixed=SECOND)

    def test_agentless_accepts_only_node_and_fixed_hop(self):
        source = ui.route(dict(self.request, allowedRuleIds=["x"], blockRegions=False), self.target)
        cfg = gateway.strict_config(self.target, source)
        self.assertTrue(mihomo.enabled(cfg) and cfg["blockRegions"])
        self.assertFalse(cfg["allowedRuleIds"] or cfg["customRules"])
        self.assertEqual(cfg["secondHop"], SECOND)
        with self.assertRaises(ui.RouteError) as ex:
            ui.route(dict(self.request, node="invalid secret"), self.target)
        self.assertEqual(ex.exception.field, "node")
        self.assertNotIn("secret", str(ex.exception))

    @unittest.skipUnless(REAL, "opt-in Windows component")
    def test_switch_revokes_on_exit_even_before_its_watchdog_tick(self):
        self.check_process_exit(None)

    @unittest.skipUnless(REAL, "opt-in Windows component")
    def test_switch_observes_process_exit_with_entry_transport(self):
        with socket.socket() as listener:
            listener.bind((mihomo.HOST, 0))
            listener.listen()
            up = dict(scheme="http", host=mihomo.HOST, port=listener.getsockname()[1],
                      username="loopback", password="fixture")
            self.check_process_exit(mihomo.EntryTransport(up, os.getpid(), NODE))

    @unittest.skipUnless(REAL, "opt-in Windows component")
    def test_hop_eof_before_process_watcher(self):
        # Keep the watcher out of this ordering only. The socket is a real
        # local Mihomo client with no CONNECT or remote destination.
        source = ui.route(self.request, self.target)
        with (patch.object(mihomo, "EXE", Path(os.environ["VMGATE_TEST_CORE"])),
              patch.object(gateway, "SwitchEngine")):
            gate = gateway.Gateway(self.target, source, Path("dummy"), "x")
            try:
                gate.kernel.start(gate.config, US)
                self.assertTrue(gate.kernel.owns_port())
                with socket.create_connection((mihomo.HOST, gate.kernel.port), timeout=1) as peer:
                    gate.kernel.proc.kill()
                    try:
                        self.assertEqual(peer.recv(1), b"")
                    except ConnectionResetError:
                        pass
                    gate.engine.link_failure("secondHop")
                self.assertTrue(gate.stopped.is_set())
                self.assertEqual(gate.reason, "kernel")
                self.assertFalse(gate.allowed())
            finally:
                gate.close()

    def check_process_exit(self, transport):
        source = ui.route(self.request, self.target)
        engine = Mock()
        def verified(_):
            engine.verified_at = time.monotonic()
            return {"ok": True}
        engine.start.side_effect = verified
        self.target.confirm = Mock()
        self.target.check_file = Mock()
        with (patch.object(mihomo, "EXE", Path(os.environ["VMGATE_TEST_CORE"])),
              patch.object(gateway.core, "Countries", return_value=US),
              patch.object(gateway, "verify_adapter"), patch.object(gateway.link_guard, "sample_private_switch"),
              patch.object(gateway, "SwitchEngine", return_value=engine)):
            gate = gateway.Gateway(self.target, source, Path("dummy"), "x", entry_transport=transport)
            try:
                with patch.object(gate, "_spawn"):
                    gate.start()
                self.assertTrue(gate.allowed())
                gate.kernel.proc.kill()
                self.assertTrue(gate.stopped.wait(1.5))
                self.assertFalse(gate.allowed())
                self.assertEqual(gate.reason, "kernel")
                self.assertEqual(self.target.confirm.call_count, 2)
            finally:
                gate.close()
