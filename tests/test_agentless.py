"""No VMware or Internet required. Verify only the agentless preview boundary."""
import asyncio
import dataclasses
import json
import tempfile
import time
import unittest
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import settings
import link_guard
from deploy import identity
from experimental.agentless import binding, gateway, ingress
from experimental.agentless import __main__ as ui

SWITCHES = """Total host networks: 3
INDEX NAME TYPE DHCP SUBNET MASK
0 vmnet0 bridged false empty 255.255.255.0
1 vmnet1 hostOnly true 192.168.163.0 255.255.255.0
2 vmnet2 nat true 192.168.236.0 255.255.255.0
"""
VMX = """displayName = "Test"
uuid.bios = "56 4d 00 04 00 00 00 00-00 00 00 00 00 00 00 02"
ethernet0.present = "TRUE"
ethernet0.connectionType = "custom"
ethernet0.vnet = "VMnet19"
ethernet0.addressType = "generated"
ethernet0.generatedAddress = "00:50:56:11:22:33"
"""


class Isolation(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.file = Path(d.name)/"test.vmx"
        self.file.write_text(VMX, "utf8")
        self.target = binding.Binding.inspect(self.file, 19)
        self.source = dict(settings.DEFAULT, upstream=dict(settings.DEFAULT["upstream"], port=12450),
                           secondHop=dict(scheme="socks5", host="8.8.8.8", port=1080))

    def test_isolated_switch_only(self):
        for number in (0, 1, 2, 8, 20, -1, "19", True):
            with self.assertRaises(binding.IsolationError):
                binding.private_net(number)
        self.assertEqual(self.target.service, "172.28.19.1")
        self.assertEqual(self.target.guest, "172.28.19.100")
        binding.check_inventory(SWITCHES, 19)
        for text in ("", SWITCHES.replace('3\n','2\n'), SWITCHES.replace('vmnet2','vmnet19'),
                     SWITCHES.replace('vmnet2','vmnet019'),
                     SWITCHES.replace('192.168.236.0','172.28.19.0')):
            with self.assertRaises(ValueError):
                binding.check_inventory(text, 19)

    def test_nat_dhcp_collision(self):
        for nat, dhcp in (("", ""), ("device = vmnet19", ""),
                          ("device = vmnet2", "subnet 172.28.0.0 netmask 255.255.0.0 {"),
                          ("device = vmnet2\ndevice = vmnet1", "")):
            with self.assertRaises(ValueError):
                binding.check_services(19, nat, dhcp)
        binding.check_services(19,"device = vmnet2", "subnet 192.168.2.0 netmask 255.255.255.0 {")

    def test_off_network_or_second_adapter(self):
        for data in (VMX.replace("custom", "nat"), VMX.replace("VMnet19", "VMnet1"),
                     VMX+'ethernet1.present = "TRUE"\n'):
            self.file.write_text(data, "utf8")
            with self.assertRaises(identity.IdentityError):
                binding.Binding.inspect(self.file, 19)
        self.file.write_text(VMX.replace("22:33", "22:34"), "utf8")
        self.assertNotEqual(binding.Binding.inspect(self.file, 19), self.target)
        self.file.write_text(VMX.replace("custom", "hostonly"), "utf8")
        with self.assertRaisesRegex(identity.IdentityError, "自定义网络"):
            binding.Binding.inspect(self.file, 19)
        ordinary = VMX.replace('custom', 'hostonly').replace('VMnet19', 'VMnet1')
        self.assertEqual(identity.parse_vmx(ordinary.encode(), "test", "vmnet1")["mac"], self.target.mac)

    def test_settings_isolated(self):
        cfg = gateway.strict_config(self.target, dict(self.source, customRules=[{"bad": True}],
                                                     allowedRuleIds=["not-shared"],claudeEch=True))
        self.assertTrue(cfg["blockRegions"])
        self.assertFalse(cfg["allowedRuleIds"] or cfg["customRules"] or cfg["claudeEch"])
        self.assertEqual(self.source["listenIp"], settings.DEFAULT["listenIp"])
        for src in (dict(self.source, blockRegions=False), dict(self.source, secondHop=None),
                    dict(self.source, upstream=dict(self.source["upstream"], host=self.target.guest)),
                    dict(self.source, upstream=dict(self.source["upstream"], host="proxy.example.com"))):
            with self.assertRaises(ValueError):
                gateway.strict_config(self.target, src)

    def test_no_local_listener_bypass(self):
        import ipaddress
        cfg = gateway.strict_config(self.target, self.source)
        host = ipaddress.ip_address(cfg["listenIp"])
        with patch.object(link_guard.sys, "platform", "win32"), \
                patch.object(link_guard, "_windows_listeners",return_value=[(b"",724)]), \
                patch.object(link_guard, "_windows_network",return_value=([],{})) as info:
            link_guard.sample_private_switch(cfg)
            with self.assertRaises(link_guard.Unavailable):
                link_guard.sample(cfg)
            info.return_value = ([],{host:(12,33)})
            with self.assertRaises(link_guard.Unavailable):
                link_guard.sample_private_switch(cfg)
            link_guard.sample(cfg)

    def test_denies_rule_override_and_changed_binary(self):
        engine = ingress.SwitchEngine(self.target, self.file)
        self.addCleanup(engine.close)
        cfg = core.Config.read(gateway.strict_config(self.target, self.source))
        engine._check_listener(core.Session(cfg))
        for change in (dict(allowed_rule_ids={"bad"}),dict(custom_domains={"bad.example"}),
                       dict(guest="172.28.19.101"),dict(regional=False)):
            with self.assertRaises(core.Denied):
                engine._check_listener(core.Session(dataclasses.replace(cfg,**change)))
        with self.assertRaises(binding.IsolationError):
            gateway.verify_adapter(self.file,'0'*64)

    def test_strict_manual_routes(self):
        fixed = dict(host="8.8.8.8", port=443, scheme="https", username="", password="")
        for mode in ("https", "dual"):
            raw = ui.route(dict(proxy=mode, fixed=fixed, port=3128), self.target)
            cfg = core.Config.read(gateway.strict_config(self.target, raw))
            self.assertTrue(cfg.regional)
            self.assertEqual(cfg.upstream, "8.8.8.8" if mode == "https" else "127.0.0.1")
            self.assertEqual(cfg.second is not None, mode == "dual")
        for scheme in ("http", "socks5", "http-basic"):
            with self.assertRaises(binding.IsolationError):
                ui.route(dict(proxy="https", fixed=dict(fixed, scheme=scheme)), self.target)
            raw = ui.route(dict(proxy="dual", fixed=dict(fixed, scheme=scheme,
                           username="fixture", password="temporary"), port=3128), self.target)
            cfg = core.Config.read(gateway.strict_config(self.target, raw))
            self.assertTrue(cfg.regional and cfg.second)
        with self.assertRaises(binding.IsolationError):
            ui.route(dict(proxy="local", port=3128), self.target)

    def test_only_listenerless_pipe_can_use_local_port_matching_classic_default(self):
        self.source["upstream"]["port"] = settings.DEFAULT["listenPort"]
        with self.assertRaisesRegex(ValueError, "循环"):
            settings.validate(self.source)
        cfg = core.Config.read(gateway.strict_config(self.target, self.source))
        self.assertEqual(cfg.upstream_port, settings.DEFAULT["listenPort"])
        self.assertTrue(cfg.regional and cfg.second)
        self.source["upstream"]["host"] = self.target.service
        with self.assertRaises(binding.IsolationError):
            gateway.strict_config(self.target, self.source)

    def test_invalid_manual_input_identifies_the_form_without_disclosing_values(self):
        fixed = dict(scheme="http-basic", host="8.8.8.8", port=3128, username="private-name", password="")
        for change, hint in (({}, "HTTP Basic"), ({"host":"192.168.11.9"}, "公网 IP"),
                             ({"host":"fd00::1"}, "公网 IP"), ({"port":65536}, "端口")):
            with self.assertRaises(ui.RouteError) as err:
                ui.route(dict(proxy="dual", fixed=dict(fixed, **change), port=12345), self.target)
            self.assertEqual(err.exception.field, "fixed")
            self.assertIn(hint, str(err.exception))
            self.assertNotIn("private-name", str(err.exception))

    def test_read_only_matching_profile(self):
        cfg = self.file.with_name("config.json")
        meta = cfg.with_name("g7.json")
        cfg.write_bytes(b"{}")
        identity = dict(mac=self.target.mac, pairingId="test-only")
        request = dict(profile=str(cfg), proxy="profile")
        with patch.object(settings, "load", return_value=(self.source,"test-only")):
            for change in (dict(mac="000000000022"), dict(pairingId="another")):
                meta.write_text(json.dumps(dict(target={**identity, **change})))
                with self.assertRaises(binding.IsolationError):
                    ui.route(request, self.target)
            meta.write_text(json.dumps(dict(target=identity)))
            self.assertEqual(ui.route(request, self.target), self.source)
            self.assertEqual(cfg.read_bytes(), b"{}")

    def test_profile_permission_errors_never_downgrade_g7_to_an_unpaired_profile(self):
        cfg = self.file.with_name("config.json")
        cfg.write_bytes(b"{}")
        request = dict(profile=str(cfg), proxy="profile")
        with patch.object(settings, "load", return_value=(self.source, "test-only")):
            self.assertEqual(ui.route(request, self.target), self.source)
            original = Path.lstat

            def denied(path):
                if path.name == "g7.json":
                    raise PermissionError("private profile")
                return original(path)

            with patch.object(Path, "lstat", denied), self.assertRaises(ui.RouteError) as exc:
                ui.route(request, self.target)
            self.assertEqual(exc.exception.field, "profile")
            self.assertNotIn("private", str(exc.exception))
        with patch.object(settings, "load", side_effect=PermissionError("private")), self.assertRaises(ui.RouteError) as exc:
            ui.route(request, self.target)
        self.assertIn("权限", str(exc.exception))
        self.assertNotIn("private", str(exc.exception))

    def test_manual_stop_terminal_and_guard_deadlines(self):
        gate = gateway.Gateway(self.target, self.source, self.file, "0"*64)
        self.addCleanup(gate.close)
        self.assertFalse(gate.allowed())
        gate.active = True
        gate.host_until = gate.vm_until = gate.pulse_until = time.monotonic() + 10
        for field in ("host_until", "vm_until", "pulse_until"):
            self.assertTrue(gate.allowed())
            setattr(gate, field, time.monotonic() - 0.1)
            self.assertFalse(gate.allowed())
            setattr(gate, field, time.monotonic() + 10)
        gate.stop()
        gate.stop("other")
        self.assertEqual(gate.reason, "manual")
        self.assertFalse(gate.allowed())
        with self.assertRaises(binding.IsolationError):
            gate.start()


class PipeFraming(unittest.IsolatedAsyncioTestCase):
    question = b"\x04\xd2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01"

    async def test_early_request_rechecks_after_lock_without_waiting_for_warmup(self):
        from unittest.mock import AsyncMock, Mock
        session = core.Session(Mock())
        group = ingress.PipeIngress(Mock(), session)
        done = asyncio.Event()
        group.priming = asyncio.create_task(done.wait())
        try:
            with (patch.object(group, "valid", side_effect=[True, False]),
                  patch.object(core, "_resolve", new_callable=AsyncMock) as lookup):
                self.assertIsNone(await asyncio.wait_for(group.answer(self.question, ("guest", 1053)), .5))
                lookup.assert_awaited_once_with(session, "example.org")
                self.assertFalse(group.priming.done())
                self.assertFalse(group.leases)
        finally:
            done.set()
            await group.priming

    async def test_client_timeout_does_not_cancel_shared_preparation(self):
        from unittest.mock import Mock, AsyncMock
        session = core.Session(Mock())
        group = ingress.PipeIngress(Mock(), session)
        done = asyncio.Event()
        group.priming = asyncio.create_task(done.wait())
        with (patch.object(group, "valid", return_value=True),
              patch.object(core, "_resolve", new_callable=AsyncMock) as lookup):
            async def block(*args):
                await asyncio.Event().wait()
            lookup.side_effect = block
            deadline = asyncio.get_running_loop().time() + .04
            response = await group.answer(self.question, ("guest", 1053), deadline=deadline)
            self.assertEqual(response[3] & 15, 2)
            self.assertEqual(group.dns_timeouts, 1)
            self.assertFalse(group.priming.done())
            done.set()
            await group.priming

    async def test_first_lease_primes_only_the_strict_resolver_and_grants_no_name(self):
        from unittest.mock import AsyncMock, Mock
        session = core.Session(Mock())
        self.addCleanup(session.cancel)
        group = ingress.PipeIngress(Mock(), session)
        with (patch.object(group, "valid", return_value=True),
              patch.object(core, "_resolve", new_callable=AsyncMock) as lookup):
            group._lease_ack(time.monotonic())
            group._lease_ack(time.monotonic())
            self.assertEqual(len(session.tasks), 1)
            await asyncio.gather(*session.tasks)
            lookup.assert_awaited_once_with(session, core.RESOLVER_NAME)
            self.assertFalse(group.leases)
            self.assertFalse(session.tasks)
            lookup.side_effect = core.PolicyDenied("blocked")
            await group._prime_resolver()
            self.assertFalse(group.leases)
            group.engine._emit.assert_called_with("state", "加密 DNS 连接未就绪，首次解析仍需完成全部检查。")

    async def test_priming_never_outlives_or_reopens_its_permission(self):
        from unittest.mock import AsyncMock, Mock
        session = core.Session(Mock())
        group = ingress.PipeIngress(Mock(), session)
        with patch.object(core, "_resolve", new_callable=AsyncMock) as lookup:
            await group._prime_resolver()
            lookup.assert_not_awaited()
            with patch.object(group, "valid", return_value=True):
                async def wait(*args):
                    await asyncio.Event().wait()
                lookup.side_effect = wait
                group._lease_ack(time.monotonic())
                await asyncio.sleep(0)
                task, = session.tasks
                session.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                self.assertFalse(group.leases)

    async def test_late_frames_cannot_revive_leases(self):
        for op, number, length in ((b"K", 1, 16), (b"L", 0, 0)):
            from types import SimpleNamespace
            from unittest.mock import Mock
            data = asyncio.StreamReader()
            data.feed_data(ingress.HEADER.pack(op, number, length) + bytes(length))
            data.feed_eof()
            group = ingress.PipeIngress(Mock(), Mock())
            group.ready = True
            group.counter = 1
            group.process = SimpleNamespace(stdout=data)
            now = time.monotonic()
            group.ack = now - (3 if op == b"K" else 0)
            group.lease = now - 1 if op == b"L" else 0
            before = group.ack, group.lease
            await group._pump()
            group.engine._lost_proxy.assert_called_once()
            self.assertEqual(before, (group.ack, group.lease))

    async def test_dhcp_diagnostics_cannot_open_or_renew_any_lease(self):
        from unittest.mock import Mock
        for number, stage in ((2, "offered"), (6, "nak"), (5, "waiting")):
            group = ingress.PipeIngress(Mock(), Mock())
            group.ready = True
            group.counter = 1
            group.ack = start = time.monotonic()
            group.process = Mock()
            group.process.stdout = data = asyncio.StreamReader()
            data.feed_data(ingress.HEADER.pack(b"B", number, 0))
            data.feed_eof()
            await group._pump()
            self.assertEqual(group.dhcp_stage, stage)
            self.assertEqual(group.ack, start)
            self.assertFalse(group.lease or group.leases)
            self.assertEqual(group.engine._snapshot.call_count, int(number != 5))
            self.assertIn("90 秒", ui.explain("switch." + (stage if number != 5 else "address")))

    def test_guest_ad_request_is_not_proof(self):
        body = b"\x07example\x03com\x00\x00\x01\x00\x01"
        def q(flags):
            return ingress.web.question(ingress.web.HEADER.pack(1,flags,1,0,0,0) + body)
        self.assertEqual(q(0x0120), q(0x0100))
        self.assertEqual(q(0x0130)[1], 0x0100)
        for flags in (0x8120,0x0160,0x0220,0x0121):
            with self.assertRaises(ValueError):
                q(flags)

    async def test_untrusted_or_truncated_frame(self):
        for n in (32769, 3):
            r=asyncio.StreamReader()
            r.feed_data(ingress.HEADER.pack(b'D',1,n)+b"12")
            r.feed_eof()
            with self.assertRaises((core.Denied,asyncio.IncompleteReadError)):
                await ingress.read_frame(r)
