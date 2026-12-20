"""Cold transactions on disposable files. Never start Workstation or adjust host networking."""
import ipaddress
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from test_agentless import SWITCHES, VMX
from deploy import identity
from experimental.agentless import binding, offline
from experimental.agentless import __main__ as ui
from experimental.agentless.binding import IsolationError


BASE = (b"\xef\xbb\xbf" + VMX.replace("VMnet19", "VMnet1").replace("\n", "\r\n").encode()
        + b'ethernet0.displayName = "VMnet1"\r\nethernet0.startConnected = "FALSE"\r\n'
        + 'sata0:1.fileName = "虚拟光驱.iso"\r\n'.encode()
        + b'encryption.keySafe = "private"\r\n')


class Deployment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.path = self.root/"测试.vmx"
        self.path.write_bytes(BASE)
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(self.root)))
        self.cold = self.enterContext(patch.object(offline, "_cold"))
        self.switch = self.enterContext(patch.object(binding, "network_inventory", return_value=SWITCHES))
        self.host = self.enterContext(patch.object(binding, "host_inventory", return_value=(set(), [])))
        self.service = self.enterContext(patch.object(binding, "_service_state"))
        if os.name != "nt":
            self.enterContext(patch.object(offline.settings, "protect",
                                           side_effect=lambda text, decrypt=False: text[::-1]))
        self.probe = Mock()

    def change(self, restore=False, n=19):
        return offline.configure(self.path, n, self.probe, restore=restore)

    def test_protected_network_records_stop_before_writing_the_vmx(self):
        with patch.object(offline, "_journal", side_effect=PermissionError("private")):
            for restore in (False, True):
                with self.assertRaisesRegex(IsolationError, "原权限") as exc:
                    self.change(restore)
                self.assertNotIn("private", str(exc.exception))
                self.assertEqual(self.path.read_bytes(), BASE)
        self.probe.assert_not_called()

    def test_only_deployed_card_can_be_connected_live(self):
        self.change()
        target = binding.Binding.inspect(self.path, 19)
        actual = self.path.read_bytes()
        self.assertEqual(offline.managed_card(target), ("ethernet0", "Test"))
        self.path.write_bytes(actual.replace(b'ethernet0.displayName = "VMnet19"\r\n', b""))
        self.assertEqual(offline.managed_card(target)[0], "ethernet0")
        for changed in (actual.replace(b"FALSE", b"TRUE"),
                        actual.replace(b"ethernet0", b"ethernet1"),
                        actual.replace(b"VMnet19", b"VMnet17"),
                        actual.replace(b"22:33", b"22:34"),
                        actual+b'ethernet1.present = "TRUE"\r\n'):
            self.path.write_bytes(changed)
            with self.assertRaises((IsolationError, identity.IdentityError)):
                offline.managed_card(target)
        self.path.write_bytes(actual)
        self.change(True)
        self.path.write_bytes(actual)  # Manually copying an identical VMX is insufficient.
        with self.assertRaisesRegex(IsolationError, "部署记录"):
            offline.managed_card(target)

    def test_roundtrip_repeated_deploy_and_protected_minimal_record(self):
        self.assertEqual(self.change(), 19)
        saved = offline._journal(self.path)
        blob = saved.read_text("ascii")
        self.assertNotIn("VMnet1", blob)
        data = json.loads(offline.settings.protect(blob, decrypt=True))
        self.assertNotIn("private", str(data))
        self.assertNotIn("00:50", str(data))
        self.assertNotIn(str(self.path), str(data))
        self.assertEqual(self.path.read_bytes(), BASE.replace(b"VMnet1", b"VMnet19"))
        self.assertEqual(self.change(n=17), 19)
        self.assertEqual(saved.read_text("ascii"), blob)
        self.change(True)
        self.assertEqual(self.path.read_bytes(), BASE)
        self.assertFalse(saved.exists())
        with self.assertRaises(IsolationError):
            self.change(True)

    def test_default_nat_bridged_static_and_nonzero_adapter_stay_unplugged(self):
        for kind in ("nat", "bridged", "hostonly", ""):
            with self.subTest(kind=kind):
                raw = (VMX.replace("ethernet0", "ethernet1")
                       .replace('ethernet1.vnet = "VMnet19"\n', "")
                       .replace('ethernet1.connectionType = "custom"\n',
                                f'ethernet1.connectionType = "{kind}"\n' if kind else "")
                       .replace("generatedAddress", "address").replace('"generated"', '"static"')
                       + 'ethernet1.startConnected = "TRUE"\n').encode()
                self.path.write_bytes(raw)
                self.change()
                self.assertEqual(binding.Binding.inspect(self.path, 19).mac, "005056112233")
                self.assertIn(b'startConnected = "FALSE"', self.path.read_bytes())
                self.change(True)
                self.assertEqual(self.path.read_bytes(), raw.replace(b'startConnected = "TRUE"',
                                                                      b'startConnected = "FALSE"'))

    def test_other_vmware_changes_survive_restore(self):
        self.change()
        extra = b'cleanShutdown = "TRUE"\r\n'
        self.path.write_bytes(self.path.read_bytes()+extra)
        self.change(True)
        self.assertEqual(self.path.read_bytes(), BASE+extra)

    def test_auto_reserves_cold_networks_and_recognizes_fallback(self):
        other = self.root/"other.vmx"
        other.write_bytes(BASE.replace(b"56 4d", b"56 5d"))
        with self.assertRaises(IsolationError):
            offline.detected_network(other)
        self.assertEqual(self.change(n=None), 19)
        self.assertEqual(offline.configure(other, None, self.probe), 18)
        self.assertEqual(offline.detected_network(other), 18)
        with (patch.object(binding.Binding, "confirm") as confirm, patch.object(ui, "send") as send,
              patch.object(ui, "verify_adapter"), patch.object(ui, "probe_port") as port):
            ui.run(dict(action="check", vmx=str(other), vmnet=None), None, None)
            self.assertEqual(send.call_args.kwargs["vmnet"], 18)
            confirm.assert_called_once_with(first=True)
            port.assert_called_once_with(None, 18)
        self.change(True)
        self.assertEqual(offline.configure(other, None, self.probe), 18)
        offline.configure(other, None, self.probe, restore=True)
        self.assertEqual(offline.configure(other, None, self.probe), 19)

    def test_unplugged_or_ambiguous_network_never_autodetects_as_dedicated(self):
        for vmx in (VMX.replace("custom", "nat"), VMX.replace("VMnet19", "VMnet8"),
                    VMX.replace("VMnet19", "VMnet019"), VMX+'ethernet1.present = "TRUE"\n'):
            self.path.write_bytes(vmx.encode())
            with self.assertRaises(IsolationError):
                offline.detected_network(self.path)

    def test_fallback_skips_nat_route_host_dhcp_and_busy_driver(self):
        self.switch.return_value = SWITCHES.replace("vmnet2 ", "vmnet19 ")
        self.host.return_value = ({18}, [ipaddress.ip_network("172.28.17.0/25")])
        def reject(n):
            if n == 16:
                raise IsolationError("DHCP")
        self.service.side_effect = reject
        self.probe.side_effect = [IsolationError("busy"), None]
        self.assertEqual(self.change(), 14)
        self.assertEqual([c.args[0] for c in self.probe.call_args_list], [15, 14])
        self.assertEqual(self.host.call_count, 1)
        self.assertEqual(binding.Binding.inspect(self.path, 14).service, "172.28.14.1")
        self.host.return_value = ({14}, [])
        with self.assertRaises(IsolationError):
            self.change()
        self.change(True)
        self.assertEqual(self.path.read_bytes(), BASE)

    def test_no_safe_path_no_write(self):
        self.host.return_value = (set(), [ipaddress.ip_network("172.28.0.0/16")])
        for number in (1, 8, 19, True):
            with self.assertRaises(IsolationError):
                self.change(n=number)
        self.probe.assert_not_called()
        self.assertFalse(offline._journal(self.path).exists())
        self.assertEqual(self.path.read_bytes(), BASE)

    def test_refuse_ambiguous_malformed_or_suspended(self):
        for extra in (b'ethernet1.present = "TRUE"', b'ethernet0.vnet = "VMnet2"',
                      b'ethernet0.present = yes', b'checkpoint.vmState = "s.vmss"',
                      b'pciPassthru0.present = "TRUE"', b'.include = "foreign"', b'\x00'):
            with self.subTest(extra=extra):
                self.path.write_bytes(BASE+extra)
                with self.assertRaises(ValueError):
                    self.change()
                self.assertEqual(self.path.read_bytes(), BASE+extra)
        self.probe.assert_not_called()

    def test_do_not_clobber_changed_identity_or_network(self):
        self.change()
        raw = self.path.read_bytes()
        for search, replacement in ((b"VMnet19", b"VMnet18"), (b"22:33", b"22:34"),
                                    (b"56 4d", b"56 5d"), (b"FALSE", b"TRUE")):
            before = raw.replace(search, replacement)
            self.path.write_bytes(before)
            for restore in (True, False):
                with self.assertRaises(IsolationError):
                    self.change(restore)
            self.assertEqual(self.path.read_bytes(), before)
        self.path.write_bytes(raw)
        offline._journal(self.path).write_bytes(b"corrupted")
        with self.assertRaises(IsolationError):
            self.change(True)
        self.assertEqual(self.path.read_bytes(), raw)

    def test_refuse_open_and_recheck_before_replacement(self):
        self.cold.side_effect = IsolationError("open")
        with self.assertRaises(IsolationError):
            self.change()
        self.assertFalse(offline._journal(self.path).exists())
        self.cold.side_effect = [None, IsolationError("now open")]
        with self.assertRaises(IsolationError):
            self.change()
        self.assertEqual(self.path.read_bytes(), BASE)
        self.cold.side_effect = None
        self.change()
        self.change(True)
        self.assertEqual(self.path.read_bytes(), BASE)

    def test_external_write_during_probe_and_retry_without_lost_origin(self):
        other = BASE+b'guestOS = "windows11-64"\r\n'
        self.probe.side_effect = lambda _: self.path.write_bytes(other)
        with self.assertRaises(IsolationError):
            self.change()
        self.assertEqual(self.path.read_bytes(), other)
        self.probe.side_effect = None
        self.change()
        self.change(True)
        self.assertEqual(self.path.read_bytes(), other)

    def test_one_writer_only_and_failed_backup(self):
        with offline._exclusive(offline._journal(self.path)):
            with self.assertRaises(IsolationError):
                self.change()
        with patch.object(offline.settings, "atomic_write", side_effect=OSError()):
            with self.assertRaises(OSError):
                self.change()
        self.assertEqual(self.path.read_bytes(), BASE)

    def test_cold_actions_never_load_or_start_proxy(self):
        with (patch.object(ui, "send") as send, patch.object(ui, "verify_adapter") as verify,
              patch.object(ui, "route") as route, patch.object(ui, "Gateway") as gateway,
              patch.object(ui, "probe_port") as probe):
            for action, expected in (("deploy","deployed"), ("restore","restored")):
                ui.run(dict(action=action, vmx=str(self.path), vmnet=19), None, None)
                self.assertEqual(send.call_args.args[0], expected)
                self.assertNotIn(str(self.path), str(send.call_args))
            verify.assert_called_once()
            probe.assert_called_once_with(None, 19)
            route.assert_not_called()
            gateway.assert_not_called()
