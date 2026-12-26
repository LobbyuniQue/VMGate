"""RC4 shared entry contract and route diagnostics. No live networking required."""
import ctypes as ct
import json
from pathlib import Path
import socket
import sys
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller import Controller
from experimental.g7_console import G7Controller
import link_guard as guard
from node_panel import Picker
import settings


class RouteHintTests(unittest.TestCase):
    def test_raw_adapter_identifiers_never_leave_the_host(self):
        for driver, label, expected in (
                (53, "ExampleClientTun", "tunnel"), (6, "WireGuard Example", "tunnel"),
                (131, "", "tunnel"), (53, "Custom", "virtual"), (6, "VMware Virtual", "virtual"),
                (6, "USB LAN", "ethernet"), (71, "Wi-Fi", "wifi"), (23, "ppp", "other")):
            item = guard._Adapter(type=driver, description=label, friendly="private user name")
            with self.subTest(kind=expected):
                self.assertEqual(guard._route_kind(item), expected)

    def test_no_system_dns_no_packet_and_exact_destination(self):
        item = guard._Adapter(length=ct.sizeof(guard._Adapter), type=6, index=72,
                              status=1, description="Ethernet")
        lib = Mock()

        def best(dst, index):
            target = ct.cast(dst, ct.POINTER(guard._Inet)).contents
            self.assertEqual(target.family, socket.AF_INET)
            self.assertEqual(target.packed(), b"\x01\x00\x00\x01")
            self.assertEqual(target.port, 0)
            index._obj.value = 72
            return 0

        lib.GetBestInterfaceEx.side_effect = best
        with (patch.object(guard.sys, "platform", "win32"), patch.object(guard, "_iphlp", return_value=lib),
              patch.object(guard, "_buffer", return_value=ct.pointer(item)),
              patch.object(socket, "getaddrinfo", side_effect=AssertionError),
              patch.object(socket, "socket", side_effect=AssertionError)):
            for x in ("host.example", "::1", "127.0.0.1", "239.0.0.1", None, 123):
                self.assertEqual(guard.route_hint(x), "unknown")
            lib.GetBestInterfaceEx.assert_not_called()
            self.assertEqual(guard.route_hint("1.0.0.1"), "ethernet")
            item.status = 2
            self.assertEqual(guard.route_hint("1.0.0.1"), "unknown")
            item.status, item.index = 1, 42
            self.assertEqual(guard.route_hint("1.0.0.1"), "unknown")
            lib.GetBestInterfaceEx.side_effect = OSError("sensitive interface name")
            self.assertEqual(guard.route_hint("1.0.0.1"), "unknown")

    def test_read_only_hint_is_optional_and_never_activates_non_windows(self):
        with patch.object(guard.sys, "platform", "linux"), patch.object(guard, "_iphlp", side_effect=AssertionError):
            self.assertEqual(guard.route_hint("1.1.1.1"), "unknown")


class ConsoleBatchTests(unittest.TestCase):
    def test_control_paths_are_reachable_during_a_batch(self):
        for cls in (Controller, G7Controller):
            ctrl = cls.__new__(cls)
            ctrl.nodes = Mock()
            ctrl.nodes.progress.return_value = {"total": 5, "done": 2}
            ctrl.operation, ctrl._panel_lock = threading.Lock(), threading.Lock()
            request = {"op": "progress", "token": "session", "revision": "abc"}
            with self.subTest(kind=cls.__name__), ctrl.operation, ctrl._panel_lock:
                self.assertEqual(ctrl.perform("nodes", request), {"total": 5, "done": 2})
                ctrl.nodes.progress.assert_called_once_with(request)
                self.assertEqual(ctrl.perform("nodes", {"op": "cancel"}), {"ok": True})
                ctrl.nodes.cancel.assert_called_once_with()

    def test_g7_draft_can_be_incomplete_without_reusing_saved_password(self):
        ctrl = G7Controller.__new__(G7Controller)
        ctrl._require_config = Mock()
        ctrl._panel_lock = threading.Lock()
        host = dict(scheme="socks5", host="1.1.1.1", port=1080)
        old = dict(host, username="test", password="private-sample")
        ctrl.config = dict(secondHop=old)
        with patch.object(Controller, "perform", return_value={"ok": True}) as do:
            for op in ("list", "favorite", "confirm", "select", "prepare"):
                draft = dict(host, port=0, auth="keep")
                ctrl.perform("nodes", {"op": op, "fixed": draft})
                self.assertEqual(do.call_args.args[1]["fixed"], {})
                self.assertEqual(draft["auth"], "keep")
            ctrl.perform("nodes", {"op": "list", "fixed": dict(host, auth="keep")})
            self.assertEqual(do.call_args.args[1]["fixed"], dict(old, clearPassword=True))
            ctrl.perform("nodes", {"op": "list", "fixed": dict(host, auth="none")})
            self.assertEqual(do.call_args.args[1]["fixed"]["password"], "")
            do.reset_mock()
            for op in ("test", "test-batch", "resolve", "resolve-preview", "update"):
                with self.assertRaises(ValueError):
                    ctrl.perform("nodes", {"op": op, "fixed": dict(host, host="8.8.8.8", auth="keep")})
            do.assert_not_called()

    def test_native_picker_keeps_its_bound_fixed_route(self):
        relay = {"scheme": "socks5", "host": "1.1.1.1", "port": 1080,
                 "username": "sample", "password": "private-fixture"}
        with patch("node_panel.NodeService") as nodes:
            send = Mock()
            picker = Picker({"fixed": relay}, send)
            for op in ("test-batch", "resolve-preview", "progress", "list"):
                with self.assertRaisesRegex(ValueError, "无效"):
                    picker.perform("nodes", dict(op=op, fixed={}))
            nodes.return_value.command.assert_not_called()
            self.assertNotIn("private-fixture", json.dumps(picker.state()))
            self.assertNotIn("1.1.1.1", json.dumps(picker.state()))
            reply = picker.perform("nodes", {"op": "close"})
            picker.delivered(reply)
            self.assertTrue(picker.closed.is_set())
            with self.assertRaisesRegex(ValueError, "无效"):
                picker.perform("nodes", {"op": "list"})
            send.assert_called_once_with("closed", "")


if __name__ == "__main__":
    unittest.main()
