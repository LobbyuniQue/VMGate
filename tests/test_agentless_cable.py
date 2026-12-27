"""Live-cable policy tests. No real Workstation menus, credentials or network."""
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import AsyncMock, Mock, call, patch

from test_agentless import binding, gateway, ingress, ui, core
from experimental.agentless import cable, offline

FAIL = binding.IsolationError
ACTIVE = 128
DEVICES = [("可移动设备(&D)", 10, 16), ("暂停(&U)\tCtrl+Shift+P", None, 0)]
NETWORK = [("CD/DVD", 50, 16), ("网络适配器", 11, 16)]
PLUG = [("连接(&C)", None, ACTIVE), ("设置(&S)...", None, 0)]
UNPLUG = [("断开连接(&D)", None, ACTIVE), ("设置(&S)...", None, 0)]


class FakeMenu:
    def __init__(self, actions=PLUG):
        self.rows = {0: DEVICES, 10: NETWORK, 11: actions}
        self.toggles = []
        self.after = lambda: None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def root(self):
        return 0

    def items(self, menu):
        return self.rows[menu]

    def choose(self, menu, idx, item):
        if self.rows[menu][idx] != item or not item[1]:
            raise FAIL
        return item[1]

    def apply(self, menu, idx, item, mnemonic):
        if menu != 11 or self.rows[menu][idx] != item:
            raise FAIL
        self.toggles.append(mnemonic)
        self.rows[menu] = PLUG if item == UNPLUG[0] else UNPLUG
        self.after()


class Cable(unittest.TestCase):
    def setUp(self):
        self.target = Mock()
        self.menu = FakeMenu()
        self.window = Mock(return_value=self.menu)
        self.card = self.enterContext(patch.object(offline, "managed_card",
                                                  return_value=("ethernet2", "Test")))
        self.enterContext(patch.object(cable.identity, "_vmrun", return_value=Path("ws/vmrun.exe")))
        self.enterContext(patch.object(cable.time, "sleep"))
        self.live = True

    def connect(self):
        cable.connect(self.target, lambda: self.live, self.window)

    def test_exact_card_verified_once_and_no_repeating_toggle(self):
        self.connect()
        self.window.assert_called_once_with("Test", Path("ws/vmware.exe"))
        self.assertEqual(self.menu.toggles, ["c"])

    def test_explicit_reopen_discards_stale_lease(self):
        self.menu.rows[11] = UNPLUG
        self.connect()
        self.assertEqual(self.menu.toggles, ["d", "c"])

    def test_english_menu(self):
        self.menu.rows = {0: [("&Removable Devices", 10, 16), ("Pa&use", None, 0)],
                          10: [("Network Adapter", 11, 16)], 11: [("&Connect", None, ACTIVE)]}
        self.connect()
        self.assertEqual(self.menu.toggles, ["c"])

    def test_changed_card_or_lost_permission_stops_before_click(self):
        self.live = False
        with self.assertRaises(FAIL):
            self.connect()
        self.window.assert_not_called()
        self.live = True
        self.card.side_effect = [("ethernet2", "Test"), ("ethernet3", "Test")]
        with self.assertRaises(FAIL):
            self.connect()
        self.assertFalse(self.menu.toggles)

    def test_no_reconnect_after_stop_or_if_unplug_fails(self):
        def revoke():
            self.live = False
        self.menu.rows[11] = UNPLUG
        self.menu.after = revoke
        with self.assertRaises(FAIL):
            self.connect()
        self.assertEqual(self.menu.toggles, ["d"])
        self.live = True
        self.menu.rows[11] = UNPLUG
        self.menu.after = lambda: self.menu.rows.update({11: UNPLUG})
        with self.assertRaises(FAIL):
            self.connect()
        self.assertEqual(self.menu.toggles, ["d", "d"])

    def test_ambiguous_disabled_and_unrecognized_menus_never_execute(self):
        for key, entries in (
                (0, DEVICES[:1]), (0, DEVICES * 2),
                (10, NETWORK + [("网络适配器 2", 7, 16)]), (10, NETWORK[:1]),
                (10, [("Network Adapter", 11, 19)]), (11, PLUG + UNPLUG),
                (11, PLUG + [("Other(&C)", None, 0)]), (11, [("Connect", None, ACTIVE)]),
                (11, [("连接(&C)", None, 0)]), (11, [("连接(&C)", None, ACTIVE | 3)]),
                (11, [("连接(&C)", 16, ACTIVE)]), (11, [("Reconnect(&C)", None, ACTIVE)])):
            with self.subTest(entries=entries), patch.dict(self.menu.rows, {key: entries}):
                with self.assertRaises(FAIL):
                    self.connect()
        self.assertFalse(self.menu.toggles)


class Startup(unittest.TestCase):
    def setUp(self):
        self.target = Mock()
        self.enterContext(patch.object(gateway, "strict_config", return_value={"upstream": {"scheme":"http"}}))
        self.enterContext(patch.object(gateway, "verify_adapter"))
        self.enterContext(patch.object(gateway.link_guard, "sample_private_switch"))
        self.engine = self.enterContext(patch.object(gateway, "SwitchEngine")).return_value
        self.engine.start.side_effect = lambda _: setattr(self.engine, "verified_at", time.monotonic())
        self.gate = gateway.Gateway(self.target, {}, None, "")
        self.addCleanup(self.gate.close)
        self.spawn = self.enterContext(patch.object(self.gate, "_spawn"))

    def test_failed_preflight_cannot_connect(self):
        callback = Mock()
        self.engine.start.side_effect = core.Denied("denied")
        with self.assertRaises(core.Denied):
            self.gate.start(connect=callback)
        callback.assert_not_called()
        self.assertFalse(self.gate.allowed())

    def test_adapter_start_cannot_extend_or_resurrect_the_preflight(self):
        self.engine.start.side_effect = lambda _: setattr(self.engine, "verified_at", time.monotonic() - 5)
        connect = Mock()
        self.pulse()
        with self.assertRaises(FAIL):
            self.gate.start(connect=connect)
        connect.assert_not_called()
        self.assertFalse(self.gate.peer_allowed())

    def test_open_needs_guards_then_live_command_then_new_lease(self):
        self.engine.status.return_value = dict(running=True, active=0, exitCountry="US", dhcp=False)
        def verify(**kwargs):
            if not kwargs:
                self.assertFalse(self.gate.peer_allowed())
                self.pulse()
        self.target.confirm.side_effect = verify
        def connect(target, permitted):
            self.assertIs(target, self.target)
            self.engine.start.assert_called_once()
            self.assertEqual(self.target.confirm.call_args_list, [call(first=True), call()])
            self.assertEqual(self.gate.probes, 1)
            self.assertTrue(permitted())
            self.assertFalse(self.engine.peer_gate())
            self.assertFalse(self.gate.status()["open"])
            self.assertEqual(self.spawn.call_args.args[0], self.gate._pulses)
        self.gate.start(connect=connect)
        self.assertTrue(self.gate.status()["waiting"])
        self.assertFalse(self.gate.status()["open"])
        self.engine.status.return_value["dhcp"] = True
        self.assertTrue(self.gate.status()["open"])
        self.gate.stop()
        self.assertFalse(self.gate.status()["open"])

    def pulse(self):
        self.gate.probes = 1

    def test_bad_first_pulse_never_reaches_the_menu(self):
        def verify(**kwargs):
            if not kwargs:
                self.gate.stop("secondHop", "heartbeat")
        self.target.confirm.side_effect = verify
        callback = Mock()
        with self.assertRaises(FAIL):
            self.gate.start(connect=callback)
        callback.assert_not_called()
        self.assertEqual(self.gate.reason, "secondHop.heartbeat")
        self.assertFalse(self.gate.peer_allowed())

    def test_lost_guard_or_menu_error_leaves_no_permission(self):
        self.pulse()
        with self.assertRaises(FAIL):
            self.gate.start(connect=lambda *args: self.gate.stop("host"))
        self.assertFalse(self.gate.allowed())
        self.assertTrue(self.engine.cable_pending)

    def test_menu_error_leaves_switch_unarmed(self):
        self.pulse()
        with self.assertRaises(FAIL):
            self.gate.start(connect=Mock(side_effect=FAIL("missing menu")))
        self.assertFalse(self.gate.peer_allowed())
        self.assertTrue(self.engine.cable_pending)

    def test_manual_start_never_manipulates_workstation(self):
        with patch.object(cable, "connect") as action:
            self.gate.start()
            action.assert_not_called()
        self.assertFalse(self.engine.cable_pending)

    def test_check_does_not_connect_and_invalid_request_is_rejected(self):
        with (patch.object(binding.Binding, "inspect", return_value=self.target),
              patch.object(ui, "probe_port"), patch.object(ui, "verify_adapter"),
              patch.object(ui, "send"), patch.object(ui, "Gateway") as new,
              patch.object(cable, "connect") as action):
            ui.run(dict(action="check", vmx="test.vmx", vmnet=19, autoConnect=True), None, "")
            for value in (1, "true", [], None):
                with self.assertRaises(FAIL):
                    ui.run(dict(action="open", vmx="test.vmx", vmnet=19, autoConnect=value), None, "")
            action.assert_not_called()
            new.assert_not_called()


class Permit(unittest.IsolatedAsyncioTestCase):
    async def test_preflight_has_only_its_own_resolver_connections(self):
        sessions = [core.Session(Mock()), core.Session(Mock())]
        for session in sessions:
            self.addCleanup(session.cancel)
        engine = object.__new__(ingress.SwitchEngine)
        with patch.object(ingress.web.WebEngine, "_verify", new_callable=AsyncMock) as probe:
            for session in sessions:
                await engine._verify(session)
                probe.assert_awaited_with(session)
                self.assertEqual(session.dns_idle, {})
        self.assertIsNot(sessions[0].dns_idle, sessions[1].dns_idle)

    async def test_no_permit_while_connecting_or_after_ack_expiry(self):
        engine = Mock(cable_pending=True)
        session = core.Session(Mock())
        self.addCleanup(session.cancel)
        group = ingress.PipeIngress(engine, session)
        group.process = Mock(returncode=None)
        group.send, group.fail = Mock(), Mock()
        group.ready = True
        group.reader = Mock()
        group.reader.done.return_value = False
        group.bound_at = group.ack = time.monotonic() - 3
        group.first_deadline = group.bound_at + ingress.CABLE_WAIT
        group.watchdog()
        group.timer.cancel()
        group.send.assert_not_called()
        group.fail.assert_not_called()
        engine.cable_pending = False
        group.watchdog()
        group.timer.cancel()
        group.send.assert_called_once_with(b"H", 1)
        group.ack = time.monotonic() - ingress.ACK_WINDOW
        group.watchdog()
        group.fail.assert_called_once()
        self.assertEqual(group.send.call_count, 1)
        group.counter = 0
        group.first_deadline = time.monotonic() - .01
        group.watchdog()
        self.assertEqual(group.fail.call_count, 2)
        self.assertEqual(group.send.call_count, 1)


@unittest.skipUnless(sys.platform == "win32", "Workstation native controls")
class WindowGuards(unittest.TestCase):
    def setUp(self):
        from experimental.agentless import vmware_menu as win
        self.win = win
        self.image = Path("C:/VMware/vmware.exe")
        self.windows = self.stub("windows", [71])
        self.owner = self.stub("owner", (100, 200))
        self.stub("label", "Test - VMware Workstation")
        self.path = self.stub("process_path", self.image)
        self.stub("_enabled", True)
        self.iconic = self.stub("_iconic", False)
        self.foreground = self.stub("_front", 71)
        self.activate = self.stub("_activate", False)
        self.send = self.stub("_post", False)

    def stub(self, name, value):
        return self.enterContext(patch.object(self.win, name, return_value=value))

    def test_missing_ambiguous_or_impostor_frame(self):
        for result in ([], [71, 72]):
            self.windows.return_value = result
            with self.assertRaises(FAIL):
                self.win.Workstation("Test", self.image)
        self.windows.return_value = [71]
        self.path.return_value = self.image.with_name("another.exe")
        with self.assertRaises(FAIL):
            self.win.Workstation("Test", self.image)
        self.send.assert_not_called()

    def test_minimized_popup_and_foreign_foreground_stay_untouched(self):
        win = self.win.Workstation("Test", self.image)
        for icon, popups in ((True, []), (False, [88]), (False, [])):
            self.iconic.return_value = icon
            self.windows.return_value = popups
            self.foreground.return_value = 61
            with patch.object(self.win.os, "getppid", return_value=333):
                with self.assertRaises(FAIL), win:
                    self.fail("unexpected focus")
        self.activate.assert_not_called()
        self.send.assert_not_called()

    def test_stale_menu_handle_and_changed_caption_cannot_dispatch(self):
        win = self.win.Workstation("Test", self.image)
        win.opened = [(12, 100), (13, 101), (14, 102)]
        for popup, content in ((103, PLUG), (102, UNPLUG), (102, [])):
            with (patch.object(win, "focus", return_value=True),
                  patch.object(win, "items", return_value=content),
                  patch.object(self.win, "label", return_value="#32768"),
                  patch.object(self.win, "_visible", return_value=True),
                  patch.object(self.win, "popup_handle", return_value=popup),
                  self.assertRaises(FAIL)):
                win.apply((14, 102), 0, PLUG[0], "c")
        self.send.assert_not_called()
