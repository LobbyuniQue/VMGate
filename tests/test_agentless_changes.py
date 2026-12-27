"""RC5 live binding and timing barriers. No external traffic or VMware required."""
import asyncio
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from test_agentless import VMX, SWITCHES
from deploy import identity
from experimental.agentless import binding, changes, flows, gateway
from experimental.agentless import __main__ as ui


class Fixture(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(folder).resolve()/"测试.vmx"
        self.replace(VMX)
        self.target = binding.Binding.inspect(self.path, 19)

    def replace(self, content):
        tmp = self.path.with_suffix(".tmp")
        tmp.write_bytes(content.encode("utf8"))
        os.replace(tmp, self.path)

    def gate(self):
        self.enterContext(patch.object(gateway, "strict_config", return_value={"upstream": {"scheme":"http"}}))
        self.enterContext(patch.object(gateway, "verify_adapter"))
        self.sample = self.enterContext(patch.object(gateway.link_guard, "sample_private_switch",
                                                     return_value="link"))
        self.enterContext(patch.object(gateway.link_guard, "route_notifications",
                                       side_effect=lambda _: contextlib.nullcontext()))
        self.engine = self.enterContext(patch.object(gateway, "SwitchEngine")).return_value
        self.engine.start.side_effect = lambda _: setattr(self.engine, "verified_at", time.monotonic())
        instance = gateway.Gateway(self.target, {}, None, "")
        self.addCleanup(instance.close)
        return instance


class FileChanges(Fixture):
    def test_device_changes_and_classification(self):
        cases = [
            (VMX+'ethernet1.present = "TRUE"\nethernet1.startConnected = "FALSE"\n', "extra_adapter"),
            (VMX.replace('"TRUE"', '"FALSE"'), "missing_adapter"),
            (VMX.replace("custom", "nat"), "nat"),
            (VMX.replace("custom", "bridged"), "bridged"),
            (VMX.replace("VMnet19", "VMnet3"), "network"),
            (VMX.replace("ethernet0", "ethernet1"), "identity"),
            (VMX+'ethernet0.pciSlotNumber = "162"\n', "identity"),
            (VMX+'ethernet0.virtualDev = "vmxnet3"\n', "identity"),
            (VMX.replace("22:33", "22:34"), "identity"),
            (VMX.replace("00 02", "00 03"), "identity"),
            (VMX+'pciPassthru0.present = "TRUE"\n', "unverified"),
            (VMX+'.include = "other.vmx"\n', "unverified"),
            (VMX+'ethernet0.present = "FALSE"\n', "unverified"),
            (VMX+'ethernet1.present = invalid\n', "unverified"),
            (VMX+'\x00', "unverified"),
        ]
        for data, reason in cases:
            with self.subTest(reason=reason):
                self.replace(data)
                with self.assertRaises(identity.AdapterError) as err:
                    self.target.check_file()
                self.assertEqual(err.exception.reason, reason)
                message = ui.explain("vm."+reason)
                self.assertEqual(str(err.exception), message)
                self.assertNotIn(str(self.path), message)
                self.assertNotIn("已锁网", message)
        self.assertIn("仍可能联网", ui.explain("vm.extra_adapter"))

    def test_irrelevant_rewrites_and_disabled_slots_do_not_kill_session(self):
        self.replace(VMX+'ethernet1.present = "FALSE"\nethernet1.connectionType = "nat"\n'
                     'ethernet0.connected = "TRUE"\nmemsize = "4096"\n')
        self.target.check_file()
        # G7 pairing digest and output schema must not acquire RC5-only fields.
        legacy = identity.parse_vmx(self.path.read_bytes(), os.path.normcase(str(self.path)), "vmnet19")
        self.assertEqual(set(legacy), {"name", "mac", "vm"})
        self.assertEqual(legacy["vm"], self.target.machine)

    def test_missed_event_still_requires_full_parse_at_deadline(self):
        monitor = changes.Monitor(self.target, lambda: False)
        monitor.check(10)
        before = self.path.stat()
        self.path.write_bytes(VMX.replace("VMnet19", "VMnet18").encode("utf8"))
        os.utime(self.path, ns=(before.st_atime_ns, before.st_mtime_ns))
        monitor.check(10.04)
        with self.assertRaises(identity.AdapterError):
            monitor.check(10+changes.RECHECK)

    def test_no_event_support_and_missing_file(self):
        monitor = changes.Monitor(self.target, None)
        monitor.check(0)
        self.replace(VMX+'ethernet2.present = "TRUE"\n')
        with self.assertRaisesRegex(identity.AdapterError, "多张"):
            monitor.check(.05)
        self.path.unlink()
        with self.assertRaisesRegex(identity.AdapterError, "无法确认"):
            monitor.check(.10)

    @unittest.skipUnless(sys.platform == "win32", "Windows notification handle")
    def test_real_directory_notification_rearms_after_atomic_replace(self):
        with changes.directory_events(self.path.parent) as changed:
            self.assertIsNotNone(changed)
            for record in (VMX+"\n", VMX, VMX+'ethernet2.present = "TRUE"\n'):
                self.replace(record)
                end = time.monotonic() + 1
                while not changed():
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.005)

    def test_terminal_hot_add_while_session_allows_peers(self):
        gate = self.gate()
        gate.active = True
        gate.engine.cable_pending = False
        gate.vm_until = gate.host_until = gate.pulse_until = time.monotonic()+3
        self.assertTrue(gate.peer_allowed())
        ready = threading.Event()
        self.sample.side_effect = lambda _: (ready.set(), "link")[1]
        gate._spawn(gate._fast_checks, "link")
        self.assertTrue(ready.wait(1))
        second = VMX+'ethernet1.present = "TRUE"\n'
        self.replace(second)
        self.assertTrue(gate.stopped.wait(1))
        self.assertFalse(gate.peer_allowed())
        self.assertEqual(gate.reason, "vm.extra_adapter")
        gate.threads[0].join(1)
        self.engine.stop.assert_called_once()
        self.assertEqual(self.path.read_bytes(), second.encode("utf8"))
        self.replace(VMX)
        with self.assertRaises(binding.IsolationError):
            gate.start()
        self.assertFalse(gate.allowed())
        self.assertEqual(gate.reason, "vm.extra_adapter")

    def test_parallel_first_snapshot_rechecks_file_before_admission(self):
        barrier = threading.Barrier(3, timeout=2)

        def networks():
            barrier.wait()
            self.replace(VMX+'ethernet1.present = "TRUE"\n')
            return SWITCHES

        def host():
            barrier.wait()
            return set(), []

        def running(device):
            barrier.wait()
            return dict(vm=self.target.machine, mac=self.target.mac)

        with (patch.object(binding.sys, "platform", "win32"),
              patch.object(binding, "network_inventory", networks),
              patch.object(binding, "host_inventory", host),
              patch.object(identity, "running_machine", running),
              patch.object(binding, "_service_state"),
              self.assertRaisesRegex(identity.AdapterError, "多张")):
            self.target.confirm(first=True)

    def test_worker_failure_does_not_authorize_or_connect(self):
        gate = self.gate()
        connect = Mock()
        with (patch.object(binding.sys, "platform", "win32"),
              patch.object(binding, "network_inventory", return_value=SWITCHES),
              patch.object(binding, "host_inventory", side_effect=OSError),
              patch.object(identity, "running_machine"), self.assertRaises(OSError)):
            gate.start(connect=connect)
        self.engine.start.assert_not_called()
        connect.assert_not_called()
        self.assertFalse(gate.allowed())

    def test_expired_vm_proof_cannot_be_renewed(self):
        gate = self.gate()
        gate.vm_until = time.monotonic()-1
        with patch.object(binding.Binding, "confirm"):
            gate._renew_vm()
        self.assertEqual(gate.reason, "vm.inventory")
        self.assertFalse(gate.allowed())

    def test_slow_initial_inventory_expires_before_any_upstream_work(self):
        gate = self.gate()
        with (patch.object(binding.Binding, "confirm"),
              patch.object(gateway.time, "monotonic", side_effect=[100, 100+identity.LIVE_SECONDS]),
              self.assertRaisesRegex(binding.IsolationError, "已过期")):
            gate.start()
        self.engine.start.assert_not_called()
        self.assertFalse(gate.allowed())

    def test_switch_during_cable_callback_fails_before_first_peer(self):
        gate = self.gate()
        def connect(_target, allowed):
            self.assertTrue(allowed())
            self.assertFalse(gate.peer_allowed())
            self.replace(VMX.replace("custom", "bridged"))
        with (patch.object(binding.Binding, "confirm"),
              patch.object(gate, "_spawn"),
              self.assertRaises(identity.AdapterError)):
            gate.probes = 1
            gate.start(connect=connect)
        self.assertEqual(gate.reason, "vm.bridged")
        self.assertFalse(gate.peer_allowed())

    def test_listener_loss_while_admitted_closes_engine(self):
        gate = self.gate()
        gate.engine.cable_pending = False
        gate.active = True
        gate.vm_until = gate.host_until = gate.pulse_until = time.monotonic()+3
        self.sample.side_effect = gateway.link_guard.Unavailable("local")
        gate._spawn(gate._fast_checks, "link")
        self.assertTrue(gate.stopped.wait(1))
        gate.threads[0].join(1)
        self.assertEqual(gate.reason, "host.link")
        self.engine.stop.assert_called_once()

    def test_first_auto_heartbeat_starts_early_without_changing_later_deadlines(self):
        gate = self.gate()
        gate.config = {"secondHop": {"scheme": "socks5"}}
        gate.engine.cable_pending = True
        gate.pulse_until = time.monotonic() + 5
        last = []
        def beat(_token, due):
            last.append((time.monotonic(), due))
            if len(last)==2:
                gate.stop()
            return time.monotonic()
        self.engine.heartbeat.side_effect = beat
        now = time.monotonic()
        gate._pulses(now)
        self.assertEqual(len(last), 2)
        self.assertEqual(last[0][1], now+1)
        self.assertAlmostEqual(last[1][1]-last[0][0], gateway.link_guard.HEARTBEAT, delta=.06)
        self.assertEqual(gate.reason, "manual")

    def test_commands_cannot_resume_a_stopped_worker_or_grant_traffic(self):
        for data in (b"", b"+x", b"+xnot-an-id\n", b"-x"+b"a"*24+b"/7\n", b"OPEN\n",
                     b"+x" + b"f"*250, b"+-?"):
            gate = Mock(stopped=threading.Event())
            view = threading.Event()
            source = io.BytesIO(data)
            with patch.object(ui.sys, "stdin"), patch.object(ui.os, "read", lambda _, n: source.read(n)):
                ui.watch_owner(gate, view)
            gate.stop.assert_called_once()
            gate.engine.disconnect.assert_not_called()
            gate.start.assert_not_called()

    def test_visibility_flow_id_and_eof(self):
        gate = Mock(stopped=threading.Event())
        view = threading.Event()
        source = io.BytesIO(b"+x"+b"a"*24+b"/123\n-")
        with patch.object(ui.sys, "stdin"), patch.object(ui.os, "read", lambda _, n: source.read(n)):
            ui.watch_owner(gate, view)
        gate.stop.assert_called_once()
        gate.engine.disconnect.assert_called_once_with("a"*24, 123)
        self.assertFalse(view.is_set())


class FlowTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_the_selected_task_of_this_session_ends(self):
        window = flows.SwitchTraffic()
        started = []
        async def hold():
            flow = window.begin(54000, "same.example", 443)
            started.append(flow)
            try:
                await asyncio.Event().wait()
            finally:
                window.finish(flow, "closed")
        a = asyncio.create_task(hold())
        b = asyncio.create_task(hold())
        try:
            await asyncio.sleep(0)
            number = started[0].number
            self.assertFalse(window.disconnect("wrong-session", number))
            self.assertTrue(window.disconnect(window.session, number))
            self.assertFalse(window.disconnect(window.session, number))
            await asyncio.gather(a, return_exceptions=True)
            self.assertFalse(b.done())
            self.assertFalse(window.disconnect(window.session, number))
            rows = window.snapshot()["rows"]
            self.assertEqual([row["state"] for row in rows], ["connecting", "disconnected"])
        finally:
            a.cancel()
            b.cancel()
            await asyncio.gather(a,b,return_exceptions=True)
            window.clear()
        self.assertFalse(window.clients)

    async def test_view_has_strict_fields_and_bound(self):
        window = flows.SwitchTraffic()
        try:
            for index in range(40):
                flow = window.begin(5000, "test.example", 443)
                flow.data.update(pid=45, rule="private", app="private", sourcePort=4321)
                flow.data["firstByteMs"] = 13.5
                window.finish(flow, "error", "private", False, "secondHop" if index == 39 else "private")
            view = flows.visible(window.snapshot())
            self.assertEqual(len(view["rows"]), 24)
            self.assertEqual(view["rows"][0]["id"], 40)
            self.assertNotIn("private", json.dumps(view))
            self.assertEqual(view["rows"][0]["firstByteMs"], 13.5)
            self.assertEqual(view["rows"][0]["stage"], "secondHop")
            self.assertIsNone(view["rows"][1]["stage"])
            self.assertEqual(set(view["rows"][0]), {"id","ip","port","host","connectMs",
                                                   "firstByteMs","stage","state","uploaded","downloaded"})
        finally:
            window.clear()
