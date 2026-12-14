"""Control-plane deadlines, stale drafts and deployed receipt compatibility."""
import contextlib
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import controller
from controller import Controller, RevisionConflict
from test_control import FakeEngine, FakeDeploy
from test_core import LocalServer, read_head, hello


def enroll(c):
    c.perform("kit", {})
    spec = c.deploy.spec
    receipt = {k:spec[k] for k in ("pairingId", "listenIp", "listenPort", "guestIp")}
    receipt.update(schema=1, platform="Windows", installed=True)
    c.perform("guest", {"receipt":receipt})
    return receipt


class HoldingProxy(socketserver.StreamRequestHandler):
    def handle(self):
        with contextlib.suppress(OSError):
            self.connection.settimeout(100)
            if not read_head(self.connection):
                return
            self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            self.connection.recv(4096)
            self.connection.sendall(b"ACK")
            self.connection.recv(1)


class ExpiryIntegration(unittest.TestCase):
    def test_busy_controller_disconnects_existing_tcp_and_closes_listener(self):
        self.verify_deadline(0.9)

    def verify_deadline(self, seconds):
        """Run with 75 for the release smoke check. Both peers are loopback only."""
        with tempfile.TemporaryDirectory() as tmp, LocalServer(("127.0.0.1", 0), HoldingProxy) as proxy, \
                patch.object(controller, "VALID_FOR", seconds):
            threading.Thread(target=proxy.serve_forever, daemon=True).start()
            c = Controller(tmp, FakeDeploy(), background=False)
            guard = threading.Thread(target=c.expiry_guard, daemon=True)
            watch = threading.Thread(target=c.watchdog, daemon=True)
            try:
                enroll(c)
                with socket.socket() as candidate:
                    candidate.bind(("127.0.0.1", 0))
                    address = candidate.getsockname()
                c.config["upstream"]["port"] = proxy.server_address[1]
                cfg = replace(core.Config.read(c.config), listen=address[0], guest=address[0],
                              port=address[1], regional=False, upstream="127.0.0.1",
                              upstream_port=proxy.server_address[1])
                with patch.object(core.Config, "read", return_value=cfg), \
                        patch.object(core, "_probe", AsyncMock(return_value={"ok":True})):
                    c.perform("start", {"revision":c._start_revision()})
                started = time.monotonic()
                with c.operation, socket.create_connection(address, 3) as client:
                    guard.start()
                    watch.start()
                    client.sendall(b"CONNECT 8.8.8.8:443 HTTP/1.1\r\n\r\n")
                    self.assertIn(b"200", read_head(client))
                    client.sendall(hello(None))
                    self.assertEqual(client.recv(3), b"ACK")
                    client.settimeout(seconds + 4)
                    try:
                        self.assertEqual(client.recv(1), b"")
                    except (ConnectionResetError, ConnectionAbortedError):
                        pass
                    elapsed = time.monotonic() - started
                    self.assertGreaterEqual(elapsed, seconds - .1)
                    self.assertLess(elapsed, seconds + 3)
                    self.assertFalse(c.engine.admit_gate())
                    with self.assertRaises(OSError):
                        socket.create_connection(address, 2).close()
                    self.assertFalse(c.state()["status"]["online"])
                    return elapsed
            finally:
                c.close()
                for thread in (guard, watch):
                    if thread.ident:
                        thread.join(3)
                c.engine.close()
                proxy.shutdown()


class GuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.now = 100.
        self.c = Controller(tmp.name, FakeDeploy(), FakeEngine, False, clock=lambda:self.now)
        self.receipt = enroll(self.c)
        self.c.perform("start", {"revision":self.c._start_revision()})
        self.addCleanup(self.c.close)

    def test_either_deadline_suffices_even_with_operation_lock(self):
        c = self.c
        for fresh, expired in (("audit","upstream"), ("probe","host")):
            self.now += 50
            c.perform(fresh, {})
            self.now += 25
            with c.operation:
                self.assertFalse(c.engine.admit_gate())
                self.assertTrue(c.expire_if_due())
                self.assertFalse(c.engine.live)
                self.assertFalse(c.state()["verification"][expired]["ok"])
                self.assertEqual(c.state()["health"][expired]["remaining"], 0)
                self.assertFalse(c.expire_if_due())
            c.perform("start", {"revision":c._start_revision()})
            self.assertTrue(c.engine.admit_gate())

    def test_delayed_audit_does_not_renew_expired_deadline(self):
        c = self.c
        def slow(cfg):
            self.now += 76
            return {"ok":True}
        c.deploy.audit_host = slow
        with self.assertRaises(ValueError):
            c.perform("audit", {})
        self.assertFalse(c.engine.live)
        self.assertFalse(c.engine.admit_gate())

    def test_manual_stop_during_probe_and_late_completion(self):
        c = self.c
        def delayed(config):
            c.perform("stop", {})
            return {"ok":True, "exitCountry":"ZZ"}
        c.engine.probe = delayed
        with self.assertRaises(ValueError):
            c.perform("probe", {})
        self.assertFalse(c.online)
        self.assertNotIn("ZZ", str(c.state()["verification"]))

    def test_legacy_and_fresh_receipt_dates_survive_restart(self):
        c = self.c
        self.assertIsNone(c.state()["verification"]["guest"]["checkedAt"])
        c.perform("guest", {"receipt":dict(self.receipt, checkedAt="2026-01-02T12:00:00Z")})
        check = c.state()["verification"]["guest"]
        self.assertTrue(check["snapshot"] and check["importedAt"])
        self.assertIn("2026-01-02", check["checkedAt"])
        self.assertEqual(Controller(c.directory, FakeDeploy(), FakeEngine, False).state()["verification"]["guest"],check)
        for ts in (None, "invalid", "2025-12-10T14:00:00Z"):
            with self.assertRaises(ValueError):
                c.perform("guest", {"receipt":dict(self.receipt, checkedAt=ts)})
        self.assertEqual(json.loads(c.receipt_path.read_text())["checkedAt"],check["checkedAt"])

    def test_guest_clock_correction_preserves_local_import_time_and_replay_checks(self):
        c = self.c
        future = (datetime.now(timezone.utc) + timedelta(hours=16)).isoformat()
        c.perform("guest", {"receipt":dict(self.receipt, checkedAt=future, importedAt=future)})
        warning = c.state()["verification"]["guest"]
        self.assertIn("时钟", warning["message"])
        self.assertNotEqual(warning["importedAt"], future)
        restarted = Controller(c.directory, FakeDeploy(), FakeEngine, False)
        self.addCleanup(restarted.close)
        self.assertEqual(restarted.state()["verification"]["guest"], warning)
        imported = datetime.fromisoformat(warning["importedAt"])
        corrected = imported + timedelta(seconds=1)
        restarted.perform("guest", {"receipt":dict(self.receipt, checkedAt=corrected.isoformat())})
        current = restarted.state()["verification"]["guest"]
        self.assertEqual(current["checkedAt"], corrected.isoformat())
        self.assertNotIn("时钟", current["message"])
        with self.assertRaises(ValueError):
            restarted.perform("guest", {"receipt":dict(self.receipt, checkedAt=imported.isoformat())})

    def test_guest_clock_exception_is_bounded_and_requires_host_timestamp(self):
        c = self.c
        now = datetime.now(timezone.utc)
        future = (now + timedelta(hours=16)).isoformat()
        c.perform("guest", {"receipt":dict(self.receipt, checkedAt=future)})
        disk = c.receipt_path.read_bytes()
        for ts in (None, "invalid", (now - timedelta(minutes=6)).isoformat(),
                   (now + timedelta(minutes=6)).isoformat()):
            with self.subTest(ts=ts), self.assertRaises(ValueError):
                c.perform("guest", {"receipt":dict(self.receipt, checkedAt=ts, importedAt=future)})
            self.assertEqual(c.receipt_path.read_bytes(), disk)
        saved = json.loads(disk)
        imported = datetime.fromisoformat(saved["importedAt"])
        for previous in (dict(saved, importedAt=None),
                         dict(saved, checkedAt=(imported + timedelta(minutes=5)).isoformat())):
            c.receipt_path.write_text(json.dumps(previous), encoding="utf-8")
            restarted = Controller(c.directory, FakeDeploy(), FakeEngine, False)
            self.addCleanup(restarted.close)
            self.assertNotIn("时钟", restarted.state()["verification"]["guest"]["message"])
            with self.assertRaises(ValueError):
                restarted.perform("guest", {"receipt":dict(self.receipt, checkedAt=imported.isoformat())})
        c.perform("guest", {"receipt":dict(self.receipt, checkedAt=(imported - timedelta(minutes=5)).isoformat())})

    def test_two_drafts_withdrawal_wins_and_invalid_save_does_not_lock(self):
        c = self.c
        c.perform("save", dict(c.state()["config"], revision=c.revision, allowedRuleIds=["claude.ai"]))
        draft = dict(c.state()["config"], revision=c.revision)
        c.perform("save", dict(draft, allowedRuleIds=[]))
        c.perform("start", {"revision":c._start_revision()})
        disk = c.config_path.read_bytes()
        draft["upstream"]["port"] = 8889
        for action in ("save", "region"):
            with self.assertRaises(RevisionConflict):
                c.perform(action, draft)
        with self.assertRaises(ValueError):
            c.perform("save", dict(draft, revision=c.revision, guestIp=draft["listenIp"]))
        self.assertTrue(c.online and c.engine.live)
        self.assertEqual(c.config["allowedRuleIds"], [])
        self.assertEqual(c.config_path.read_bytes(), disk)
