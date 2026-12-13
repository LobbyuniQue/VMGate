"""Simulate Linux guest recovery. No shell, system service or network commands run."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from deploy.kit import GUEST_BUILD


SCRIPT = Path(__file__).resolve().parents[1] / "deploy" / "linux-setup.sh"
CODE = compile(SCRIPT.read_text(encoding="utf-8").split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0],
               str(SCRIPT), "exec")
GUARD = "vmgate-guard.service"
NETWORKD = "systemd-networkd.service"


class Guest:
    def __init__(self, root):
        self.root = root
        kit = root / "kit"
        kit.mkdir()
        cfg = dict(gateway="192.168.163.1", guest="192.168.163.20", prefix=24,
                   port=18443, pairingId="test", guestFormat=2, guestBuild=GUEST_BUILD, removalOnly=True)
        (kit / "gateway.json").write_text(json.dumps(cfg), encoding="utf-8")
        ns = self.ns = {"__name__": "isolated"}
        with patch.object(sys, "argv", ["test", str(kit), "undo"]):
            exec(CODE, ns)
        self.base = base = root / "vmgate"
        base.mkdir()
        self.state = base / "state.json"
        ns.update(REMOVAL_ONLY=True,base=base, state=self.state, policy=base / "egress.nft", unit=root / GUARD)
        for key in ("dependency", "network", "envfile", "shellenv"):
            ns[key] = root / key
        ns["paths"] = [ns[k] for k in ("unit", "dependency", "network", "envfile", "shellenv")]
        self.link = root / "network-pre.target.wants" / GUARD
        self.link.parent.mkdir()
        for path in ns["paths"] + [ns["receipt"], ns["policy"], self.link]:
            path.write_text("mock", encoding="utf-8")
        self.state.write_text(json.dumps(dict(bindingId="test", guestFormat=2, guestBuild=GUEST_BUILD, prefix=24, ip=cfg["guest"], gw=cfg["gateway"],
                                              port=18443, dev="eth0", stage="installed")))
        ns["os"] = Mock(wraps=os)
        ns["os"].geteuid = Mock(return_value=0)
        ns["shutil"] = Mock()
        ns["shutil"].which.return_value = "nft"
        ns["cmd"] = self.cmd
        ns["ask"] = lambda _: "RESTORE"
        self.loaded = self.active = self.enabled = self.required = self.table = True
        self.ignore = self.fault = None
        self.calls = []
        self.output = io.StringIO()

    def run(self, action="undo"):
        self.ns["action"] = action
        with redirect_stdout(self.output):
            self.ns["main"]()

    def cmd(self, *args, check=True):
        self.calls.append(args)
        out = ""
        if self.fault == len(self.calls):
            if check:
                raise RuntimeError("simulated command failure")
            return types.SimpleNamespace(stdout="", stderr="simulated failure", returncode=1)
        if args == ("ip","-j","link","show"):
            flags = [] if self.ignore=="disabled-adapter" else ["UP"]
            if self.ignore=="carrier": flags.append("LOWER_UP")
            out = json.dumps([dict(ifname="eth0",flags=flags,operstate="UP" if self.ignore=="connected" else "DOWN")])
        elif args == ("systemd-detect-virt", "--vm"):
            out = "vmware"
        elif args == ("systemctl", "is-active", NETWORKD):
            out = "active"
        elif args[:3] == ("systemctl", "show", GUARD):
            if self.ignore != "status":
                load = "loaded" if self.loaded else "not-found"
                active = "active" if self.active else "inactive"
                enabled = "enabled" if self.enabled else ("disabled" if self.loaded else "")
                out = f"LoadState={load}\nActiveState={active}\nUnitFileState={enabled}\n"
        elif args[:3] == ("systemctl", "show", NETWORKD):
            out = "network.target" + (" " + GUARD if self.required else "")
        elif args == ("systemctl", "disable", GUARD):
            if self.ignore != "disable":
                self.enabled = False
            if self.ignore != "link":
                self.link.unlink(missing_ok=True)
        elif args == ("systemctl", "daemon-reload"):
            if self.ignore != "dependency":
                self.required = self.ns["dependency"].exists()
            if self.ignore != "unit":
                self.loaded = self.ns["unit"].exists()
        elif args == ("systemctl", "stop", GUARD):
            if self.required:
                raise AssertionError("Stopping a service still required by networkd")
            if self.ignore != "stop":
                self.active = False
        elif args in (("networkctl", "reload"), ("networkctl", "reconfigure", "eth0")):
            pass
        elif args == ("nft", "-j", "list", "tables"):
            tables = [{"table": {"name": "vmgate_guest", "family": "ip"}}]
            if self.table:
                tables.append({"table": {"name": "vmgate_guest", "family": "inet"}})
            out = json.dumps({"nftables": tables}) if self.ignore != "nft-status" else "{}"
        elif args == ("nft", "delete", "table", "inet", "vmgate_guest"):
            if not self.table or self.active or self.required or self.loaded or self.enabled:
                raise AssertionError("Repeated or premature nft delete")
            if self.ignore != "delete":
                self.table = False
        else:
            raise AssertionError(f"Unexpected command: {args}")
        return types.SimpleNamespace(stdout=out, stderr="", returncode=0)


class LinuxUndoTests(unittest.TestCase):
    def assert_restored(self, guest):
        self.assertFalse(any((guest.active, guest.enabled, guest.loaded, guest.required, guest.table)))
        self.assertFalse(guest.base.exists())
        for path in guest.ns["paths"] + [guest.ns["receipt"], guest.link]:
            self.assertFalse(path.exists(), path)

    def assert_retry(self, guest):
        self.assertNotIn("已移除来宾保护", guest.output.getvalue())
        state = json.loads(guest.state.read_text(encoding="utf-8"))
        self.assertEqual(state["stage"], "undoing")
        self.assertTrue(state["undoStep"])
        guest.fault = guest.ignore = None
        guest.run()
        self.assert_restored(guest)

    def test_uninstall_requires_disconnect_and_matching_build(self):
        for fault in ("connected", "newer", "older", "disabled-adapter", "carrier"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as folder:
                g = Guest(Path(folder))
                g.ignore = fault
                if fault in ("older", "newer"):
                    saved = json.loads(g.state.read_text())
                    saved.update(guestBuild=GUEST_BUILD+1 if fault=="newer" else GUEST_BUILD-1)
                    g.state.write_text(json.dumps(saved))
                with self.assertRaises(ValueError):
                    g.run()
                self.assertTrue(g.table and g.active and g.required and g.ns["receipt"].exists())

    def test_confirming_removal_cannot_reuse_a_stale_cable_or_record_check(self):
        for change in ("plug", "record"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as folder:
                g=Guest(Path(folder))
                def confirm(_):
                    if change=="plug":
                        g.ignore="connected"
                    else:
                        record=json.loads(g.state.read_text())
                        record["bindingId"]="next"
                        g.state.write_text(json.dumps(record))
                    return "RESTORE"
                g.ns["ask"]=confirm
                with self.assertRaises(ValueError):
                    g.run()
                self.assertTrue(g.table and g.active and g.required and g.ns["receipt"].exists())
                self.assertEqual(json.loads(g.state.read_text())["stage"],"installed")

    def test_undo_and_repeat_after_success(self):
        with tempfile.TemporaryDirectory() as folder:
            g = Guest(Path(folder))
            g.run()
            self.assert_restored(g)
            g.run()
            self.assert_restored(g)
            self.assertEqual(g.calls.count(("networkctl", "reconfigure", "eth0")), 1)

    def test_each_command_can_fail_and_resume(self):
        with tempfile.TemporaryDirectory() as folder:
            sample = Guest(Path(folder))
            sample.run()
        # The new cable preflight runs before confirmation and before journaling.
        self.assertEqual(sample.calls[2], ("ip","-j","link","show"))
        for n, call in enumerate(sample.calls[2:], 3):
            with self.subTest(call=call, index=n), tempfile.TemporaryDirectory() as folder:
                g = Guest(Path(folder))
                g.fault = n
                with self.assertRaises((RuntimeError, ValueError)):
                    g.run()
                self.assertTrue(g.ns["policy"].exists())
                if n in (3,4):
                    self.assertEqual(json.loads(g.state.read_text())["stage"], "installed")
                    self.assertTrue(g.active and g.enabled and g.table and g.ns["receipt"].exists())
                    g.fault = None
                    g.run()
                    self.assert_restored(g)
                else:
                    self.assert_retry(g)

    def test_success_codes_do_not_prove_removal(self):
        for ignored in ("disable", "link", "dependency", "unit", "stop", "delete", "status", "nft-status"):
            with self.subTest(ignored=ignored), tempfile.TemporaryDirectory() as folder:
                g = Guest(Path(folder))
                g.ignore = ignored
                with self.assertRaises((RuntimeError, ValueError)):
                    g.run()
                self.assertTrue(g.ns["policy"].exists())
                self.assert_retry(g)

    def test_file_removal_failures_keep_journal(self):
        for key in ("receipt", "dependency", "network", "envfile", "shellenv", "unit", "policy", "state", "base"):
            with self.subTest(path=key), tempfile.TemporaryDirectory() as folder:
                g = Guest(Path(folder))
                method = "rmdir" if key == "base" else "unlink"
                original = getattr(type(g.root), method)
                def fail(path, *args, **kwargs):
                    if path == g.ns[key]:
                        raise PermissionError("simulated read-only file")
                    return original(path, *args, **kwargs)
                with patch.object(type(g.root), method, fail), self.assertRaises((OSError, ValueError, RuntimeError)):
                    g.run()
                self.assert_retry(g)

    def test_each_interrupted_journal_write_replays_last_step(self):
        steps = ("receipt", "disable", "detach", "network", "stop", "unit", "nft", "cleanup")
        for n, step in enumerate(steps):
            with self.subTest(step=step), tempfile.TemporaryDirectory() as folder:
                g = Guest(Path(folder))
                real_write = g.ns["write"]
                def interrupt(path, body, perm):
                    if path == g.state and json.loads(body).get("undoStep") == step:
                        raise OSError("simulated journal write failure")
                    real_write(path, body, perm)
                with patch.dict(g.ns, write=interrupt), self.assertRaisesRegex(RuntimeError, "undo"):
                    g.run()
                saved = json.loads(g.state.read_text())
                self.assertEqual(saved.get("undoStep"), steps[n-1] if n else None)
                self.assertNotIn("已移除来宾保护", g.output.getvalue())
                g.run()
                self.assert_restored(g)

    def test_partial_snapshot_does_not_reconfigure_an_untouched_interface(self):
        with tempfile.TemporaryDirectory() as folder:
            g = Guest(Path(folder))
            saved = json.loads(g.state.read_text())
            saved["stage"] = "snapshot"
            g.state.write_text(json.dumps(saved))
            for path in g.ns["paths"] + [g.ns["receipt"], g.ns["policy"], g.link]:
                path.unlink()
            g.active = g.enabled = g.loaded = g.required = g.table = False
            g.run()
            self.assert_restored(g)
            self.assertFalse(any(call[0] == "networkctl" for call in g.calls))

    def test_missing_or_wrong_record_never_removes_live_settings(self):
        for case in ("missing", "wrong-kit", "unknown-step"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as folder:
                g = Guest(Path(folder))
                saved = json.loads(g.state.read_text())
                if case == "missing":
                    g.state.unlink()
                else:
                    if case == "wrong-kit":
                        saved["bindingId"] = "other"
                    else:
                        saved.update(stage="undoing", undoStep="unknown")
                    g.state.write_text(json.dumps(saved))
                with self.assertRaises(ValueError):
                    g.run()
                self.assertTrue(all((g.table, g.enabled, g.active, g.required, g.loaded)))
                self.assertTrue(g.ns["receipt"].exists())
                self.assertNotIn("已移除来宾保护", g.output.getvalue())

    def test_cancel_and_block_other_actions_during_recovery(self):
        with tempfile.TemporaryDirectory() as folder:
            g = Guest(Path(folder))
            g.ns["ask"] = lambda _: ""
            with self.assertRaises(ValueError):
                g.run()
            self.assertEqual(json.loads(g.state.read_text())["stage"], "installed")
            self.assertTrue(g.ns["receipt"].exists())
            g.ns["ask"] = lambda _: "RESTORE"
            g.ignore = "delete"
            with self.assertRaises((ValueError, RuntimeError)):
                g.run()
            for action in ("install", "freeze", "check"):
                with self.assertRaisesRegex(ValueError, "undo"):
                    g.run(action)
            self.assert_retry(g)


if __name__ == "__main__":
    unittest.main()
