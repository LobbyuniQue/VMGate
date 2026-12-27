"""Account-local RC -> stable migration through the public command path, no network."""
from copy import deepcopy
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import host_version
import mihomo
from node_library import Library
from node_service import NodeService
import settings
import subscriptions


@unittest.skipUnless(os.name == "nt", "Windows DPAPI")
class CatalogMigration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=temp.name))
        self.enterContext(patch.object(host_version, "VERSION", "v1.6.0"))
        self.enterContext(patch.object(mihomo, "installed", return_value=True))
        for func in ("getaddrinfo", "create_connection"):
            self.enterContext(patch.object(socket, func, side_effect=AssertionError("unexpected network access")))
        self.rc = Library(settings.local_directory(preview=True))
        self.svc = NodeService()
        self.live = self.svc.library
        self.regions = {}
        self.db = SimpleNamespace(lookup=lambda ip: self.regions.get(str(ip), "US"))
        self.enterContext(patch.object(self.svc, "_countries", return_value=self.db))
        self.url = "https://feed.example.org/p?token=example-private"
        self.text = "trojan://entry-private@first.example.org:443\nsocks5://8.8.4.4:8080"
        self.route = dict(settings.DEFAULT, upstream=dict(settings.DEFAULT["upstream"], port=8118))
        self.before = deepcopy(self.route)
        items, counts = subscriptions.parse(self.text, self.db)
        data, _ = self.rc.prepare(self.rc.read(), items, counts, "Preview", self.url, force_verify=True)
        self.rc.pin(data, next(iter(data["nodes"])), "1.1.1.1", self.db)
        next(iter(data["nodes"].values())).update(alias="Preferred", favorite=True, last={"ok": True},
                                                   lastSuccess=123, measurementScope="private")
        data["measurementKey"] = "00" * 32
        self.rc.save(data)
        self.stable = settings.local_directory()
        self.fixtures = {}
        for item in ("VMGate/config.json", "VMGate/rules.json", "VMGate/receipt.json",
                     "VMGate-Lab/G7-Web-03/paired/g7.json", "VMGate-Lab/G7-Web-03/paired/receipt.json",
                     "VMGate-Lab/agentless/rollback.json"):
            path = self.root / item
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(os.urandom(45))
            self.fixtures[path] = path.read_bytes()
        self.fixtures[self.rc.path] = self.rc.path.read_bytes()

    def tearDown(self):
        self.assertEqual(self.route, self.before)
        for path, content in self.fixtures.items():
            self.assertEqual(path.read_bytes(), content, path.name)

    def call(self, op, *, online=False, **fields):
        state = self.svc.command(dict(op="list"), self.route, "local", online)
        payload = dict(op=op, token=state["token"], revision=state["revision"], **fields)
        result = self.svc.command(payload, self.route, "local", online)
        for private in ("entry-private", "example-private", "1.1.1.1", "measurementKey", "https://"):
            self.assertNotIn(private, json.dumps(result))
        return result

    def proposal(self):
        p = self.call("migrate-preview")
        self.assertTrue(p["proposal"])
        return p["proposal"]

    def test_01_first_import_rechecks_regions_and_drops_old_authority(self):
        self.assertTrue(self.call("list")["migrateAvailable"])
        draft = self.call("migrate-preview")
        self.assertEqual(draft["migration"], dict(added=2, sources=1, skipped=0, conflicts=0,
                                                  duplicates=0, clearedPins=1))
        self.assertFalse(self.live.path.exists())
        state = self.call("confirm", proposal=draft["proposal"])
        self.assertEqual(len(state["nodes"]), 2)
        self.assertTrue(state["sources"][0]["forceVerify"])
        new = self.live.read()
        self.assertNotIn("measurementKey", new)
        self.assertFalse(new["nodes"].keys() & self.rc.read()["nodes"].keys())
        row = next(iter(new["nodes"].values()))
        self.assertEqual(row["alias"], "Preferred")
        self.assertTrue(row["favorite"])
        self.assertFalse(row["country"])
        self.assertFalse(set(row) & {"pin", "last", "lastSuccess", "measurementScope"})
        self.assertNotIn(b"entry-private", self.live.path.read_bytes())
        with self.assertRaisesRegex(ValueError, "解析"):
            self.call("select", id=row["id"])
        with self.assertRaises(ValueError):
            self.call("confirm", proposal=draft["proposal"])

    def test_02_repeat_noop_preserves_current_names_favorites_and_ids(self):
        self.call("confirm", proposal=self.proposal())
        data = self.live.read()
        row = next(iter(data["nodes"].values()))
        row.update(alias="Stable", favorite=False)
        self.live.save(data)
        baseline = self.live.path.read_bytes()
        repeat = self.call("migrate-preview")
        self.assertIsNone(repeat["proposal"])
        self.assertEqual(repeat["migration"], dict(added=0, sources=0, skipped=0, conflicts=0,
                                                   duplicates=2, clearedPins=0))
        self.assertEqual(baseline, self.live.path.read_bytes())

    def test_03_discard_and_cancel_never_write(self):
        for action in ("discard", "cancel"):
            token = self.proposal()
            self.call(action, proposal=token)
            with self.assertRaises(ValueError):
                self.call("confirm", proposal=token)
            self.assertFalse(self.live.path.exists())

    def test_04_replace_failure_leaves_stable_library_identical(self):
        items, counts = subscriptions.parse("socks5://9.9.9.9:1080", self.db)
        stable, _ = self.live.prepare(self.live.read(), items, counts, "Keep")
        self.live.save(stable)
        files = {p: p.read_bytes() for p in self.live.path.parent.iterdir()}
        token = self.proposal()
        with patch.object(settings.os, "replace", side_effect=PermissionError("synthetic fault")), \
                self.assertRaisesRegex(ValueError, "写入"):
            self.call("confirm", proposal=token)
        self.assertEqual(files, {p: p.read_bytes() for p in self.live.path.parent.iterdir()})

    def test_stale_source_or_changed_target_requires_new_preview(self):
        token = self.proposal()
        self.rc.save(self.rc.read())
        self.fixtures[self.rc.path] = self.rc.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "过期"):
            self.call("confirm", proposal=token)
        self.assertFalse(self.live.path.exists())
        token = self.proposal()
        self.live.save(self.live.read())
        baseline = self.live.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "过期"):
            self.call("confirm", proposal=token)
        self.assertEqual(baseline, self.live.path.read_bytes())

    def test_online_other_roots_and_rc_cannot_migrate(self):
        self.assertFalse(self.call("list", online=True)["migrateAvailable"])
        with self.assertRaises(ValueError):
            self.call("migrate-preview", online=True)
        token = self.proposal()
        with self.assertRaises(ValueError):
            self.call("confirm", online=True, proposal=token)
        self.assertIsNone(Library(self.root / "foreign").preview_source())
        with patch.object(host_version, "VERSION", "v1.5-rc.7"):
            self.assertIsNone(Library().preview_source())
        self.assertFalse(self.live.path.exists())

    def test_conflict_and_invalidated_addresses_do_not_replace_current_data(self):
        items, counts = subscriptions.parse("socks5://8.8.8.8:1080", self.db)
        data, _ = self.live.prepare(self.live.read(), items, counts, "Existing", self.url)
        self.live.save(data)
        baseline = self.live.path.read_bytes()
        result = self.call("migrate-preview")
        self.assertEqual(result["migration"]["conflicts"], 1)
        self.assertIsNone(result["proposal"])
        self.assertEqual(self.live.path.read_bytes(), baseline)
        self.regions["8.8.4.4"] = "HK"
        self.assertEqual(self.call("migrate-preview")["migration"]["skipped"], 1)

    def test_lost_trust_before_confirm(self):
        token = self.proposal()
        self.regions["8.8.4.4"] = "CN"
        with self.assertRaises(ValueError):
            self.call("confirm", proposal=token)
        self.assertFalse(self.live.path.exists())

    def test_corrupt_ciphertext_kept_and_diagnostics_redacted(self):
        self.rc.path.write_bytes(b"corrupt example-private")
        self.fixtures[self.rc.path] = self.rc.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "加密节点库") as ctx:
            self.call("migrate-preview")
        self.assertNotIn("example-private", str(ctx.exception))
        self.assertFalse(self.live.path.exists())
