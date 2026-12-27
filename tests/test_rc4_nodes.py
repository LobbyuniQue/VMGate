"""RC4 node workflows. Synthetic catalog, no listeners, system settings or real network."""
import asyncio
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import core
import link_guard
import mihomo
import node_library
import node_service
import settings
import subscriptions


FIXED = dict(scheme="socks5", host="8.8.8.8", port=1080, username="relay-account", password="relay-secret")
ORIGINAL_KERNEL = mihomo.FirstHop
ENTRY = "socks5://entry-user:entry-secret@1.1.1.1:1080#First"
ROWS = "\n".join([ENTRY, "http://1.1.1.1:1081", "http://9.9.9.9:1082",
                  "http://8.8.4.4:1083", "http://1.0.0.1:1084"])
HOST = "edge.example.org"
DOMAINS = "\n".join([f"trojan://entry-secret@{HOST}:443", f"http://{HOST}:3128",
                     "http://alt.example.org:3128"])
V6 = "2606:4700:4700::1111"


def fake_protection(text, decrypt=False):
    # Exercise the real compare-and-swap and file paths with synthetic data.
    if decrypt:
        return base64.b64decode(text).decode()
    return base64.b64encode(text.encode()).decode()


async def passed(session):
    session.exit_marker = b"test"
    return dict(exitCountry="US", timingsMs={"targetTls": 27, "total": 43, "firstHop": 2})


class FakeKernel:
    def __init__(self, *, on_certificate_error, entry_transport):
        assert entry_transport is None
        self.closed = threading.Event()
        self.on_certificate_error = on_certificate_error
        self.issue = None

    def start(self, route, countries):
        self.config = route
        self.node = route["upstream"]["node"]
        return dict(route, upstream=dict(settings.DEFAULT["upstream"], port=12345), _local_core=self)

    def alive(self):
        return not self.closed.is_set()

    def close(self):
        self.closed.set()

    def dial_issue(self):
        return self.issue


class NodeWorkflows(unittest.TestCase):
    def setUp(self):
        root = self.root = self.enterContext(tempfile.TemporaryDirectory())
        self.service = node_service.NodeService(root)
        self.library = self.service.library
        self.regions = {}
        self.countries = SimpleNamespace(lookup=lambda ip: self.regions.get(str(ip), "US"))
        self.cfg = dict(settings.DEFAULT, secondHop=FIXED, upstream=dict(settings.DEFAULT["upstream"], port=1234))
        self.enterContext(patch.object(settings, "protect", fake_protection))
        self.enterContext(patch.object(self.service, "_countries", return_value=self.countries))
        self.enterContext(patch.object(mihomo, "installed", return_value=True))
        self.enterContext(patch.object(mihomo, "FirstHop", FakeKernel))
        for module, name in [(socket, "getaddrinfo"), (socket, "create_connection"),
                             (asyncio, "open_connection"), (asyncio, "start_server"), (subscriptions, "fetch")]:
            self.enterContext(patch.object(module, name, side_effect=AssertionError("Unexpected network call")))
        self.hint = self.enterContext(patch.object(link_guard, "route_hint", return_value="wifi"))
        self.enterContext(patch.object(core, "_probe", passed))
        self.reload()

    def reload(self, **kwargs):
        self.state = self.service.command(dict(op="list", **kwargs), self.cfg, "scope")
        return self.state

    def payload(self, op, **kwargs):
        return dict(op=op, revision=self.state["revision"], token=self.state["token"], **kwargs)

    def run_op(self, op, **kwargs):
        result = self.service.command(self.payload(op, **kwargs), self.cfg, "scope")
        if "nodes" in result:
            self.state = result
        return result

    def add(self, rows):
        preview = self.run_op("prepare", text=rows, name="Synthetic")
        return [n["id"] for n in self.run_op("confirm", proposal=preview["proposal"])["nodes"]]

    def preview(self, ids, **kwargs):
        return self.run_op("resolve-preview", ids=ids, via="saved", trusted=True, **kwargs)

    def test_entry_transport_scores_do_not_cross_sessions_or_default_routes(self):
        ids = self.add(ROWS)
        baseline = self.service
        self.run_op("test", id=ids[0], trusted=True)
        self.assertTrue(self.reload()["nodes"][0]["last"]["ok"])
        with patch.object(node_service.NodeService, "_countries", return_value=self.countries):
            self.service = node_service.NodeService(self.root, entry_transport=object())
            self.assertTrue(self.reload()["nodes"][0]["stale"])
            with patch.object(self.service, "_measure", return_value=dict(ok=True, ms=7, total=10, exit="US")):
                self.run_op("test", id=ids[0], trusted=True)
                self.run_op("test-batch", ids=ids[1:2], trusted=True)
            self.assertTrue(all(row["last"]["ok"] for row in self.reload()["nodes"][:2]))
            for route in (node_service.NodeService(self.root, entry_transport=object()), baseline):
                self.service = route
                self.assertTrue(all(row["stale"] and row["last"] is None for row in self.reload()["nodes"][:2]))

    def test_batch_rejects_invalid_ids_online_old_admission_and_unconfirmed_risk(self):
        ids = self.add(ROWS)
        old = self.library.path.read_bytes()
        with patch.object(self.service, "_exchange", side_effect=AssertionError("untrusted request")):
            for bad in ([], [ids[0]] * 2, [1], [None], ids[0], ["not-an-id"], ["a"*32]*101):
                with self.assertRaises(subscriptions.PublicError):
                    self.run_op("test-batch", ids=bad, trusted=True)
            for confirm in (False, 1, "true", None):
                with self.assertRaisesRegex(subscriptions.PublicError, "可信"):
                    self.run_op("test-batch", ids=ids, trusted=confirm)
            request = self.payload("test-batch", ids=ids, trusted=True)
            with self.assertRaisesRegex(subscriptions.PublicError, "锁定"):
                self.service.command(request, self.cfg, "scope", online=True)
            with self.assertRaisesRegex(subscriptions.PublicError, "更新"):
                self.service.command(dict(request, revision="old"), self.cfg, "scope")
            for invalid in (None, {}, dict(FIXED, host="localhost"), dict(FIXED, host="127.0.0.1")):
                with self.assertRaises(subscriptions.PublicError):
                    self.run_op("test-batch", ids=ids, fixed=invalid, trusted=True)
        self.assertEqual(old, self.library.path.read_bytes())

    def test_hundred_node_boundary_and_skipped_row(self):
        ids = self.add("\n".join(f"http://1.1.1.{index % 8 + 1}:{21000 + index}" for index in range(101)))
        with self.assertRaisesRegex(subscriptions.PublicError, "100"):
            self.run_op("test-batch", ids=ids, trusted=True)
        self.assertFalse(self.hint.called)
        result = self.run_op("test-batch", ids=ids[:100], trusted=True)
        self.assertEqual(result["progress"], dict(total=100, done=100, success=100, failed=0, active=[]))
        self.assertEqual(self.hint.call_count, 100)
        self.assertIsNone(result["nodes"][-1]["last"])

    def test_timeout_labels_follow_only_the_first_tunnel_and_isolate_policy_errors(self):
        ids = self.add(ROWS)
        errors = [core.ProbeError("entry-secret", "secondHop", timings, failure_code="timeout")
                  for timings in ({"relayGreeting": 8000}, {"relayGreeting": 1, "relayAuth": 7999},
                                  {"relayConnect": 7900}, {"dns": 1, "relayConnect": 3})]
        errors.append(core.PolicyDenied("entry-secret"))

        async def denied(session):
            raise errors[session.config.local_core.node["port"] - 1080]

        with patch.object(core, "_probe", denied):
            response = self.run_op("test-batch", ids=ids, trusted=True)
        self.assertEqual(response["progress"]["failed"], 5)
        reasons = [row["last"]["reason"] for row in response["nodes"]]
        self.assertEqual(reasons[:4], ["入口至中继握手超时", "第二跳认证超时", "中继连接目标超时", "双跳连接超时"])
        self.assertEqual(response["nodes"][-1]["last"]["failureCode"], "policy")
        self.assertNotIn("entry-secret", json.dumps(response))

    def test_legacy_single_actions_cannot_bypass_new_trust_check(self):
        ids = self.add(ENTRY + "\n" + DOMAINS)
        url = "https://service.example.org/feed?token=synthetic"
        with patch.object(self.service, "_exchange", return_value="http://1.0.0.1:3128"):
            remote = self.run_op("prepare", url=url, name="Remote", via="saved", trusted=True)
            self.run_op("confirm", proposal=remote["proposal"])
        source = self.state["sources"][-1]["id"]
        before = self.library.path.read_bytes()
        with patch.object(self.service, "_exchange", side_effect=AssertionError("Missing trust")):
            for op, values in [("test", dict(id=ids[0])), ("resolve", dict(id=ids[1], via=ids[0])),
                               ("prepare", dict(url=url, name="Remote", via="saved")),
                               ("update", dict(id=source, via="saved"))]:
                with self.subTest(op=op), self.assertRaisesRegex(subscriptions.PublicError, "可信"):
                    self.run_op(op, **values)
        self.assertEqual(before, self.library.path.read_bytes())

    def test_preview_reports_only_reason_counts_for_invalid_rows(self):
        raw = ENTRY + "\nhttp://private-account:invalid-secret@1.1.1.1:99999"
        local = self.run_op("prepare", text=raw, name="Local")
        self.assertEqual(sum(local["preview"]["invalidReasons"].values()), 1)
        self.assertEqual(local["preview"]["skipped"]["invalid"], 1)
        self.assertNotIn("invalid-secret", json.dumps(local))
        self.run_op("discard", proposal=local["proposal"])
        with patch.object(self.service, "_exchange", return_value=raw):
            prepared = self.run_op("prepare", name="Remote", via="saved", trusted=True,
                                   url="https://service.example.org/feed?token=synthetic")
            self.run_op("confirm", proposal=prepared["proposal"])
            updated = self.run_op("update", id=self.state["sources"][0]["id"], via="saved", trusted=True)
            self.assertEqual(updated["preview"]["invalidReasons"], local["preview"]["invalidReasons"])
            self.assertNotIn("invalid-secret", json.dumps(updated))
            self.assertNotIn("token=synthetic", json.dumps(updated))

    def test_parallel_limit_single_ip_serialization_progress_and_partial_success(self):
        ids = self.add(ROWS)
        entered, release, lock = threading.Event(), threading.Event(), threading.Lock()
        busy, peak = set(), []
        sessions = []

        async def probe(session):
            entry = session.config.local_core.node
            address = entry["server"]
            with lock:
                self.assertNotIn(address, busy)
                busy.add(address)
                sessions.append(session)
                peak.append(len(busy))
                if len(busy) == 3:
                    entered.set()
            try:
                while not release.is_set():
                    await asyncio.sleep(.005)
                if entry["port"] == 1081:
                    raise core.ProbeError("relay-secret", "secondHop", {"total": 31, "relayAuth": 5,
                                          "bad key": 77}, failure_code="auth")
                return await passed(session)
            finally:
                with lock:
                    busy.remove(address)

        with (patch.object(core, "_probe", probe), ThreadPoolExecutor(1) as pool,
              patch.object(self.library, "save", wraps=self.library.save) as save):
            future = pool.submit(self.run_op, "test-batch", ids=ids, trusted=True)
            try:
                self.assertTrue(entered.wait(4))
                progress = self.run_op("progress")
                self.assertEqual((progress["total"], progress["done"], len(progress["active"])), (5, 0, 3))
                progress["active"].clear()
                self.assertEqual(len(self.run_op("progress")["active"]), 3)
                for key in ("token", "revision"):
                    with self.assertRaises(subscriptions.PublicError):
                        self.service.progress({**self.payload("progress"), key: "stale"})
                self.assertEqual(save.call_count, 0)
            finally:
                release.set()
            result = future.result(5)
            self.assertEqual(save.call_count, 1)
        self.assertEqual(max(peak), 3)
        self.assertTrue(all(s.closed and s.config.local_core.closed.is_set() for s in sessions))
        self.assertEqual(result["progress"], dict(total=5, done=5, success=4, failed=1, active=[]))
        self.assertEqual(self.run_op("progress")["total"], 0)
        self.assertEqual(self.hint.call_count, 5)
        success, failure = result["nodes"][:2]
        self.assertEqual(success["last"]["ms"], 27)
        self.assertEqual(success["last"]["routeHint"], "wifi")
        self.assertEqual(success["lastSuccess"], success["last"]["at"])
        self.assertEqual(failure["last"]["failedStage"], "secondHop")
        self.assertEqual(failure["last"]["failureCode"], "auth")
        self.assertEqual(failure["last"]["timingsMs"]["relayAuth"], 5)
        for private in ("entry-secret", "entry-user", "relay-secret", "relay-account",
                        "measurementScope", "measurementKey", "bad key"):
            self.assertNotIn(private, json.dumps(result))
        with self.assertRaisesRegex(subscriptions.PublicError, "可信"):
            self.run_op("test-batch", ids=ids)

    def test_cancel_closes_all_kernels_even_if_a_probe_returns_late(self):
        ids = self.add(ROWS)
        entered, lock = threading.Event(), threading.Lock()
        saved = self.library.path.read_bytes()
        sessions = []

        async def slow(session):
            with lock:
                sessions.append(session)
                if len(sessions) == 3:
                    entered.set()
            try:
                await asyncio.sleep(8)
            except asyncio.CancelledError:
                return await passed(session)  # Deliberately misbehaving late result.
            self.fail("Probe was not stopped")

        with patch.object(core, "_probe", slow), ThreadPoolExecutor(1) as pool:
            future = pool.submit(self.run_op, "test-batch", ids=ids, trusted=True)
            try:
                self.assertTrue(entered.wait(4))
            finally:
                self.service.cancel()
            with self.assertRaisesRegex(subscriptions.PublicError, "停止"):
                future.result(4)
        self.assertEqual(len(sessions), 3)
        self.assertTrue(all(s.closed and s.config.local_core.closed.is_set() for s in sessions))
        self.assertIsNone(self.service._active)
        self.assertEqual(saved, self.library.path.read_bytes())
        with self.assertRaisesRegex(subscriptions.PublicError, "停止"):
            self.run_op("progress")
        self.assertNotEqual(self.state["token"], self.reload()["token"])

    def test_competing_revision_or_cancellation_during_encryption_wins(self):
        ids = self.add(ENTRY)
        other = node_library.Library(self.library.path.parent.parent)

        async def competing(session):
            data = other.read()
            other.edit(data, "rename", ids[0], "Other")
            other.save(data)
            return await passed(session)

        with patch.object(core, "_probe", competing), self.assertRaisesRegex(subscriptions.PublicError, "更新"):
            self.run_op("test-batch", ids=ids, trusted=True)
        current = self.reload()["nodes"][0]
        self.assertEqual(current["name"], "Other")
        self.assertIsNone(current["last"])
        before = self.library.path.read_bytes()

        def revoke(text, decrypt=False):
            if not decrypt:
                self.service.cancel()
            return fake_protection(text, decrypt)

        with patch.object(settings, "protect", revoke), self.assertRaisesRegex(subscriptions.PublicError, "停止"):
            self.run_op("test-batch", ids=ids, trusted=True)
        self.assertEqual(before, self.library.path.read_bytes())

    def test_stop_interrupts_sync_kernel_start_and_pending_resolver(self):
        ids = self.add(ENTRY + "\n" + DOMAINS)
        before = self.library.path.read_bytes()
        waiting = threading.Event()

        def blocked_start(kernel, route, countries):
            waiting.set()
            if not kernel.closed.wait(6):
                self.fail("Synchronous kernel start was not interrupted")
            raise ValueError("synthetic stop")

        async def lookup(session, host, family):
            waiting.set()
            await asyncio.sleep(6)
            self.fail("Resolver was not interrupted")

        with ThreadPoolExecutor(1) as pool:
            for op, patcher, kwargs in [
                    ("test-batch", patch.object(FakeKernel, "start", blocked_start), dict(ids=ids[:1])),
                    ("resolve-preview", patch.object(core, "_dns", lookup), dict(ids=ids[1:], via="saved"))]:
                with self.subTest(op=op), patcher:
                    waiting.clear()
                    future = pool.submit(self.run_op, op, trusted=True, **kwargs)
                    try:
                        self.assertTrue(waiting.wait(4))
                    finally:
                        self.service.cancel()
                    with self.assertRaisesRegex(subscriptions.PublicError, "停止"):
                        future.result(3)
                    self.assertIsNone(self.service._active)
                    self.assertIsNone(self.service._pending)
                    self.assertEqual(before, self.library.path.read_bytes())
                    self.reload()

    def test_bad_exit_and_missing_timings_never_become_success_or_leak(self):
        ids = self.add(ENTRY)
        for invalid, stage in [(dict(exitCountry="relay-secret"), "exit"),
                               (dict(timingsMs={"targetTls": "entry-secret"}), "targetTls")]:
            async def malformed(session):
                return dict(await passed(session), **invalid)

            with self.subTest(stage=stage), patch.object(core, "_probe", malformed):
                last = self.run_op("test-batch", ids=ids, trusted=True)["nodes"][0]["last"]
                self.assertFalse(last["ok"])
                self.assertEqual(last["failedStage"], stage)
                self.assertNotIn("secret", json.dumps(last))
                self.assertNotIn("ms", last)

    def test_kept_credentials_stale_results_last_success_and_migration(self):
        ids = self.add(ENTRY)
        masked = settings.display(self.cfg)["secondHop"]
        self.hint.return_value = "untrusted address"
        first = self.run_op("test", id=ids[0], fixed=masked, trusted=True)["nodes"][0]
        self.assertEqual(first["last"]["routeHint"], "unknown")
        self.assertTrue(self.reload()["nodes"][0]["last"]["ok"])
        self.hint.side_effect = OSError("entry-secret")
        with patch.object(core, "_probe", side_effect=core.ProbeError(
                "entry-secret", "dns", {"total": 3}, failure_code="network")):
            failed = self.run_op("test-batch", ids=ids, trusted=True)["nodes"][0]
        self.assertFalse(failed["last"]["ok"])
        self.assertEqual(failed["lastSuccess"], first["last"]["at"])
        self.assertEqual(failed["last"]["routeHint"], "unknown")
        self.assertEqual(failed["last"]["failedStage"], "dns")
        for relay in (dict(FIXED, password="changed"), dict(FIXED, username="other"),
                      dict(FIXED, port=444), dict(FIXED, host="8.8.4.4"), dict(FIXED, scheme="https"),
                      dict(masked, clearPassword=True), None, {}):
            changed = self.reload(fixed=relay)["nodes"][0]
            self.assertTrue(changed["stale"])
            self.assertIsNone(changed["last"])
            self.assertIsNone(changed["lastSuccess"])
        self.assertFalse(self.state["fixedReady"])
        self.assertTrue(self.state["savedRisk"])
        self.assertEqual(self.state["savedPeer"]["address"], "127.0.0.1")
        old = self.library.read()
        old.pop("measurementKey")
        old["nodes"][ids[0]].pop("measurementScope")
        self.library.save(old)
        legacy = self.reload()["nodes"][0]
        self.assertTrue(legacy["stale"])
        self.assertIsNone(legacy["last"])
        protected = dict(FIXED, scheme="https")
        self.assertTrue(self.run_op("test-batch", ids=ids, fixed=protected)["nodes"][0]["last"]["ok"])

    def test_saved_kernel_is_a_separate_trust_scope(self):
        ids = self.add(ENTRY + "\n" + DOMAINS)
        self.cfg = settings.validate(dict(self.cfg, upstream={"scheme": "mihomo", "node": self.library.node(ids[0])}))
        state = self.reload(fixed=dict(FIXED, scheme="https"))
        self.assertTrue(state["saved"] and state["savedRisk"])
        self.assertEqual(state["savedPeer"]["address"], "1.1.1.1")
        self.assertFalse(state["fixedRisk"])
        self.assertNotIn("entry-secret", json.dumps(state))
        with self.assertRaisesRegex(subscriptions.PublicError, "可信"):
            self.run_op("resolve-preview", ids=ids[1:], via="saved", fixed=dict(FIXED, scheme="https"))
        with patch.object(core, "_query_both", return_value=("9.9.9.9",)):
            preview = self.preview(ids[1:], fixed=None)
        self.assertTrue(preview["proposal"])
        self.assertFalse(self.hint.called)
        self.cfg = dict(self.cfg, secondHop=dict(FIXED, scheme="https"))
        safe = self.reload()
        self.assertTrue(safe["saved"])
        self.assertFalse(safe["savedRisk"])
        self.assertNotIn("savedPeer", safe)

    def test_certificate_cancellation_carries_only_known_detail(self):
        ids = self.add(ENTRY)

        def offline_start(kernel, route, countries):
            kernel.alive = lambda: not kernel.closed.is_set()
            return dict(route, upstream=dict(settings.DEFAULT["upstream"], port=12345), _local_core=kernel)

        async def failed(session):
            session.config.local_core._drain_warnings(io.BytesIO(
                b"dial VMGATE private-origin.example error: x509: certificate signed by unknown authority\n"))
            await asyncio.sleep(2)
            self.fail("Certificate rejection did not interrupt the probe")

        with (patch.object(mihomo, "FirstHop", ORIGINAL_KERNEL), patch.object(ORIGINAL_KERNEL, "start", offline_start),
              patch.object(core, "_probe", failed)):
            result = self.run_op("test-batch", ids=ids, trusted=True)
        last = result["nodes"][0]["last"]
        self.assertEqual(last["reason"], "入口证书未通过")
        self.assertEqual(last["failedStage"], "firstHop")
        self.assertEqual(last["failureCode"], "certificate")
        self.assertEqual(last["certificateIssue"], "authority")
        self.assertNotIn("private-origin", json.dumps(result))

    def test_one_protected_a_aaaa_pair_per_host_and_explicit_subset(self):
        ids = self.add(DOMAINS)
        queries = Counter()
        before = self.library.path.read_bytes()

        async def dns(session, host, family):
            self.assertTrue(session.exit_marker)
            self.assertFalse(session.speed_test)
            queries[host, family] += 1
            if host == HOST:
                return ["9.9.9.9", "8.8.4.4", "9.9.9.9"] if family == "A" else [V6]
            return ["1.0.0.1"] if family == "A" else ["::1"]

        with patch.object(core, "_dns", dns):
            preview = self.preview(ids)
        self.assertEqual(Counter((host, family) for host in (HOST, "alt.example.org")
                                 for family in ("A", "AAAA")), queries)
        self.assertEqual(before, self.library.path.read_bytes())
        first, second = preview["groups"]
        self.assertEqual(first["ids"], ids[:2])
        self.assertEqual(first["candidates"], [dict(address=ip, country="US") for ip in ("9.9.9.9", "8.8.4.4")])
        self.assertEqual(second["candidates"], [])
        self.assertTrue(second["reason"])
        self.assertEqual(preview["progress"], dict(total=3, done=3, success=2, failed=1, active=[]))
        self.assertNotIn(HOST, json.dumps(preview))
        self.assertNotIn(V6, json.dumps(preview))
        result = self.run_op("confirm", proposal=preview["proposal"], choices=[dict(id=ids[0], address="8.8.4.4")])
        pinned = result["nodes"][0]
        self.assertNotEqual(pinned["id"], ids[0])
        self.assertEqual(pinned["address"], "8.8.4.4")
        self.assertEqual(self.library.node(pinned["id"])["sni"], HOST)
        self.assertEqual([n["address"] for n in result["nodes"][1:]], ["", ""])
        with self.assertRaises(subscriptions.PublicError):
            self.run_op("select", id=ids[0])
        with self.assertRaisesRegex(subscriptions.PublicError, "过期"):
            self.run_op("confirm", proposal=preview["proposal"], choices=[dict(id=ids[1], address="8.8.4.4")])

    def test_unsafe_record_in_either_family_rejects_all_and_preserves_pin(self):
        ids = self.add(DOMAINS)
        with patch.object(core, "_query_both", return_value=("9.9.9.9",)):
            pinned = self.run_op("resolve", id=ids[0], via="saved", trusted=True)["nodes"][0]["id"]
        before = self.library.path.read_bytes()
        for address, region in [("127.0.0.1", "US"), ("1.1.1.1", "HK"), (V6, "ZZ"), (V6, "MO"),
                                (V6, "CN"), ("::1", "US"), (V6, None)]:
            self.regions[address] = region
            with patch.object(core, "_query_both", return_value=("8.8.4.4", address)):
                response = self.preview([pinned])
            self.assertIsNone(response["proposal"])
            self.assertFalse(response["groups"][0]["candidates"])
            reason = response["groups"][0]["reason"]
            self.assertTrue(reason)
            self.assertNotIn(address, reason)
            self.assertNotIn(HOST, reason)
            if region in ("CN", "HK", "MO"):
                self.assertIn(region, reason)
                self.assertIn("整组", reason)
            else:
                self.assertNotRegex(reason, r"\b(?:CN|HK|MO)\b")
        self.regions.clear()
        with patch.object(core, "_query_both", return_value=(V6,)):
            self.assertIsNone(self.preview([pinned])["proposal"])
        with patch.object(core, "_query_both", return_value=("8.8.4.4", "1.0.0.1")):
            with self.assertRaisesRegex(subscriptions.PublicError, "选择"):
                self.run_op("resolve", id=pinned, via="saved", trusted=True)
        self.assertEqual(before, self.library.path.read_bytes())

    def test_failed_aaaa_never_downgrades_to_an_a_only_result(self):
        ids = self.add(DOMAINS)

        async def dns(session, host, family):
            if family == "AAAA":
                raise OSError("private exception")
            return ["8.8.4.4"]

        with patch.object(core, "_dns", dns):
            response = self.preview(ids)
        self.assertIsNone(response["proposal"])
        self.assertNotIn("private", json.dumps(response))
        self.assertEqual(response["progress"]["failed"], 3)

    def test_confirm_rechecks_every_record_rejects_forged_choices_and_expires(self):
        ids = self.add(DOMAINS)
        before = self.library.path.read_bytes()
        valid = dict(id=ids[0], address="8.8.4.4")
        with patch.object(core, "_query_both", return_value=("8.8.4.4", V6)):
            for bad in ([], [valid, valid], [dict(valid, id=ids[1])], [dict(valid, address="9.9.9.9")],
                        [dict(valid, address=V6)], [valid, dict(valid, id=ids[2])]):
                preview = self.preview([ids[0]])
                with self.assertRaises(subscriptions.PublicError):
                    self.run_op("confirm", proposal=preview["proposal"], choices=bad)
            preview = self.preview([ids[0]])
            self.service._pending.deadline = 0
            with self.assertRaisesRegex(subscriptions.PublicError, "过期"):
                self.run_op("confirm", proposal=preview["proposal"], choices=[valid])
            preview = self.preview([ids[0]])
            self.regions[V6] = "HK"
            with self.assertRaises(subscriptions.PublicError):
                self.run_op("confirm", proposal=preview["proposal"], choices=[valid])
        self.assertEqual(before, self.library.path.read_bytes())


if __name__ == "__main__":
    unittest.main()
