"""RC2 import and library regressions, using synthetic credentials and no public network."""
import asyncio
import base64
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import controller
import core
import mihomo
import node_import
import node_library
import node_service
import settings
import subscriptions as sub
from test_mihomo import NODE, REAL, SECOND, UID, US
from test_control import configured, FakeDeploy, FakeEngine


def b64(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


VMESS = "vmess://" + b64(json.dumps(dict(v="2", ps="VM demo", add="1.1.1.1", port="8443",
           id=UID, aid="0", net="ws", path="/gateway", host="cdn.example.org", tls="tls")))
LINKS = {
    "SS": "ss://" + b64("aes-128-gcm:secret") + "@1.1.1.1:1234#Paris",
    "SS2022": "ss://" + b64("2022-blake3-aes-128-gcm:" + base64.b64encode(b"0"*16).decode()) + "@1.1.1.1:1234#EU",
    "VMess": VMESS,
    "VLESS": f"vless://{UID}@1.1.1.1:443?security=tls&type=ws&path=%2Fv&host=cdn.example.org&sni=cdn.example.org#WS",
    "Reality": f"vless://{UID}@1.1.1.1:443?security=reality&flow=xtls-rprx-vision&pbk={b64('a'*32)}&sid=f00d&sni=example.org&fp=chrome",
    "Trojan": NODE,
    "Trojan-grpc": "trojan://secret@1.1.1.1:443?type=grpc&serviceName=tunnel&sni=example.org#Cable",
    "Hy2": "hy2://secret@1.1.1.1:444?alpn=h3&sni=example.org&obfs=salamander&obfs-password=sample",
    "Tuic": f"tuic://{UID}:secret@1.1.1.1:443?sni=example.org&alpn=h3&congestion_control=bbr",
    "Socks": "socks5://demo:secret@1.1.1.1:1080#Osaka",
    "Socks64": "socks://" + b64("demo:secret") + "@1.1.1.1:1081",
    "Socks-TLS": "socks5://1.1.1.1:1082?tls=1&sni=example.org",
    "HTTP": "http://1.1.1.1:3128",
    "HTTPS": "https://demo:secret@1.1.1.1:443?sni=example.org#West",
}
FEED = """# The host must never execute this configuration.
tun: {enable: true}
external-controller: 0.0.0.0:9000
proxy-providers: {nested: {url: 'https://rejected.example.org/'}}
rules: [MATCH,DIRECT]
proxies:
  - {name: 'Chicago', server: 1.1.1.1, type: socks5, port: 1234, udp: true}
  - name: Ireland
    type: trojan
    server: gateway.example.org
    port: 443
    password: 001234
    skip-cert-verify: false
  - {type: http, server: 1.1.1.1, port: 80, dialer-proxy: DIRECT}
  - {type: ss, server: 127.0.0.1, port: 444, cipher: aes-128-gcm, password: foo}
  - {type: http, server: example.hk, port: 443}
  - {type: socks5, server: 1.1.1.1, port: 1234, name: duplicate}
"""
URL = "https://svc.example.org/api/feed?token=my-private-url"


def strict():
    return dict(configured(), secondHop=SECOND)


class Import(unittest.TestCase):
    def test_uri_protocols_normalize_and_round_trip(self):
        for kind, uri in LINKS.items():
            with self.subTest(kind=kind):
                node = node_import.parse(uri)
                self.assertEqual(node, node_import.parse(node))
                self.assertNotIn("name", node)
                self.assertEqual(node["server"], "1.1.1.1")
        self.assertEqual(node_import.parse(VMESS)["ws-opts"]["path"], "/gateway")
        lines = "\n".join(LINKS.values())
        for sample in (lines, "\ufeff" + lines, b64(lines), base64.b64encode(lines.encode()).decode(),
                       json.dumps(list(LINKS.values())), json.dumps({"proxies": [node_import.parse(x) for x in LINKS.values()]})):
            rows, counts = sub.parse(sample, US)
            self.assertEqual((len(rows), counts), (len(LINKS), {}))

    def test_singbox_endpoint_subset_has_same_strict_node_format(self):
        tls = dict(enabled=True, server_name="edge.example.org")
        outbounds = [
            dict(type="shadowsocks", method="aes-128-gcm", password="key"),
            dict(type="socks", username="tester", password="key", version="5"),
            dict(type="http", tls=tls),
            dict(type="vmess", uuid=UID, security="auto", alter_id=0, tls=tls,
                 transport=dict(type="ws", path="/data", headers={"Host": "cdn.example.org"})),
            dict(type="vless", uuid=UID, tls=dict(tls, utls=dict(enabled=True, fingerprint="chrome"),
                 reality=dict(enabled=True, public_key=b64("a"*32), short_id="0000"))),
            dict(type="trojan", password="key", tls=tls, transport=dict(type="grpc", service_name="demo")),
            dict(type="hysteria2", password="key", tls=tls, obfs=dict(type="salamander", password="obfs")),
            dict(type="tuic", password="key", uuid=UID, tls=tls, congestion_control="bbr"),
        ]
        items = [dict(x, tag=f"Demo {i}", server="1.1.1.1", server_port=443+i) for i,x in enumerate(outbounds)]
        raw = dict(outbounds=[*items, {"type":"direct"}, {"type":"selector", "tag":"auto"}],
                   inbounds=[dict(type="tun")], route=dict(final="direct"))
        rows, counts = sub.parse(json.dumps(raw), US)
        self.assertEqual(counts, {"invalid":2})
        self.assertEqual([r["node"]["type"] for r in rows],
                         ["ss","socks5","http","vmess","vless","trojan","hysteria2","tuic"])
        for i, row in enumerate(rows):
            self.assertEqual(row["name"], f"Demo {i}")
            self.assertEqual(row["node"], node_import.parse(row["node"]))
        self.assertEqual(rows[4]["node"]["reality-opts"]["short-id"], "0000")
        self.assertEqual(rows[5]["node"]["grpc-opts"]["grpc-service-name"], "demo")
        for x in (dict(items[0], detour="bypass"), dict(items[1], version="4"),
                  dict(items[2], tls=dict(tls, insecure=True)), dict(items[3], bind_interface="eth0"),
                  dict(items[4], tls=dict(tls, enabled=False)), dict(items[5], tls={}),
                  dict(items[6], tls=dict(tls, disable_sni=True)), dict(items[7], zero_rtt_handshake=True)):
            with self.subTest(kind=x["type"]), self.assertRaises(ValueError):
                sub.parse(json.dumps({"outbounds":[x]}), US)

    def test_proxy_lists_require_explicit_protocol_and_do_not_infer_from_port(self):
        sample = "1.1.1.1:3128\naccount:pass%40word@1.1.1.1:1080\n1.1.1.1:443:tester:pass:word"
        for kind in ("socks5","http","https"):
            rows, counts = sub.parse(sample, US, format=kind)
            self.assertFalse(counts)
            self.assertEqual([r["node"]["type"] for r in rows], ["http" if kind=="https" else kind]*3)
            self.assertTrue(all(r["node"].get("tls", False) == (kind=="https") for r in rows))
            self.assertEqual(rows[1]["node"]["password"], "pass@word")
            self.assertEqual(rows[2]["node"]["password"], "pass:word")
        for text, fmt in ((sample,"auto"),(sample,"ssh"),(NODE,"http"),("1.1.1.1:8080/path","socks5"),
                          ("1.1.1.1:443\nhttps://example.org/sub","https"),("script: |\n  "+NODE,"auto")):
            with self.assertRaises(ValueError):
                sub.parse(text, US, format=fmt)

    def test_socks_certificate_name_is_preserved_in_mihomo_and_checked(self):
        node = node_import.parse(LINKS["Socks-TLS"])
        other = dict(node)
        other["name-cert-verify"] = other.pop("sni")
        self.assertEqual(node_import.parse(other), node)
        config = json.loads(mihomo._payload(node, Mock(address="8.8.8.8", port=1234), 5432, "a", "b"))
        self.assertEqual(config["proxies"][0]["name-cert-verify"], "example.org")
        self.assertNotIn("sni", config["proxies"][0])
        self.assertEqual(node["sni"], "example.org")
        with self.assertRaises(ValueError):
            node_import.parse(dict(other, sni="second.example.org"))

    def test_yaml_canonicalization_does_not_apply_environment(self):
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError), patch.object(socket, "create_connection", side_effect=AssertionError):
            rows, counts = sub.parse(FEED, US)
        self.assertEqual(counts, dict(invalid=2, duplicate=1, blocked=1))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["node"], {"type": "socks5", "server": "1.1.1.1", "port": 1234})
        self.assertEqual(rows[1]["node"]["password"], "001234")
        self.assertEqual(rows[1]["node"]["sni"], "gateway.example.org")
        self.assertIsNone(rows[1]["country"])
        with self.assertRaises(ValueError):
            node_import.parse(rows[1]["node"])

    def test_no_unsafe_yaml_or_excessive_inputs(self):
        for doc in ("proxies: &a [*a]", "proxies: !!str 'x'", FEED + "\nproxies: []", "proxies: " + "[" * 40 + "]" * 40,
                    FEED + "\n---\n" + FEED, FEED.replace("1234, udp", "1234, port: 123, udp", 1),
                    '{"proxies": [],"proxies": []}', "x" * (sub.MAX_BYTES + 1),
                    (NODE + "\n") * (sub.MAX_ITEMS + 1), "proxy-providers: {demo: {url: https://blocked.example.org}}"):
            with self.subTest(doc=doc[:20]), self.assertRaises(ValueError):
                sub.parse(doc, US)

    def test_private_disabled_tls_policy_and_malformed_never_reach_core(self):
        for text in (NODE.replace("example.org", "example.cn"), NODE.replace("secret", "sec%0aret"),
                     LINKS["VLESS"].replace("%2Fv", "%2Fv%0d%0ax"), LINKS["Hy2"] + "&insecure=1",
                     LINKS["Trojan-grpc"].split("#")[0] + "&allowInsecure=true", LINKS["Tuic"] + "&disable-sni=1",
                     LINKS["Reality"].replace("sid=f00d", "sid=abc"), "https://example.org/file?key=secret",
                     "https://1.1.1.1:443?tls=false", "http://u:p@10.0.0.5:443", "http://1.1.1.1:8080?tls=bad",
                     NODE.replace("1.1.1.1", "127.1"), "socks5://user@1.1.1.1:22", "trojan://pw@evil.mo:443",
                     "socks5://1.1.1.1:3128?dialer-proxy=direct"):
            with self.subTest(text=text[:10]), self.assertRaises(ValueError):
                sub.parse(text, US)
        for cc in ("CN", "HK", "MO", "ZZ", "XX", "EU", "AP", "UN"):
            with self.assertRaises(ValueError):
                sub.parse(NODE, Mock(lookup=Mock(return_value=cc)))

    def test_no_url_confusion_or_credentials_in_errors(self):
        self.assertEqual(sub.endpoint(URL), ("svc.example.org", "/api/feed?token=my-private-url"))
        for url in ("http://example.org", "https://u:pw@example.org", "https://a.example.org:8443/x",
                    "https://example.org/%0d%0a", "https://example.org/#123", "https://foo.hk",
                    "https://example.org\\@example.com/", "https://example.org\r\nX: y", "https://127.0.0.1:99"):
            with self.assertRaisesRegex(ValueError, "HTTPS"):
                sub.endpoint(url)

    @unittest.skipUnless(REAL, "pinned Windows Mihomo")
    def test_official_core_accepts_every_generated_configuration_without_dialing(self):
        with patch.object(mihomo, "EXE", Path(os.environ["VMGATE_TEST_CORE"])):
            for kind, link in LINKS.items():
                with self.subTest(kind=kind):
                    kernel = mihomo.FirstHop()
                    try:
                        cfg = settings.validate(dict(strict(), upstream=dict(scheme="mihomo", node=link)))
                        kernel.start(cfg, US)
                        self.assertTrue(kernel.owns_port())
                    finally:
                        kernel.close()


class Download(unittest.IsolatedAsyncioTestCase):
    async def test_authenticated_https_through_second_only(self):
        session = core.Session(core.Config.read(strict()))
        session.countries, session.exit_marker = US, b"verified"
        writer = Mock()
        tls = AsyncMock()
        tls.until.return_value = b"HTTP/1.1 200 OK\r\nContent-Type: text/yaml; charset=utf-8\r\n\r\n"
        tls.body.return_value = FEED.encode()
        with (patch.object(core, "_resolve", return_value=["9.9.9.9"]) as resolve,
              patch.object(core, "_tunnel", return_value=(object(), writer)) as tunnel,
              patch.object(core, "InnerTLS", return_value=tls) as inner):
            self.assertEqual(await sub.fetch(session, URL), FEED)
            resolve.assert_awaited_once_with(session, "svc.example.org")
            tunnel.assert_awaited_once_with(session, "9.9.9.9", 443)
            self.assertEqual(inner.call_args.args[-1], "svc.example.org")
            req = tls.request.await_args.args[0]
            self.assertTrue(req.startswith(b"GET /api/feed?token=my-private-url HTTP/1.1\r\n"))
            self.assertNotIn(b"Authorization", req)
            for head in (b"302 Found\r\nLocation: https://example.org\r\nContent-Type: text/plain",
                         b"200 OK\r\nContent-Type: text/html", b"200 OK\r\nContent-Encoding: gzip\r\nContent-Type: text/plain"):
                tls.until.return_value = b"HTTP/1.1 " + head + b"\r\n\r\n"
                with self.assertRaises(core.Denied):
                    await sub.fetch(session, URL)
            session.exit_marker = None
            with self.assertRaises(core.Denied):
                await sub.fetch(session, URL)
            self.assertEqual(tunnel.await_count, 4)
            self.assertEqual(tls.body.await_count, 1)

    async def test_block_local_and_mixed_answers_without_tunnel(self):
        session = core.Session(core.Config.read(strict()))
        session.countries, session.exit_marker = US, b"verified"
        with (patch.object(core, "_query_both", return_value=("1.1.1.1", "127.0.0.1")),
              patch.object(core, "_tunnel", side_effect=AssertionError)):
            with self.assertRaises(core.PolicyDenied):
                await sub.fetch(session, URL)
            with self.assertRaises(core.PolicyDenied):
                await sub.fetch(session, "https://127.0.0.1/path")


@unittest.skipUnless(os.name == "nt", "Windows DPAPI")
class LibraryTest(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        self.service = node_service.NodeService(self.temp)
        self.library = self.service.library
        self.cfg = strict()
        self.enterContext(patch.object(self.service, "_countries", return_value=US))
        self.enterContext(patch.object(mihomo, "installed", return_value=True))
        self.enterContext(patch.object(socket, "create_connection", side_effect=AssertionError("no direct bootstrap")))
        self.enterContext(patch.object(core.asyncio, "open_connection", side_effect=AssertionError("no live proxy")))
        self.reload()

    def reload(self):
        self.state = self.service.command({"op": "list"}, self.cfg, "a")

    def op(self, op, **kw):
        result = self.service.command(dict(op=op, token=self.state["token"], revision=self.state["revision"], **kw),
                                      self.cfg, "a")
        if "nodes" in result:
            self.state = result
        return result

    def add(self, name="local", text=FEED):
        proposal = self.op("prepare", name=name, text=text)
        return self.op("confirm", proposal=proposal["proposal"])

    def test_clash_upgrade_is_explicit_and_stays_strict_across_refresh(self):
        doc = """proxies:
  - {type: hy2, name: Japan, server: 9.9.9.9, port: 443, sni: cert.example.org, password: secret, skip-cert-verify: true}
  - {type: trojan, name: Tokyo, server: 8.8.8.8, port: 443, password: sample, skip-cert-verify: true}
  - {type: trojan, name: blocked, server: 8.8.8.8, port: 443, sni: region.hk, password: sample, skip-cert-verify: true}
"""
        for value in (None, "true", 1, False):
            with self.assertRaises(sub.PublicError):
                self.op("prepare", name="local", text=doc, forceVerify=value)
        with patch.object(self.service, "_exchange", return_value=doc):
            check = self.op("prepare", name="remote", url=URL, via="saved", trusted=True, forceVerify=True)
            self.assertEqual(check["preview"]["verifiedOnUse"], 1)
            self.assertEqual(check["preview"]["skipped"], {"insecure": 1, "blocked": 1})
            self.op("confirm", proposal=check["proposal"])
            self.reload()
            group = self.state["sources"][0]
            self.assertTrue(group["forceVerify"])
            updated = self.op("update", id=group["id"], via="saved", trusted=True)
            self.assertEqual(updated["preview"]["verifiedOnUse"], 1)
            self.op("confirm", proposal=updated["proposal"])
        self.assertEqual(len(self.state["nodes"]), 1)
        node = self.library.node(self.state["nodes"][0]["id"])
        self.assertEqual(node["sni"], "cert.example.org")
        self.assertNotIn("skip-cert-verify", node)
        self.assertNotIn("secret", repr(self.state))
        with self.assertRaises(sub.PublicError):
            sub.parse("hy2://pass@9.9.9.9:443?sni=cert.example.org&insecure=1", US, force_verify=True)

    def test_encrypted_proposals_edit_dedupe_removal_and_restart(self):
        prepared = self.op("prepare", name="demo", text=FEED)
        self.assertFalse(self.library.path.exists())
        self.assertEqual(prepared["preview"]["pending"], 1)
        self.assertNotIn("001234", json.dumps(prepared))
        data = self.op("confirm", proposal=prepared["proposal"])
        a, b = data["nodes"]
        self.assertEqual(a["country"], "US")
        self.assertNotIn("001234", json.dumps(data))
        self.assertNotIn("gateway.example.org", json.dumps(data))
        raw = self.library.path.read_bytes()
        for value in (b"001234", b"example.org", b"Chicago", b"demo", b"1.1.1.1"):
            self.assertNotIn(value, raw)
        self.assertEqual(node_library.Library(self.temp).read(), self.library.read())
        with self.assertRaisesRegex(ValueError, "尚未解析"):
            self.op("select", id=b["id"])
        self.op("favorite", id=a["id"], value=True)
        self.op("rename", id=a["id"], value="Test name")
        self.add("copy")
        self.assertEqual(len(self.state["nodes"]), 2)
        self.op("remove-source", id=data["sources"][0]["id"])
        self.assertEqual(len(self.state["nodes"]), 2)
        selected = self.op("select", id=a["id"])["selected"]
        self.assertTrue(selected["favorite"])
        self.assertEqual(selected["name"], "Test name")
        self.op("remove", id=a["id"])
        with self.assertRaises(ValueError):
            self.library.node(a["id"])
        self.assertEqual(len(self.state["nodes"]), 1)
        self.op("remove-source", id=self.state["sources"][0]["id"])
        self.assertEqual(self.state["nodes"], [])

    def test_expired_preview_is_discarded_and_cannot_overwrite_the_catalog(self):
        with patch.object(node_service.time, "monotonic", return_value=100):
            preview = self.op("prepare", name="demo", text=NODE)
        with patch.object(node_service.time, "monotonic", return_value=281):
            self.reload()
            self.assertIsNone(self.service._pending)
            with self.assertRaisesRegex(ValueError, "过期"):
                self.op("confirm", proposal=preview["proposal"])
        self.assertFalse(self.library.path.exists())

    def test_localhost_bootstrap_is_numeric_and_never_changes_the_saved_route(self):
        self.cfg["upstream"]["host"] = "localhost"
        with patch.object(socket, "getaddrinfo", side_effect=AssertionError):
            route = self.service._route(self.cfg, self.library.read(), "saved", None, US)
            self.assertEqual(route["upstream"]["host"], "127.0.0.1")
            self.assertEqual(self.cfg["upstream"]["host"], "localhost")
            for bad in ("local.example.org", "192.168.1.254"):
                self.cfg["upstream"]["host"] = bad
                with self.assertRaisesRegex(ValueError, "固定第二跳"):
                    self.service._route(self.cfg, self.library.read(), "saved", None, US)

    def test_stale_profile_catalog_revision_corruption_no_overwrite(self):
        p = self.op("prepare", name="demo", text=NODE)
        old = self.library.read()
        self.op("confirm", proposal=p["proposal"])
        original = self.library.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "更新"):
            self.library.save(old)
        with self.assertRaises(ValueError):
            self.op("confirm", proposal=p["proposal"])
        with self.assertRaises(ValueError):
            self.service.command(dict(op="remove", token=self.state["token"], revision=self.state["revision"]),
                                 self.cfg, "other-profile")
        self.assertEqual(original, self.library.path.read_bytes())
        self.library.path.write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "原文件"):
            self.reload()
        self.assertEqual(self.library.path.read_bytes(), b"damaged")

    def test_subscription_refresh_does_not_implicitly_change_active_snapshot(self):
        with patch.object(self.service, "_exchange", return_value=NODE + "\n" + LINKS["HTTP"]) as fetch:
            p = self.op("prepare", name="remote", url=URL, via="saved", trusted=True)
            data = self.op("confirm", proposal=p["proposal"])
            self.assertNotIn("private-url", json.dumps(data))
            self.assertNotIn("private-url", self.library.path.read_text("ascii"))
            first, second = data["nodes"]
            source = data["sources"][0]["id"]
            self.op("favorite", id=second["id"], value=True)
            saved = settings.validate(dict(self.cfg, upstream=self.library.expand({"scheme": "mihomo", "nodeId": first["id"]})))
            initial = self.library.path.read_bytes()
            fetch.return_value = "not-a-subscription"
            with self.assertRaises(ValueError):
                self.op("update", id=source, via="saved", trusted=True)
            self.assertEqual(self.library.path.read_bytes(), initial)
            fetch.return_value = LINKS["HTTP"] + "\n" + NODE.replace("sample-secret", "replaced")
            p = self.op("update", id=source, via="saved", trusted=True)
            self.assertEqual((p["preview"]["added"], p["preview"]["removed"]), (1, 1))
            self.assertEqual(self.library.path.read_bytes(), initial)
            self.op("confirm", proposal=p["proposal"])
            self.assertTrue(self.library.find(self.library.read(), second["id"])["favorite"])
            with self.assertRaises(ValueError):
                self.library.node(first["id"])
            self.assertEqual(saved["upstream"]["node"]["password"], "sample-secret")
            self.assertEqual(saved["secondHop"], SECOND)
            self.assertEqual(fetch.await_args.args[-1], URL)

    def test_pinned_address_requires_reselection_and_checks_all_names(self):
        staged = self.add()["nodes"][1]
        with patch.object(self.service, "_exchange", return_value="9.9.9.9"):
            item = self.op("resolve", id=staged["id"], via="saved", trusted=True)["nodes"][-1]
        self.assertNotEqual(item["id"], staged["id"])
        pinned = self.library.node(item["id"])
        self.assertEqual(pinned["server"], "9.9.9.9")
        self.assertEqual(pinned["sni"], "gateway.example.org")
        with patch.object(self.service, "_exchange", return_value="192.168.1.2"), self.assertRaises(ValueError):
            self.op("resolve", id=item["id"], via="saved", trusted=True)
        self.assertEqual(pinned, self.library.node(item["id"]))

    def test_test_cannot_run_live_or_with_an_invalid_or_missing_second(self):
        data = self.add(text=NODE)
        ident = data["nodes"][0]["id"]
        test = dict(op="test", token=data["token"], revision=data["revision"], id=ident, trusted=True)
        with patch.object(self.service, "_exchange") as network:
            with self.assertRaisesRegex(ValueError, "先锁定"):
                self.service.command(test, self.cfg, "a", True)
            for cfg in (configured(), dict(self.cfg, secondHop=dict(SECOND, host="127.0.0.1"))):
                with self.assertRaises(ValueError):
                    self.service.command(test, cfg, "a")
            for cfg in (configured(), dict(self.cfg, blockRegions=False),
                        dict(self.cfg, upstream=dict(self.cfg["upstream"], host="proxy.example.org"))):
                with self.assertRaises(ValueError):
                    self.service.command(dict(test, op="prepare", url=URL, name="demo", via="saved"), cfg, "a")
            network.assert_not_called()

    def test_test_and_cancel_close_temporary_session_even_mid_dns(self):
        row = self.add(text=NODE)["nodes"][0]
        started, done = threading.Event(), threading.Event()
        state, errors = [], []

        async def pause(session):
            state.append(session)
            started.set()
            try:
                await asyncio.sleep(60)
            finally:
                done.set()

        def work():
            try:
                self.op("test", id=row["id"], trusted=True)
            except Exception as exc:
                errors.append(exc)

        with patch.object(mihomo, "FirstHop") as first, patch.object(core, "_probe", side_effect=pause):
            first.return_value.start.return_value = strict()
            thread = threading.Thread(target=work, daemon=True)
            thread.start()
            self.assertTrue(started.wait(3))
            self.service.cancel()
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertTrue(done.is_set() and state[0].closed)
            self.assertEqual(str(errors[0]), node_service.CANCELLED)
            first.return_value.close.assert_called_once()
            with self.assertRaisesRegex(ValueError, "停止"):
                self.op("test", id=row["id"], trusted=True)
        self.assertIsNone(self.library.read()["nodes"][row["id"]].get("last"))

    def test_failed_core_cleanup_still_releases_the_operation(self):
        item = self.add(text=LINKS["HTTP"])["nodes"][0]
        with patch.object(mihomo, "FirstHop") as first:
            first.return_value.start.side_effect = ValueError("start failed")
            first.return_value.close.side_effect = OSError("synthetic cleanup error")
            with self.assertRaisesRegex(ValueError, "无法处理节点数据"):
                self.op("test", id=item["id"], trusted=True)
        self.assertIsNone(self.service._active)
        self.reload()
        self.assertIsNone(self.state["nodes"][0]["last"])

    def test_latency_records_target_tls_and_does_not_activate_a_guest_listener(self):
        item = self.add(text=LINKS["HTTP"])["nodes"][0]

        async def probe(s):
            s.exit_marker = b"verified"
            self.assertIsNone(s.server)
            return dict(exitCountry="US", timingsMs={"targetTls": 124, "total": 280})

        with (patch.object(mihomo, "FirstHop") as first, patch.object(core, "_probe", side_effect=probe),
              patch.object(asyncio, "start_server", side_effect=AssertionError)):
            first.return_value.start.return_value = strict()
            result = self.op("test", id=item["id"], trusted=True)
            self.assertEqual(result["nodes"][0]["last"]["ms"], 124)
            self.assertEqual(first.return_value.start.call_args.args[0]["secondHop"], SECOND)
            self.assertTrue(first.return_value.start.call_args.args[0]["blockRegions"])
        with (patch.object(mihomo, "FirstHop") as first,
              patch.object(core, "_probe", side_effect=core.ProbeError("sample-secret", "secondHop", {}))):
            first.return_value.start.return_value = strict()
            result = self.op("test", id=item["id"], trusted=True)
            self.assertFalse(result["nodes"][0]["last"]["ok"])
            self.assertNotIn("sample-secret", json.dumps(result))

    def test_classic_selection_saves_a_copy_and_stop_invalidates_manager(self):
        c = controller.Controller(Path(self.temp), FakeDeploy(), FakeEngine, False)
        self.addCleanup(c.close)
        self.add(text=NODE)
        view = c.perform("nodes", {"op": "list"})
        ref = dict(scheme="mihomo", nodeId=view["nodes"][0]["id"])
        with patch.object(controller, "Countries", return_value=US), patch.object(mihomo, "validate_candidate"):
            c.perform("save", dict(self.cfg, upstream=ref, revision=c.revision))
        self.assertEqual(c.config["secondHop"], SECOND)
        self.assertEqual(c.config["upstream"]["node"], node_import.parse(NODE))
        self.assertNotIn("nodeId", c.config["upstream"])
        self.op("remove", id=ref["nodeId"])
        self.assertEqual(settings.load(c.config_path)[0], c.config)
        c.perform("stop", {})
        with self.assertRaisesRegex(ValueError, "停止"):
            c.perform("nodes", dict(op="prepare", token=view["token"], revision=view["revision"], name="later", text=NODE))
