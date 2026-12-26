"""Local integration fixture for ui_nodes.test.cjs (packaged Windows Python).

Real control handlers, DPAPI, Mihomo processes and DB-IP. Public HTTPS, protected
DNS and provider replies are replaced by deterministic fixtures. No VM access.
"""
import asyncio
import contextlib
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import threading
from unittest.mock import patch

import app
import controller
import core
import mihomo
import settings
import subscriptions
from deploy import identity
from experimental import g7
from experimental.g7_console import G7Controller


class SampleHop(mihomo.FirstHop):
    """Keep the actual kernel and use the original port only to select a test scenario."""
    def start(self, cfg, countries, lost=None):
        self.sample_port = cfg["upstream"]["node"]["port"]
        return super().start(cfg, countries, lost)


async def probe(session):
    assert session.config.regional and session.config.second.address == "8.8.8.8"
    kernel = session.config.local_core
    if kernel:
        assert kernel.owns_port()
    await asyncio.sleep(.13 if not kernel else .25)
    port = kernel.sample_port if kernel else 0
    if port == 1082:
        raise core.ProbeError("synthetic DNS failure", "dns", {})
    elapsed = {443:128, 1080:92, 1083:151, 1443:109, 2080:167, 4000:133}.get(port, 123)
    session.exit_marker = b"mock-exit"
    return dict(exitCountry="US", timingsMs=dict(targetTls=elapsed, total=230+elapsed))


async def fetch(session, url):
    assert session.exit_marker and session.config.second.address == "8.8.8.8"
    assert url == "https://provider.example.org/get?key=SECRET_PROVIDER"
    return "socks5://user:PRIVATE_NODE@9.9.9.9:4000#Online"


def serve():
    assert mihomo.installed()
    with tempfile.TemporaryDirectory(prefix="nodes-ui-") as tmp, contextlib.ExitStack() as cleanup:
        os.environ["LOCALAPPDATA"] = tmp
        base = settings.local_directory()
        other = Path(tmp) / "VMGate-Lab" / "G7-Web-03" / "paired"
        second = dict(scheme="socks5", host="8.8.8.8", port=1080, username="relay", password="PRIVATE_RELAY")
        cfg = dict(settings.DEFAULT, upstream=dict(settings.DEFAULT["upstream"], port=12450), secondHop=second)
        settings.save(base / "config.json", cfg, secrets.token_urlsafe(24))
        target = g7.spec(cfg, "020000001234")
        settings.save(other / "config.json", cfg, target["pairingId"])
        identity.save(other / "vmware-binding.json", dict(name="Mock VM", binding="1"*64))
        (other / "g7.json").write_text(json.dumps(dict(target=target, guid="test")), encoding="utf8")
        cleanup.enter_context(patch.object(asyncio, "open_connection", side_effect=AssertionError("Offline fixture")))
        cleanup.enter_context(patch.object(mihomo, "FirstHop", SampleHop))
        cleanup.enter_context(patch.object(core, "_probe", probe))
        cleanup.enter_context(patch.object(subscriptions, "fetch", fetch))
        cleanup.enter_context(patch.object(core, "_query_both", return_value=("9.9.9.9",)))
        classic = controller.Controller(base, background=False)
        cleanup.callback(classic.close)
        classic.interfaces = [dict(alias=cfg["interfaceAlias"], ip=cfg["listenIp"], prefixLength=24,
                                   platform="VMware", device="vmnet1", guid="test")]
        modern = G7Controller(other, background=False)
        cleanup.callback(modern.close)
        assert classic.nodes.library.path == modern.nodes.library.path
        def panel(ctrl):
            server = cleanup.enter_context(app.LocalPanel(ctrl))
            thread = threading.Thread(target=server.serve_forever, args=(.05,), daemon=True)
            thread.start()
            cleanup.callback(server.shutdown)
            return server.entry
        print(json.dumps(dict(g6=panel(classic), g7=panel(modern))), flush=True)
        if sys.stdin.readline().strip() != "verify":
            return
        for ctrl in (classic, modern):
            actual, _ = settings.load(ctrl.config_path)
            assert not ctrl.online and not ctrl.engine.status()["running"] and not ctrl.kernel
            assert actual["secondHop"] == second and actual["blockRegions"]
            assert actual["upstream"]["node"]["server"] == "1.1.1.1"
            assert actual["upstream"]["node"]["password"] == "PRIVATE_NODE"
            assert "PRIVATE_NODE" not in json.dumps(ctrl.state())
        print(json.dumps(dict(verified=True)), flush=True)


if __name__ == "__main__":
    serve()
