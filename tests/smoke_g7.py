"""Manual VMware test. Requires isolated VMnet1, local G7 export and a narrow host firewall.
Only loopback handles upstream traffic. No live resolver, exit probe or public network.
"""
import argparse
import ipaddress
import json
import queue
import ssl
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

from test_transparent import Handler, LocalUpstream, SITE, LOCAL, web, core
from deploy import identity
from experimental import g7


def run(kit, index, db, openssl):
    def load(name):
        return json.loads((kit/name).read_text("utf-8-sig"))

    t = load("target.json")
    receipt = load("VMGate-Receipt.json")
    g7.check_receipt(t, receipt)
    if identity.running_machine("vmnet1")["mac"] != t["mac"]:
        raise RuntimeError("Wrong VM")
    if identity.neighbor(index, t["guest"]) != t["mac"]:
        raise RuntimeError("VMnet1 peer not verified")
    targets = {SITE: "8.8.8.8", "cn.example.org": "1.0.1.0",
               "hk.example.org": "1.32.192.0", "mo.example.org": "17.91.136.0"}

    async def resolve(session, name):
        if name not in targets:
            raise core.PolicyDenied("Not a test name")
        ip = targets[name]
        print("resolve", name, session.countries.lookup(ipaddress.ip_address(ip)), flush=True)
        return (ip,)

    class Pilot(web.WebEngine):
        def _check_listener(self, session):
            c = session.config
            if ((c.listen, c.guest, c.upstream, c.upstream_port) !=
                    (t["gateway"], t["guest"], LOCAL, proxy.server_address[1])):
                raise core.Denied("Wrong lab endpoint")
            g7.check_receipt(t, receipt)

    with tempfile.TemporaryDirectory() as tmp, LocalUpstream((LOCAL, 0), Handler) as proxy:
        key, cert = Path(tmp)/"key", Path(tmp)/"cert"
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-keyout", key, "-out", cert, "-subj", "/CN="+SITE,
                        "-addext", "subjectAltName=DNS:"+SITE], check=True, timeout=12,
                       capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        proxy.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        proxy.ctx.load_cert_chain(cert, key)
        (kit/"test-public.pem").write_bytes(cert.read_bytes())
        proxy.requests = queue.Queue()
        proxy.fail = False
        threading.Thread(target=proxy.serve_forever, args=(.05,), daemon=True).start()
        engine = Pilot(data_path=db)
        cfg = dict(listenIp=t["gateway"], guestIp=t["guest"], listenPort=18443, blockRegions=True,
                   upstream=dict(host=LOCAL, port=proxy.server_address[1], scheme="http"),
                   secondHop=dict(host="8.8.4.4", port=1080, scheme="http"))
        end = time.monotonic() + 240
        engine.admit_gate = lambda: time.monotonic() < end and g7.check_receipt(t, receipt)
        engine.peer_gate = lambda: identity.neighbor(index, t["guest"]) == t["mac"]
        engine.link_failure = lambda *args: print("locked", *args, flush=True)
        try:
            with mock.patch.object(core, "_query_both", resolve), mock.patch.object(
                    core, "_probe", mock.AsyncMock(return_value={"ok": True, "exitCountry": "US"})):
                engine.start(cfg)
                print("ready", engine.status()["ingressPorts"], flush=True)
                while engine.status()["running"] and not (kit/"stop").exists():
                    if not proxy.fail and (kit/"fault").exists():
                        proxy.fail = True
                        print("fault enabled", flush=True)
                    while not proxy.requests.empty():
                        req = proxy.requests.get_nowait()
                        print("fixture", req.split(b" ", 1)[0].decode("ascii", "replace"), flush=True)
                    time.sleep(.1)
                print("running", engine.status()["running"], flush=True)
        finally:
            engine.close()
            proxy.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("kit", type=Path)
    parser.add_argument("index", type=int)
    parser.add_argument("db", type=Path)
    parser.add_argument("openssl", type=Path)
    run(**vars(parser.parse_args()))
