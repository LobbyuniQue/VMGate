"""Run an unpacked release with a temporary profile. --rules-only skips host and proxy tests."""
import argparse
import http.client
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import zipfile

SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE / "packaging"))
from build import VERSION, check_guest_release


def smoke(root, *, rules_only=False):
    expected_guest = check_guest_release(SOURCE, VERSION)
    with tempfile.TemporaryDirectory() as userdir:
        p = subprocess.Popen([str(root/"runtime/python.exe"), "-B", str(root/"app/app.py"),
                              "--no-browser","--emit-entry","--state-dir", userdir],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            url = urlsplit(p.stdout.readline().strip())
            assert url.hostname == "127.0.0.1" and url.path == "/open"
            def req(method, path, headers=None, body=None):
                conn = http.client.HTTPConnection(url.hostname, url.port, timeout=110)
                try:
                    conn.request(method, path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    return resp.status, dict(resp.getheaders()), resp.read()
                finally:
                    conn.close()
            status, headers, _ = req("GET", url.path + "?" + url.query)
            assert status == 303
            credentials = {"Cookie":headers["Set-Cookie"].split(";")[0]}
            status, _, data = req("GET", "/api/state", credentials)
            state = json.loads(data)
            assert status == 200 and not state["status"]["running"] and state["country"]["ready"]
            assert state["config"]["guestIp"].endswith(".20")
            credentials.update({"X-VMGate-Token":state["token"], "Content-Type":"application/json"})
            assert state["config"]["upstream"]["port"] is None
            assert req("POST", "/api/import-hop", credentials,
                       json.dumps({"revision":state["revision"]}).encode())[0] == 404
            for path in ["/","/style.css","/setup.js","/app.js","/traffic.js","/changes.js","/diagnose.js","/rules.js"]:
                status, _, content = req("GET", path, credentials)
                assert status == 200 and len(content) > 1000
            assert len(state["ruleCatalog"])==10 and state["config"]["customRules"]==[]
            assert not state["observerIssued"]
            assert req("GET","/api/connections")[0]==403
            status, _, closed = req("GET","/api/connections",credentials)
            assert status == 200 and json.loads(closed)["traffic"] is None
            status, _, valid = req("POST","/api/check-rule",credentials,b'{"domain":"App.Example.COM."}')
            assert status == 200 and json.loads(valid)["domain"]=="app.example.com"
            assert req("POST","/api/check-rule",credentials,b'{"domain":"claude.ai"}')[0]==400
            status, _, data = req("POST","/api/check-rule",credentials,b'{"domain":"one.google.com","minutes":15}')
            assert status == 200 and state["ruleSources"]["domains"]["ready"]
            temporary = dict(json.loads(data),enabled=True)
            assert type(temporary["expiresAt"]) is int
            assert req("POST","/api/observer-kit",credentials,json.dumps({"revision":state["revision"]}).encode())[0]==400
            rules = dict(revision=state["revision"], allowedRuleIds=state["config"]["allowedRuleIds"],
                         customRules=[dict(domain="docs.example.org",enabled=False),temporary])
            encoded = json.dumps(rules).encode()
            draft={k:v for k,v in rules.items() if k!="revision"}
            plan=json.dumps(dict(revision=state["revision"],target="save-rules",draft=draft)).encode()
            status, _, content = req("POST","/api/preview",credentials,plan)
            review=json.loads(content)
            assert status==200 and review["rows"] and not review["rebind"] and review["temporaryRules"]==1
            assert req("POST","/api/save-rules",{**credentials,"X-VMGate-Review":"bad"},encoded)[0]==400
            status, _, content = req("POST","/api/save-rules",{**credentials,"X-VMGate-Review":review["proof"]},encoded)
            result = json.loads(content)
            assert status == 200 and result["savedRevision"] != state["revision"]
            state = result["state"]
            assert state["revision"] == result["savedRevision"] and state["config"]["customRules"] == rules["customRules"]
            assert not state["status"]["running"] and state["config"]["blockRegions"]
            saved=json.loads((Path(userdir)/"config.json").read_text("utf-8"))
            assert saved["config"]["customRules"]==rules["customRules"][:1]
            assert "expiresAt" not in json.dumps(saved)
            assert req("POST","/api/save-rules",credentials,encoded)[0] == 409
            print("Packaged diagnostics, independent whitelist, locked traffic and guest pairing checks OK.")
            current=json.dumps({"revision":state["revision"]}).encode()
            status, _, data = req("POST","/api/rule-history",credentials,current)
            records=json.loads(data)
            assert status==200 and len(records["items"])==1 and records["items"][0]["customRules"]==[]
            assert state["guestBuild"] == expected_guest, f"Guest build differs from {VERSION}"
            assert state["health"]["linkIntervalMs"] <= 200
            assert not state["health"]["linkActive"] and not state["health"]["heartbeatActive"]
            status, _, data=req("POST","/api/removal-kit",credentials,current)
            assert status==200
            with zipfile.ZipFile(io.BytesIO(data)) as removal:
                spec=json.loads(removal.read("gateway.json"))
                assert spec["removalOnly"] and spec["guestBuild"]==state["guestBuild"]
                assert "Windows-Remove.cmd" in removal.namelist() and "Windows-Setup.cmd" not in removal.namelist()
                assert "upstream" not in spec and "secondHop" not in spec
            print("Packaged review, history and separate guest removal archive OK.")
            before_stop = state
            status, _, data = req("POST", "/api/stop", credentials, b"{}")
            state = json.loads(data)["state"]
            assert status == 200 and state["revision"] == before_stop["revision"]
            assert state["startRevision"] != before_stop["startRevision"]
            stale = json.dumps({"revision": before_stop["startRevision"]}).encode()
            status, _, data = req("POST", "/api/start", credentials, stale)
            assert status == 409 and not json.loads(data)["state"]["status"]["running"]
            print("An overtaken start request is rejected after an emergency lock.")
            if rules_only:
                assert req("POST","/api/quit",credentials,b"{}")[0]==200
                assert p.wait(timeout=10)==0
                print("Temporary grant omitted on disk. No guest listener, host audit or upstream probe requested.")
                return
            status, _, data = req("POST","/api/kit", credentials, b"{}")
            if status == 400:
                assert not json.loads(data)["state"]["verification"]["host"]["ok"]
                print("Portable UI OK; unprotected host correctly refused guest ZIP.")
            else:
                assert status == 200
                with zipfile.ZipFile(io.BytesIO(data)) as guest:
                    spec = json.loads(guest.read("gateway.json"))
                    assert "upstream" not in spec and "pairingId" in spec
                    assert "VMGate-Receipt.json" not in guest.namelist()
                    assert not spec["removalOnly"] and spec["guestBuild"]==state["guestBuild"]
                    assert f"VMGate-Guest-Remove-G{state['guestBuild']}.zip" in guest.namelist()
                    print("Portable UI and protected-host guest ZIP OK.")
            status, _, data = req("POST","/api/start", credentials,json.dumps({"revision":state["startRevision"]}).encode())
            assert status == 400 and not json.loads(data)["state"]["status"]["running"]
            status, _, data = req("POST","/api/probe", credentials,b"{}")
            result = json.loads(data)
            assert status == 400 and "端口" in result["message"]
            assert not result["state"]["status"]["running"]
            print("Unconfigured first hop correctly refused. No fallback proxy used.")
            status, _, data = req("POST","/api/audit", credentials,b"{}")
            inspected = json.loads(data)["state"]
            print("Host audit:", [(v["id"],v["ok"]) for v in inspected["verification"]["host"]["checks"]])
            assert not inspected["status"]["running"]
            assert req("POST","/api/quit", credentials,b"{}")[0] == 200
            assert p.wait(timeout=10) == 0
            print("Guarded startup and clean quit OK.")
        finally:
            if p.poll() is None:
                p.terminate()
                p.wait(timeout=10)


if __name__ == "__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("release",type=Path)
    parser.add_argument("--rules-only",action="store_true")
    args = parser.parse_args()
    smoke(args.release.resolve(),rules_only=args.rules_only)
