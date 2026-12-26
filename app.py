"""Loopback-only desktop control server. Double-click VMGate.exe to launch."""
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
import webbrowser

from controller import Controller, ROOT, RevisionConflict
from claude_rules import check_custom
from settings import atomic_write, local_directory, instance_lock
from subscriptions import MAX_POST, PublicError


class LocalPanel(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 24

    def __init__(self, controller):
        self.ctrl = controller
        self.ticket, self.cookie, self.token = (secrets.token_urlsafe(32) for _ in range(3))
        self.session_name = "vmgate_" + secrets.token_hex(8)
        self.capacity = threading.BoundedSemaphore(32)
        super().__init__(("127.0.0.1", 0), Handler)
        self.authority = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.authority
        self.entry = self.origin + "/open?key=" + self.ticket

    def process_request(self, request, address):
        if not self.capacity.acquire(False):
            request.close()
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.capacity.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "VMGate"
    sys_version = ""
    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        pass  # The launcher URL contains an access ticket.

    def reply(self, status, data=b"", mime="application/json; charset=utf-8", headers=None):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def json_reply(self, status, obj):
        self.reply(status, json.dumps(obj, ensure_ascii=False).encode())

    def trusted_host(self):
        return (self.client_address[0] == "127.0.0.1" and
                self.headers.get_all("Host") == [self.server.authority] and
                self.headers.get("Origin", self.server.origin) == self.server.origin)

    def authenticated(self):
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            value = cookie[self.server.session_name].value
            return value.isascii() and secrets.compare_digest(value, self.server.cookie)
        except (KeyError, ValueError):
            return False

    def do_GET(self):
        if not self.trusted_host():
            return self.reply(403)
        path = urlsplit(self.path)
        if path.path == "/open":
            key = parse_qs(path.query).get("key", [""])[0]
            if not key.isascii() or not secrets.compare_digest(key, self.server.ticket):
                return self.reply(403)
            cookie = f"{self.server.session_name}={self.server.cookie}; Path=/; HttpOnly; SameSite=Strict"
            return self.reply(303, headers={"Location":"/", "Set-Cookie":cookie})
        if not self.authenticated():
            return self.reply(403, "请通过本机 VMGate 启动器打开控制台。".encode(), "text/plain; charset=utf-8")
        only_nodes = getattr(self.server.ctrl, "nodes_only", False)
        if only_nodes and path.path not in ("/", "/nodes.js", "/nodes.css", "/api/state"):
            return self.reply(404)
        if path.path == "/api/connections":
            return self.json_reply(200, self.server.ctrl.connections())
        if path.path == "/api/state":
            return self.json_reply(200, {**self.server.ctrl.state(), "token":self.server.token})
        static = {"/":("index.html","text/html; charset=utf-8"), "/index.html":("index.html","text/html; charset=utf-8"),
                  "/setup.js":("setup.js","text/javascript; charset=utf-8"),
                  "/traffic.js":("traffic.js","text/javascript; charset=utf-8"),
                  "/changes.js":("changes.js","text/javascript; charset=utf-8"),
                  "/rules.js":("rules.js","text/javascript; charset=utf-8"),
                  "/diagnose.js":("diagnose.js","text/javascript; charset=utf-8"),
                  "/app.js":("app.js","text/javascript; charset=utf-8"), "/style.css":("style.css","text/css; charset=utf-8")}
        if getattr(self.server.ctrl, "web_guest", False):
            panel = "g7-setup" if getattr(self.server.ctrl, "web_guest_setup", False) else "g7"
            static = {"/": (panel + ".html", "text/html; charset=utf-8"),
                      "/index.html": (panel + ".html", "text/html; charset=utf-8"),
                      "/" + panel + ".js": (panel + ".js", "text/javascript; charset=utf-8"),
                      "/g7.css": ("g7.css", "text/css; charset=utf-8")}
        static.update({"/nodes.js": ("nodes.js", "text/javascript; charset=utf-8"),
                       "/nodes.css": ("nodes.css", "text/css; charset=utf-8")})
        if only_nodes:
            static["/"] = ("nodes.html", "text/html; charset=utf-8")
        if path.path not in static:
            return self.reply(404)
        name, mime = static[path.path]
        try:
            self.reply(200, (ROOT/"ui"/name).read_bytes(), mime)
        except FileNotFoundError:
            self.reply(404)

    def reject_post(self, status):
        # HTTP/1.0 closes after this response. On Windows, closing a socket with
        # an unread POST body can reset it before the browser sees the 403.
        # Discard one small, bounded read only. Never parse rejected input.
        self.close_connection = True
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) == 1 and not self.headers.get("Transfer-Encoding"):
            size = lengths[0]
            if len(size) <= 5 and size.isascii() and size.isdigit() and 0 < int(size) <= 32768:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(.1)
                    self.rfile.read1(int(size))
                self.connection.settimeout(8)
        return self.reply(status)

    def do_POST(self):
        supplied = self.headers.get("X-VMGate-Token", "")
        if not (self.trusted_host() and self.authenticated() and supplied.isascii()
                and secrets.compare_digest(supplied, self.server.token)):
            return self.reject_post(403)
        action = self.path.removeprefix("/api/")
        if getattr(self.server.ctrl, "nodes_only", False) and action != "nodes":
            return self.reject_post(404)
        if not self.path.startswith("/api/") or action not in {
                "nodes","preview","rule-history","clear-rule-history","recheck-data",
                "save","save-rules","region","audit","harden","undo-host","probe","guest","start","stop","kit","removal-kit","refresh","quit",
                "identify","bind","create-profile","select-profile","checkup","check-kit","guest-test","observer-kit","revoke-observer","check-rule",
                "switch-kit","switch-mode","detect-g7","enroll-g7","g7-kit","pause-traffic"}:
            return self.reject_post(404)
        if (action in ("switch-kit", "switch-mode", "detect-g7", "enroll-g7", "g7-kit", "pause-traffic")
                and not getattr(self.server.ctrl, "web_guest", False)):
            return self.reject_post(404)
        if self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding"):
            return self.reject_post(415)
        try:
            lengths = self.headers.get_all("Content-Length") or []
            limit = MAX_POST if action == "nodes" else 32768
            if (len(lengths) != 1 or len(lengths[0]) > 8 or not lengths[0].isascii()
                    or not lengths[0].isdigit() or int(lengths[0]) > limit):
                return self.reject_post(413)
            payload = json.loads(self.rfile.read(int(lengths[0])))
            if not isinstance(payload, dict):
                raise ValueError("需要 JSON 对象。")
            if action == "nodes" and payload.get("op") != "prepare" and int(lengths[0]) > 32768:
                return self.reply(413)
            if action == "check-rule":
                return self.json_reply(200, check_custom(payload))
            if action == "quit":
                self.server.ctrl.lock_gateway()
                self.json_reply(200, {"ok":True, "message":"网关已断网，程序已退出。"})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            proof = self.headers.get_all("X-VMGate-Review", [])
            if proof and (len(proof) != 1 or action not in ("save", "save-rules")):
                return self.reply(400)
            if proof:
                result = self.server.ctrl.perform(action, payload, review=proof[0])
            else:
                result = self.server.ctrl.perform(action, payload)
            if action == "nodes" and getattr(self.server.ctrl, "nodes_only", False):
                self.json_reply(200, result)
                self.server.ctrl.delivered(result)
                return
            if action in ("preview", "rule-history", "nodes"):
                return self.json_reply(200, result)
            if isinstance(result, bytes):
                download = {"removal-kit":"VMGate-Guest-Remove.zip", "check-kit":"VMGate-Check.zip", "observer-kit":"VMGate-Observer.zip",
                            "switch-kit":"VMGate-G7-Switch.zip", "g7-kit":"VMGate-Guest-G7.zip"}.get(
                    action, "VMGate-Guest.zip")
                return self.reply(200, result, "application/zip",
                                  {"Content-Disposition":'attachment; filename="' + download + '"'})
            if action == "save-rules":
                return self.json_reply(200, dict(ok=True, message=result["message"],
                                                 savedRevision=result["savedRevision"], state=self.server.ctrl.state()))
            self.json_reply(200, dict(ok=True, message=result, state=self.server.ctrl.state()))
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return
        except Exception as exc:
            if action == "nodes":
                message = str(exc) if isinstance(exc, (PublicError, RevisionConflict)) else "节点操作失败。请核对输入、固定第二跳和控制台状态。"
                return self.json_reply(400, {"ok": False, "message": message})
            conflict = isinstance(exc, RevisionConflict)
            error = dict(ok=False, message=self.server.ctrl.public_error(exc))
            if action not in ("preview", "rule-history"):
                error["state"] = self.server.ctrl.state()
            self.json_reply(409 if conflict else 400, error)


def run(directory, browse, emit=False, *, web_guest=False):
    import re
    directory = Path(directory).resolve()
    if (directory.name.lower() == "paired" and (directory.parent/".g7-panel").exists()
            or not web_guest and any((directory/f).exists() for f in ("g7.json", ".g7-panel", "paired/g7.json"))):
        raise ValueError("请使用与档案匹配的控制台模式。")
    if web_guest:
        from experimental.g7_setup import open_panel, validate_directory
        validate_directory(directory)
    entry = directory / "console.url.txt"
    with instance_lock(directory) as first:
        if not first:
            for _ in range(30):
                try:
                    url = entry.read_text("ascii")
                    if re.fullmatch(r"http://127\.0\.0\.1:[0-9]{1,5}/open\?key=[a-zA-Z0-9_-]{40,50}", url):
                        if emit:
                            print(url, flush=True)
                        if browse:
                            webbrowser.open(url)
                        return
                except OSError:
                    pass
                time.sleep(.1)
            raise RuntimeError("控制台正在启动，请稍后重新打开。")
        if web_guest:
            ctrl = open_panel(directory)
        else:
            ctrl = Controller(directory)
        with LocalPanel(ctrl) as server:
            atomic_write(entry, server.entry.encode("ascii"))
            try:
                if emit:
                    print(server.entry, flush=True)
                if browse:
                    webbrowser.open(server.entry)
                server.serve_forever(poll_interval=.25)
            finally:
                entry.unlink(missing_ok=True)
                ctrl.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--no-browser", action="store_true")
    p.add_argument("--emit-entry", action="store_true", help="Write the local desktop login URL to the launching terminal.")
    p.add_argument("--state-dir", type=Path)
    p.add_argument("--g7", action="store_true", help="Open the separate Windows G7 panel")
    args = p.parse_args()
    if args.g7 and args.state_dir is None:
        p.error("--g7 requires a separate --state-dir")
    run(args.state_dir or local_directory(), not args.no_browser, args.emit_entry, web_guest=args.g7)
