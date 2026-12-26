"""Narrow, owner-bound loopback panel for the Windows agentless picker only."""
import secrets
import threading
import time

from app import LocalPanel
from node_library import protocol
from node_service import NodeService, PublicError
import settings


class Picker:
    nodes_only = True

    def __init__(self, request, emit):
        self.nodes = NodeService()
        self.emit = emit
        self.scope = secrets.token_hex(16)
        self.deadline = time.monotonic() + 900
        self.closed = threading.Event()
        self.config = dict(settings.DEFAULT, secondHop=request.get("fixed"))
        if self.config["secondHop"] and (request.get("nodeId") or request.get("node")):
            try:
                n = self.nodes.library.node(request["nodeId"]) if request.get("nodeId") else request["node"]
                self.config = settings.validate(dict(self.config, upstream=dict(scheme="mihomo", node=n)))
            except ValueError:
                pass  # Still allow the user to replace an invalid or removed first hop.

    def state(self):
        hop = self.config.get("secondHop") or {}
        info = dict(fixed=bool(hop), fixedRisk=bool(hop.get("scheme") != "https" and hop.get("username")))
        node = self.config["upstream"].get("node")
        if node and info["fixedRisk"]:
            info["draft"] = dict(id="saved", name="免 Guest 当前第一跳", type=protocol(node),
                                 address=node["server"], port=node["port"])
        return info

    def perform(self, action, payload):
        if (action != "nodes" or "fixed" in payload or self.closed.is_set()
                or time.monotonic() >= self.deadline):
            raise PublicError("节点库会话无效。请从免 Guest 窗口重新打开。")
        if payload.get("op") == "close":
            self.nodes.cancel()
            return dict(closed=True)
        return self.nodes.command(payload, self.config, self.scope)

    def delivered(self, result):
        if "selected" in result or result.get("closed"):
            self.closed.set()
            item = result.get("selected")
            if item:
                self.emit("selected", "", id=item["id"], name=item["name"])
            else:
                self.emit("closed", "")


def serve(request, emit):
    picker = Picker(request, emit)
    with LocalPanel(picker) as server:
        server.timeout = .3
        emit("library", "", entry=server.entry)
        try:
            while not picker.closed.is_set() and time.monotonic() < picker.deadline:
                server.handle_request()
            if not picker.closed.is_set():
                emit("closed", "")
        finally:
            picker.nodes.cancel()
