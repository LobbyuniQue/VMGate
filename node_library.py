"""Private per-user library, shared by the standard RC consoles. No live route writes."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import secrets
import time

import node_import
import settings
import subscriptions

MAX_SOURCES = 32
MAX_NODES = 2000
MAX_DISK = 8 * 1024 * 1024
STALE = "节点库已更新。请刷新列表再操作。"
UNREADABLE = "无法读取此账户的加密节点库。已保留原文件，请核对用户、文件和权限。"
MISSING = "节点已移除或地址已变化，请重新选择。"


def _id():
    return secrets.token_hex(16)


def _id_ok(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value)


def _now():
    return int(time.time())


def directory(root=None):
    local = settings.local_directory()
    base = Path(root) if root else local
    g7 = local.parent / "VMGate-Lab" / "G7-Web-03"
    return (local if base in (g7, g7 / "paired") else base) / "node-library"


def protocol(node):
    if node["type"] == "http" and node.get("tls"):
        return "https"
    return node["type"]


def measurement_scope(data, fixed, *, create=False, transport_session=None):
    """Bind results to the effective relay, including retained credentials.

    Both the random key and the opaque tag stay in the encrypted library. A
    pre-RC4 measurement has no tag and is never eligible for ranking.
    """
    if not fixed:
        return None
    if create and "measurementKey" not in data:
        data["measurementKey"] = secrets.token_hex(32)
    if "measurementKey" not in data:
        return None
    values = [fixed.get(k, "") for k in ("scheme", "host", "port", "username", "password")]
    # Preserve all existing default-route tags. An explicitly supplied local
    # transport is ephemeral and its ranking must expire with that session.
    if transport_session is not None:
        values.append(transport_session)
    return hashlib.blake2s(json.dumps(values).encode(), key=bytes.fromhex(data["measurementKey"]),
                           digest_size=16).hexdigest()


def remember(item, result, scope):
    if not scope:
        raise ValueError("缺少测速链路。")
    if item.get("measurementScope") != scope:
        item.pop("lastSuccess", None)
    item.update(last=result, measurementScope=scope)
    if result["ok"]:
        item["lastSuccess"] = result["at"]


def record(item, scope=None):
    current = bool(scope and item.get("measurementScope") == scope)
    return {"id": item["id"], "name": item.get("alias") or item["name"], "type": protocol(item["node"]),
            "country": item["country"], "address": item.get("pin") or (item["node"]["server"] if item["country"] else ""),
            "port": item["node"]["port"], "favorite": item["favorite"],
            "last": item.get("last") if current else None,
            "lastSuccess": item.get("lastSuccess") if current else None,
            "stale": bool(item.get("last") and not current),
            "domain": bool(item.get("pin") or not item["country"])}


class Library:
    def __init__(self, root=None):
        self.path = directory(root) / "library.dat"

    def read(self):
        try:
            with self.path.open("rb") as f:
                encrypted = f.read(MAX_DISK + 1)
            if not encrypted or len(encrypted) > MAX_DISK:
                raise ValueError
            data = json.loads(settings.protect(encrypted.decode("ascii"), decrypt=True))
            if (data["schema"] != 1 or not _id_ok(data["revision"]) or not isinstance(data["nodes"], dict)
                    or not isinstance(data["sources"], dict) or len(data["nodes"]) > MAX_NODES
                    or len(data["sources"]) > MAX_SOURCES):
                raise ValueError
            return data
        except FileNotFoundError:
            return dict(schema=1, revision="empty", nodes={}, sources={})
        except (OSError, KeyError, ValueError, TypeError, RecursionError):
            raise subscriptions.PublicError(UNREADABLE) from None

    def save(self, data, *, before_write=None):
        # CAS under the existing process lock. Never keep the lock over network I/O.
        try:
            with settings.instance_lock(self.path.parent) as acquired:
                if not acquired or self.read()["revision"] != data["revision"]:
                    raise subscriptions.PublicError(STALE)
                updated = dict(data, revision=_id())
                raw = json.dumps(updated, separators=(",", ":"), ensure_ascii=False)
                blob = settings.protect(raw).encode("ascii")
                if not blob or len(blob) > MAX_DISK:
                    raise subscriptions.PublicError("节点库已满，请移除不再使用的来源。")
                if before_write:
                    before_write()
                settings.atomic_write(self.path, blob)
                data["revision"] = updated["revision"]
        except OSError:
            raise subscriptions.PublicError("无法写入加密节点库。请检查文件权限或稍后重试。") from None

    @staticmethod
    def view(data, scope=None):
        sources = [dict(id=sid, name=s["name"], remote=bool(s["url"]), updated=s["updated"],
                        members=s["members"], forceVerify=s.get("forceVerify") is True) for sid, s in data["sources"].items()]
        return dict(revision=data["revision"], nodes=[record(row, scope) for row in data["nodes"].values()], sources=sources)

    @staticmethod
    def find(data, ident, group="nodes"):
        if not _id_ok(ident) or ident not in data[group]:
            raise subscriptions.PublicError(MISSING if group == "nodes" else STALE)
        return data[group][ident]

    def node(self, ident, data=None):
        item = self.find(data if data is not None else self.read(), ident)
        node = item["node"]
        if item.get("pin"):
            node = dict(node, server=item["pin"])
        elif not item["country"]:
            raise subscriptions.PublicError("该节点尚未解析。请先通过已验证的双跳链路解析域名。")
        return node_import.parse(node)

    def expand(self, upstream):
        if not isinstance(upstream, dict) or "nodeId" not in upstream:
            return upstream
        if set(upstream) != {"scheme", "nodeId"} or upstream["scheme"] != "mihomo":
            raise subscriptions.PublicError(node_import.INVALID)
        return {"scheme": "mihomo", "node": self.node(upstream["nodeId"])}

    @staticmethod
    def _prune(data):
        used = {ident for group in data["sources"].values() for ident in group["members"]}
        data["nodes"] = {k: v for k, v in data["nodes"].items() if k in used}

    def prepare(self, original, items, counts, name, url="", source=None, *, force_verify=False):
        """Build an isolated proposal. Only an explicit confirmation may commit it."""
        data = deepcopy(original)
        nodes, groups = data["nodes"], data["sources"]
        name = subscriptions.label(name)
        if source is None:
            if len(groups) >= MAX_SOURCES:
                raise subscriptions.PublicError("最多保留 32 个来源。请先移除不用的来源。")
            if url and any(s["url"] == url for s in groups.values()):
                raise subscriptions.PublicError("此订阅已存在，请从来源列表手动更新。")
            source = _id()
        else:
            old = self.find(data, source, "sources")
            if not url or old["url"] != url:
                raise subscriptions.PublicError(STALE)
        if any(k != source and g["name"] == name for k, g in groups.items()):
            raise subscriptions.PublicError("此来源名称已存在，请换一个名称。")
        by_key = {subscriptions.key(v["node"]): k for k, v in nodes.items()}
        previous = set(groups.get(source, {}).get("members", []))
        members = []
        for item in items:
            ident = by_key.get(subscriptions.key(item["node"]))
            if not ident:
                ident = _id()
                nodes[ident] = dict(item, id=ident, favorite=False)
            elif ident in previous:
                nodes[ident]["name"] = item["name"]
            members.append(ident)
        groups[source] = dict(name=name, url=url, members=members, updated=_now(), forceVerify=force_verify)
        self._prune(data)
        if len(data["nodes"]) > MAX_NODES:
            raise subscriptions.PublicError("节点库最多保留 2,000 个节点。请先移除不用的来源。")
        preview = dict(name=name, source=source, accepted=len(members), skipped=counts,
                       added=len(set(members) - original["nodes"].keys()),
                       removed=len(original["nodes"].keys() - data["nodes"].keys()),
                       pending=sum(not nodes[k]["country"] for k in members),
                       verifiedOnUse=sum(item.get("forcedVerify") is True for item in items),
                       examples=[record(nodes[k]) for k in members[:5]])
        return data, preview

    def edit(self, data, op, ident, value):
        if op == "remove-source":
            self.find(data, ident, "sources")
            del data["sources"][ident]
            self._prune(data)
            return
        item = self.find(data, ident)
        if op == "favorite" and type(value) is bool:
            item["favorite"] = value
        elif op == "rename":
            item["alias"] = subscriptions.label(value)
        elif op == "remove":
            del data["nodes"][ident]
            for sid, group in list(data["sources"].items()):
                if ident in group["members"]:
                    group["members"].remove(ident)
                    if not group["members"] and not group["url"]:
                        del data["sources"][sid]
        else:
            raise subscriptions.PublicError("节点操作无效。")

    def pin(self, data, ident, ip, countries):
        item = self.find(data, ident)
        if not record(item)["domain"]:
            raise subscriptions.PublicError("该节点已使用固定 IP。")
        pinned = node_import.parse(dict(item["node"], server=ip))
        country = subscriptions.check_node(pinned, countries)
        if item.get("pin") == ip:
            return
        # Never silently substitute a changed address into an already open draft.
        replacement = _id()
        item.update(id=replacement, pin=ip, country=country)
        for key in ("last", "lastSuccess", "measurementScope"):
            item.pop(key, None)
        # Preserve the user's page while rotating the identity of this endpoint.
        data["nodes"] = {replacement if key == ident else key: value for key, value in data["nodes"].items()}
        for group in data["sources"].values():
            group["members"] = [replacement if i == ident else i for i in group["members"]]
