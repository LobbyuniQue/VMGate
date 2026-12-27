"""Translate one share link or a Clash node to an explicit, allowlisted outbound.

Only the subscription importer can stage an unresolved hostname. Profile reads,
saves and launches always require a literal IP. No user-supplied routes or names.
"""
import base64
import binascii
import ipaddress
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit
import uuid

MAX_TEXT = 4096
CIPHERS = ("aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
           "xchacha20-ietf-poly1305")
KEY_SIZES = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
             "2022-blake3-chacha20-poly1305": 32}
INVALID = "节点不受支持或参数不安全。请检查协议、凭据、端口和证书校验。域名节点请从节点库导入。"
DNS_NAME = re.compile(r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[A-Za-z]{2,63}")
FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized"}


class InsecureTLS(ValueError):
    """The source explicitly requested that the client skip authentication."""


class InvalidNode(ValueError):
    """Stable import category, never the supplied key, value or endpoint."""
    def __init__(self, category):
        super().__init__(INVALID)
        self.category = category


def _tls_bool(value):
    if isinstance(value, str) and value.lower() in ("false", "true"):
        return value.lower() == "true"
    return value


def _alpn(value):
    if isinstance(value, str) and value.isprintable():
        value = [item.strip(" ") for item in value.split(",")]
    if (not isinstance(value, list) or not 1 <= len(value) <= 4 or
            any(item not in ("h2", "http/1.1", "h3") for item in value)
            or len(set(value)) != len(value)):
        raise InvalidNode("tls")
    return value.copy()


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError
        obj[key] = value
    return obj


def _decode(data):
    if re.search(r"[-_]", data) and re.search(r"[+/]", data):
        raise ValueError
    standard = data.replace("-", "+").replace("_", "/")
    return base64.b64decode(standard + "=" * (-len(data) % 4), validate=True).decode()


def _number(value, minimum=1, maximum=65535):
    if isinstance(value, str) and re.fullmatch("[0-9]{1,5}", value):
        value = int(value)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError
    return value


def _secret(value, limit=255):
    if not isinstance(value, str) or not 0 < len(value.encode()) <= limit or not value.isprintable():
        raise ValueError
    return value


def _dns(value):
    if not isinstance(value, str) or not DNS_NAME.fullmatch(value):
        raise ValueError
    return value.lower()


def _transport(node, query):
    network = query.pop("type", "tcp") or "tcp"
    if network == "ws":
        opts = {}
        if "path" in query:
            opts["path"] = query.pop("path")
        if "host" in query:
            opts["headers"] = {"Host": query.pop("host")}
        if not opts:
            raise ValueError
        node.update(network="ws", **{"ws-opts": opts})
    elif network == "grpc":
        if query.pop("mode", "gun") not in ("gun", ""):
            raise ValueError
        node.update(network="grpc", **{"grpc-opts": {"grpc-service-name": query.pop("serviceName")}})
    elif network not in ("tcp", "raw") or query.pop("headerType", "none") != "none":
        raise ValueError
    if "fp" in query:
        node["client-fingerprint"] = query.pop("fp")
    if "alpn" in query:
        node["alpn"] = _alpn(query.pop("alpn"))


def _vmess(encoded):
    obj = json.loads(_decode(encoded), object_pairs_hook=_unique)
    if (not isinstance(obj, dict) or set(obj) - {"v", "ps", "add", "port", "id", "aid", "scy",
        "net", "type", "host", "path", "tls", "sni", "alpn", "fp", "security", "allowInsecure"}
            or str(obj.get("v", 2)) != "2" or obj.get("type") not in (None, "", "none", "gun")
            or obj.get("allowInsecure", "0") not in ("0", "false", False)
            or obj.get("tls", "") not in ("", "none", "tls")):
        raise ValueError
    node = dict(type="vmess", server=obj["add"], port=_number(obj["port"]), uuid=obj["id"],
                alterId=_number(obj.get("aid") or "0", 0, 0), cipher=obj.get("scy") or obj.get("security") or "auto",
                tls=obj.get("tls") == "tls")
    if obj.get("sni") or (node["tls"] and obj.get("host")):
        node["servername"] = obj.get("sni") or obj["host"]
    query = {k: obj[k] for k in ("host", "path", "fp", "alpn") if obj.get(k)}
    query["type"] = obj.get("net") or "tcp"
    if query["type"] == "grpc":
        query["serviceName"] = query.pop("path").lstrip("/")
    elif query["type"] in ("tcp", "raw") and query.get("path") == "/":
        query.pop("path")
    _transport(node, query)
    if query:
        raise ValueError
    return node, obj.get("ps", "")


def _uri(text):
    if len(text) > MAX_TEXT or not text.isprintable() or re.search(r"%(?![0-9a-fA-F]{2})", text):
        raise ValueError
    uri = urlsplit(text)
    label = unquote(uri.fragment, errors="strict")
    if uri.scheme == "vmess":
        node, name = _vmess(text.split("://", 1)[1].partition("#")[0])
        return node, label or name
    kind = {"socks": "socks5", "hy2": "hysteria2", "https": "http"}.get(uri.scheme, uri.scheme)
    if kind == "ss" and "@" not in uri.netloc:
        if uri.query:
            raise ValueError
        user, address = _decode(text[5:].partition("#")[0]).rsplit("@", 1)
        uri = urlsplit("ss://" + address)
        if uri.query or uri.fragment or "@" in address:
            raise ValueError
    else:
        if uri.netloc.count("@") > 1:
            raise ValueError
        user = unquote(uri.netloc.rpartition("@")[0], errors="strict")
        if "@" in uri.netloc and not user:
            raise ValueError
    if uri.path not in ("", "/"):
        raise ValueError
    query = _unique(parse_qsl(uri.query, keep_blank_values=True, strict_parsing=True,
                              errors="strict", max_num_fields=20))
    node = dict(type=kind, server=uri.hostname, port=uri.port)
    if kind == "ss":
        cipher, secret = (user if ":" in user else _decode(user)).split(":", 1)
        node.update(cipher=cipher, password=secret)
    elif kind in ("socks5", "http"):
        if user:
            if kind == "socks5" and ":" not in user:
                user = _decode(user)
                node["username"], node["password"] = user.split(":", 1)
            else:
                account, password = uri.netloc.rpartition("@")[0].split(":", 1)
                node.update(username=unquote(account, errors="strict"), password=unquote(password, errors="strict"))
        tls = query.pop("tls", "1" if uri.scheme == "https" else "0")
        if tls not in ("0", "1", "true", "false") or uri.scheme == "https" and tls in ("0", "false"):
            raise ValueError
        if tls in ("1", "true"):
            node["tls"] = True
            if "sni" in query:
                node["sni"] = query.pop("sni")
    elif kind in ("trojan", "vless", "hysteria2", "tuic"):
        flags = [query.pop(k).lower() for k in ("allowInsecure", "insecure", "skip-cert-verify") if k in query]
        if len(flags) > 1:
            raise InvalidNode("tls")
        if flags and flags[0] not in ("0", "false"):
            if flags[0] not in ("1", "true") or kind not in ("trojan", "hysteria2"):
                raise InsecureTLS(INVALID)
            # Remains forbidden by _normalise. Only explicit subscription
            # conversion can replace this flag before normalisation.
            node["skip-cert-verify"] = True
        if kind == "trojan" and "peer" in query:
            peer = _dns(query.pop("peer"))
            if "sni" in query and _dns(query["sni"]) != peer:
                raise InvalidNode("tls")
            query["sni"] = peer
        if "sni" in query:
            node["servername" if kind == "vless" else "sni"] = query.pop("sni")
        if kind in ("trojan", "vless"):
            security = query.pop("security", "tls" if kind == "trojan" else "")
            if kind == "vless":
                if (security not in ("tls", "reality") or query.pop("encryption", "none") != "none"):
                    raise ValueError
                node.update(uuid=user, tls=True)
                if query.get("flow"):
                    node["flow"] = query["flow"]
                query.pop("flow", None)
                if security == "reality":
                    node["reality-opts"] = {"public-key": query.pop("pbk"), "short-id": query.pop("sid", "")}
                    if query.pop("spx", "/") != "/":
                        raise ValueError
            elif security != "tls":
                raise ValueError
            else:
                node["password"] = user
            _transport(node, query)
        else:
            if "alpn" in query:
                node["alpn"] = _alpn(query.pop("alpn"))
            if kind == "tuic":
                node["uuid"], node["password"] = user.split(":", 1)
                if "congestion_control" in query:
                    node["congestion-controller"] = query.pop("congestion_control")
                if "udp_relay_mode" in query:
                    node["udp-relay-mode"] = query.pop("udp_relay_mode")
            else:
                node["password"] = user
                if "obfs" in query:
                    node["obfs"] = query.pop("obfs")
                    node["obfs-password"] = query.pop("obfs-password")
    else:
        raise ValueError
    if query:
        raise ValueError
    return node, label


def subscription_uri(text):
    """Decode one opt-in bundle entry. The returned mapping is still untrusted."""
    node, name = _uri(text)
    node["name"] = name
    return node


def _transport_fields(node, out):
    net = node.pop("network", "tcp")
    if net == "ws":
        opts = node.pop("ws-opts")
        if not isinstance(opts, dict) or not opts or set(opts) - {"path", "headers"}:
            raise ValueError
        path = _secret(opts.get("path", "/"), 1024)
        if not path.startswith("/") or path.startswith("//") or " " in path or "#" in path:
            raise ValueError
        clean = {"path": path}
        if "headers" in opts:
            headers = opts["headers"]
            if not isinstance(headers, dict) or list(headers) not in (["Host"], ["host"]):
                raise ValueError
            clean["headers"] = {"Host": _dns(next(iter(headers.values())))}
        out.update(network=net, **{"ws-opts": clean})
    elif net == "grpc":
        opts = node.pop("grpc-opts")
        if not isinstance(opts, dict) or set(opts) != {"grpc-service-name"}:
            raise ValueError
        service = _secret(opts["grpc-service-name"])
        if not re.fullmatch(r"[\w./-]+", service, re.ASCII):
            raise ValueError
        out.update(network=net, **{"grpc-opts": {"grpc-service-name": service}})
    elif net not in ("tcp", "raw"):
        raise ValueError


def _normalise(node, allow_domain):
    if not isinstance(node, dict):
        raise ValueError
    node = dict(node)
    kind, server = node.pop("type", None), node.pop("server", None)
    if kind == "hy2":
        kind = "hysteria2"
    if kind not in ("ss", "trojan", "vless", "vmess", "hysteria2", "tuic", "socks5", "http"):
        raise InvalidNode("protocol")
    try:
        port = _number(node.pop("port", None))
    except ValueError:
        raise InvalidNode("endpoint") from None
    try:
        addr = ipaddress.IPv4Address(server)
    except ValueError:
        if not allow_domain or not isinstance(server, str) or not DNS_NAME.fullmatch(server):
            raise InvalidNode("endpoint") from None
        server = _dns(server)
    else:
        if (str(addr) != server or not addr.is_global or addr.is_multicast or addr.is_reserved
                or server.startswith("192.0.0.")):
            raise InvalidNode("endpoint")
    out = dict(type=kind, server=server, port=port)
    node.pop("name", None)
    node.pop("udp", None)
    if kind == "ss":
        cipher = node.pop("cipher")
        password = _secret(node.pop("password"))
        if cipher in KEY_SIZES:
            if not all(len(base64.b64decode(k, validate=True)) == KEY_SIZES[cipher] for k in password.split(":")):
                raise ValueError
        elif cipher not in CIPHERS:
            raise ValueError
        out.update(cipher=cipher, password=password)
    else:
        if _tls_bool(node.pop("skip-cert-verify", False)) is not False:
            raise InsecureTLS(INVALID)
        tls = _tls_bool(node.pop("tls", kind in ("trojan", "tuic", "hysteria2")))
        if type(tls) is not bool or (kind in ("trojan", "vless", "tuic", "hysteria2") and not tls):
            raise InvalidNode("tls")
        if tls:
            if kind in ("vless", "vmess", "http", "socks5"):
                out["tls"] = True
            sni = "servername" if kind in ("vmess", "vless") else "sni"
            aliases = ("sni", "servername") + (("name-cert-verify",) if kind == "socks5" else ())
            present = [key for key in aliases if key in node]
            if len(present) > 1:
                raise InvalidNode("tls")
            name = node.pop(present[0]) if present else ""
            if not isinstance(name, str) or (name and not DNS_NAME.fullmatch(name)):
                raise InvalidNode("tls")
            # Preserve the authenticated name even after a domain is pinned to an IP.
            name = name or (server if DNS_NAME.fullmatch(server) else "")
            if name:
                out[sni] = name.lower()
            if "alpn" in node and kind not in ("http", "socks5"):
                out["alpn"] = _alpn(node.pop("alpn"))
            if "client-fingerprint" in node and kind in ("vless", "trojan", "vmess"):
                fp = node.pop("client-fingerprint")
                if fp not in FINGERPRINTS:
                    raise ValueError
                out["client-fingerprint"] = fp
        if kind in ("vless", "tuic", "vmess"):
            out["uuid"] = str(uuid.UUID(node.pop("uuid")))
        if kind in ("trojan", "tuic", "hysteria2"):
            out["password"] = _secret(node.pop("password"))
        if kind in ("vless", "trojan", "vmess"):
            try:
                _transport_fields(node, out)
            except (ValueError, KeyError, TypeError, AttributeError):
                raise InvalidNode("transport") from None
        if kind == "vless":
            if node.pop("encryption", "") not in ("", "none"):
                raise ValueError
            if "flow" in node:
                if node.pop("flow") != "xtls-rprx-vision" or "network" in out:
                    raise ValueError
                out["flow"] = "xtls-rprx-vision"
            if "reality-opts" in node:
                opt = node.pop("reality-opts")
                if (not isinstance(opt, dict) or set(opt) - {"short-id", "public-key"} or "servername" not in out
                        or not re.fullmatch(r"[\w-]{43}", opt["public-key"], re.ASCII)
                        or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", opt.get("short-id", ""))):
                    raise ValueError
                out["reality-opts"] = {"public-key": opt["public-key"], "short-id": opt.get("short-id", "")}
                out.setdefault("client-fingerprint", "chrome")
        if kind == "vmess":
            out["alterId"] = _number(node.pop("alterId", 0), 0, 0)
            cipher = node.pop("cipher", "auto")
            if cipher not in ("auto", "aes-128-gcm", "chacha20-poly1305"):
                raise ValueError
            out["cipher"] = cipher
        if kind in ("http", "socks5") and ("username" in node or "password" in node):
            out.update(username=_secret(node.pop("username")), password=_secret(node.pop("password")))
            if ":" in out["username"]:
                raise ValueError
        if kind == "hysteria2" and "obfs" in node:
            if node.pop("obfs") != "salamander":
                raise ValueError
            out.update(obfs="salamander", **{"obfs-password": _secret(node.pop("obfs-password"))})
        if kind == "tuic":
            for key, options in (("congestion-controller", ("cubic", "new_reno", "bbr")),
                                 ("udp-relay-mode", ("native", "quic"))):
                if key in node:
                    if node[key] not in options:
                        raise ValueError
                    out[key] = node.pop(key)
    if node:
        raise InvalidNode("extension")
    return out


def parse_item(value, *, allow_domain=False):
    try:
        name = ""
        if isinstance(value, str):
            if not 0 < len(value) <= MAX_TEXT:
                raise ValueError
            text = value.strip()
            if text.startswith("{"):
                value = json.loads(text, object_pairs_hook=_unique)
            else:
                value, name = _uri(text)
        if isinstance(value, dict):
            name = value.get("name", name)
        return _normalise(value, allow_domain), name
    except (InsecureTLS, InvalidNode):
        raise
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, IndexError, RecursionError, binascii.Error):
        raise ValueError(INVALID) from None


def parse(value):
    return parse_item(value)[0]


def upstream(value, previous=None):
    if value == {"scheme": "mihomo", "keepNode": True} and value["keepNode"] is True:
        if not previous or previous.get("scheme") != "mihomo":
            raise ValueError("没有已保存的内核节点，请重新粘贴。")
        value = previous
    if set(value) - {"scheme", "node", "host", "port", "username", "password"}:
        raise ValueError(INVALID)
    node = parse(value.get("node"))
    if (value.get("host", node["server"]) != node["server"] or value.get("port", node["port"]) != node["port"]
            or value.get("password") or value.get("username")):
        raise ValueError(INVALID)
    return dict(scheme="mihomo", host=node["server"], port=node["port"], username="", password="", node=node)
