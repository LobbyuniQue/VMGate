"""Bounded imports. Parse data, never load a third party Mihomo configuration."""
from collections import Counter
from copy import deepcopy
import ipaddress
import json
import re
import zlib
from urllib.parse import urlsplit

import core
import node_import

MAX_BYTES = 512 * 1024
MAX_ITEMS = 1000
MAX_POST = 3 * MAX_BYTES + 32768
INVALID = "未识别内容。可粘贴分享链接、Base64、Clash YAML 或 JSON。"
BAD_URL = "请输入有效的 HTTPS 订阅地址，仅支持 443 端口，请勿包含登录信息或片段。"
MIME = {b"text/plain", b"text/yaml", b"text/x-yaml", b"application/octet-stream", b"application/yaml",
        b"application/x-yaml", b"application/json", b"text/json", b"application/clash",
        b"application/x-clash", b"text/vnd.yaml"}
NOTICE = re.compile(
    r"(?:官网|官網|官方(?:网址|網站|网站)|剩[余餘]流量|流量(?:重置|剩余|到期)|(?:套餐|订阅|訂閱)(?:到期|剩余)|"
    r"到期时间|过期时间|更新订阅|重置时间|https?://|(?:traffic left|expires?|expiry|website)\s*[:：])", re.I)


class PublicError(ValueError):
    """A local, credential-free message that is safe to show in the console."""


class DownloadError(core.Denied):
    """Fixed, public download diagnostics. Never include the URL or body."""


def _yaml(text):
    try:
        import yaml
    except ImportError:
        raise PublicError("当前包中没有 YAML 组件，请使用完整包或粘贴分享链接。") from None

    class Loader(yaml.BaseLoader):
        # No implicit tags (even timestamps / on / off are strings), no custom
        # constructors or aliases, even for discarded parts of provider files.
        depth = count = 0

        def compose_node(self, parent, index):
            event = self.peek_event()
            self.count += 1
            self.depth += 1
            if (self.count > 40000 or self.depth > 24 or getattr(event, "tag", None)
                    or getattr(event, "anchor", None)):
                raise ValueError
            try:
                return super().compose_node(parent, index)
            finally:
                self.depth -= 1

        def construct_mapping(self, mapping, deep=False):
            pairs = self.construct_pairs(mapping, deep)
            if any(not isinstance(k, str) or k == "<<" for k, _ in pairs):
                raise ValueError
            return node_import._unique(pairs)

    try:
        return yaml.load(text, Loader=Loader)
    except (yaml.YAMLError, TypeError, ValueError, RecursionError):
        raise PublicError("YAML 格式不安全或过于复杂。请去掉锚点、标签和重复字段，或只保留 proxies 列表。") from None


def _items(text):
    """Return untrusted records and whether the body is a plain list of URIs."""
    lines = [line.strip() for line in text.splitlines()
             if line.strip() and not line.lstrip().startswith(("#", ";"))]
    if text.startswith(("{", "[")):
        try:
            value = json.loads(text, object_pairs_hook=node_import._unique)
        except (ValueError, RecursionError):
            raise PublicError("JSON 格式无效或有重复字段。") from None
    elif lines and re.match(r"(?i)^[a-z][a-z0-9+.-]{0,18}://", lines[0]):
        return lines, True
    else:
        value = _yaml(text)
    if isinstance(value, dict):
        if "proxies" in value and "outbounds" in value:
            raise PublicError("请分别导入 Clash 和 sing-box 节点。")
        value = value.get("proxies", value.get("outbounds", [value] if "type" in value else None))
    if not isinstance(value, list):
        raise PublicError(INVALID)
    return value, False


def _singbox(raw):
    """Translate compatible sing-box endpoint data. Never interpret route/dial/transport overrides."""
    kind = raw.pop("type")
    target = {"shadowsocks": "ss", "socks": "socks5", "http": "http", "vmess": "vmess",
              "vless": "vless", "trojan": "trojan", "tuic": "tuic", "hysteria2": "hysteria2"}[kind]
    node = dict(type=target, name=raw.pop("tag", ""), server=raw.pop("server"), port=raw.pop("server_port"))
    if raw.pop("network", "tcp") not in ("tcp", ""):
        raise ValueError
    if target == "socks5" and str(raw.pop("version", "5")) != "5":
        raise ValueError
    for field in ("username", "password", "uuid", "flow"):
        if field in raw:
            node[field] = raw.pop(field)
    aliases = {"ss": {"method": "cipher"}, "vmess": {"alter_id": "alterId", "security": "cipher"},
               "tuic": {"congestion_control": "congestion-controller", "udp_relay_mode": "udp-relay-mode"}}
    for old, new in aliases.get(target, {}).items():
        if old in raw:
            node[new] = raw.pop(old)
    if target == "hysteria2" and "obfs" in raw:
        obfs = raw.pop("obfs")
        if not isinstance(obfs, dict) or set(obfs) != {"type", "password"}:
            raise ValueError
        node.update(obfs=obfs["type"], **{"obfs-password": obfs["password"]})
    tls = raw.pop("tls", {})
    if not isinstance(tls, dict) or tls.pop("disable_sni", False) is not False:
        raise ValueError
    insecure = tls.pop("insecure", False)
    if insecure is not False:
        if (insecure is not True or target not in ("trojan", "hysteria2")
                or tls.get("enabled") is not True or not tls.get("server_name")):
            raise node_import.InsecureTLS
        # Same untrusted flag as Clash. Only parse(force_verify=True) may
        # convert it, after all transport and TLS options have been checked.
        node["skip-cert-verify"] = True
    if tls or target in ("trojan", "vless", "tuic", "hysteria2"):
        node["tls"] = tls.pop("enabled", target in ("tuic", "hysteria2"))
        if "server_name" in tls:
            node["servername" if target in ("vmess", "vless") else "sni"] = tls.pop("server_name")
        if "alpn" in tls:
            node["alpn"] = tls.pop("alpn")
        if "utls" in tls:
            u = tls.pop("utls")
            if not isinstance(u, dict) or set(u) != {"enabled", "fingerprint"} or u["enabled"] is not True:
                raise ValueError
            node["client-fingerprint"] = u["fingerprint"]
        if "reality" in tls:
            r = tls.pop("reality")
            if not isinstance(r, dict) or set(r) - {"enabled", "public_key", "short_id"} or r["enabled"] is not True:
                raise ValueError
            node["reality-opts"] = {"public-key": r["public_key"], "short-id": r.get("short_id", "")}
    transport = raw.pop("transport", {})
    if not isinstance(transport, dict):
        raise ValueError
    if transport:
        node["network"] = network = transport.pop("type")
        if network == "ws":
            node["ws-opts"] = transport
        elif network == "grpc" and set(transport) == {"service_name"}:
            node["grpc-opts"] = {"grpc-service-name": transport["service_name"]}
        else:
            raise ValueError
    for k in ("udp_over_tcp", "udp_over_stream", "global_padding", "authenticated_length", "zero_rtt_handshake"):
        if raw.pop(k, False) is not False:
            raise ValueError
    if raw.pop("packet_encoding", "") not in ("", "xudp", "packetaddr") or tls or raw:
        raise ValueError
    return node


def _normalise_fields(item):
    if not isinstance(item, dict):
        return item
    # sing-box conversion consumes nested TLS and transport dictionaries.
    node = _singbox(deepcopy(item)) if "server_port" in item else dict(item)
    if node.get("type") == "vmess":
        if "alterId" not in node and "alter-id" in node:
            node["alterId"] = node.pop("alter-id")
    if node.get("type") == "vless" and node.get("flow") == "":
        node.pop("flow")
    # Subscription clients often include these per-node hints. They cannot
    # select an interface, change a route, or enable UDP in VMGate.
    for key in ("tfo", "fast-open", "mptcp", "packet-encoding", "xudp"):
        node.pop(key, None)
    return node


def label(value, fallback=""):
    if (not isinstance(value, str) or not value.strip() or len(value.strip()) > 64
            or not value.isprintable() or "://" in value or re.search(r"[@?\\]|(?:token|password|auth)=", value, re.I)):
        if fallback:
            return fallback
        raise PublicError("请输入 1 至 64 个可见字符作为名称，请勿填写链接或凭据。")
    return value.strip()


def key(node):
    return json.dumps(node, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def check_node(node, countries):
    """Validate every outbound name, even when the actual dial address is pinned."""
    if countries is None:
        raise core.PolicyDenied("地区库未就绪。")
    for hostname in (node.get("sni"), node.get("servername"),
                     node.get("ws-opts", {}).get("headers", {}).get("Host")):
        if hostname:
            core._hostname(hostname, True)
    host = core._hostname(node["server"], True)
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return None
    core._public_ip(host, countries)
    return countries.lookup(addr)


def _proxy_list(text, protocol):
    if protocol not in ("socks5", "http", "https"):
        raise PublicError("请选择代理清单的协议。")
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "://" in line or any(c in line for c in ("?", "#", "/")):
            raise PublicError("代理清单只填地址、端口和可选账号密码。分享链接请使用自动识别。")
        if "@" not in line and line.count(":") >= 3:
            host, port, user, password = line.split(":", 3)
            rows.append(dict(type="http" if protocol == "https" else protocol, server=host,
                             port=port, username=user, password=password, tls=protocol == "https"))
        else:
            rows.append(protocol + "://" + line)
    return rows


def _content(text):
    if not isinstance(text, str) or len(text.encode()) > MAX_BYTES:
        raise PublicError("单次导入最多 512 KiB。")
    text = text.removeprefix("\ufeff").strip()
    encoded = re.fullmatch(r"[A-Za-z0-9+/_=\s-]+", text) is not None
    if encoded:
        try:
            text = node_import._decode("".join(text.split())).removeprefix("\ufeff").strip()
        except ValueError:
            raise PublicError(INVALID) from None
    if not text or "\x00" in text:
        raise PublicError(INVALID)
    return text, encoded


def _notice(name):
    return isinstance(name, str) and NOTICE.search(name[:256]) is not None


def parse(text, countries, *, format="auto", force_verify=False, invalid_reasons=None):
    uri_bundle = False
    if format == "auto":
        decoded, encoded = _content(text)
        items, uri_list = _items(decoded)
        uri_bundle = force_verify is True and encoded and uri_list
    else:
        if not isinstance(text, str) or len(text.encode()) > MAX_BYTES:
            raise PublicError("单次导入最多 512 KiB。")
        items = _proxy_list(text.removeprefix("\ufeff").strip(), format)
    if len(items) > MAX_ITEMS:
        raise PublicError("每次最多导入 1,000 条节点。请拆分后重试。")
    seen, accepted, skipped = set(), [], Counter()
    failures = Counter()
    for item in items:
        try:
            if isinstance(item, dict) and _notice(item.get("name", item.get("tag"))):
                skipped["notice"] += 1
                continue
            if uri_bundle and isinstance(item, str) and re.match(r"(?i)^(?:trojan|hy2|hysteria2)://", item):
                entry = node_import.subscription_uri(item)
            else:
                entry = _normalise_fields(item)
            # Only supported subscription entries with a known certificate name.
            # A source cannot turn this on. The canonical node never contains a
            # skip toggle, and the same strict parser is used at pin/save/start.
            upgraded = (force_verify is True and isinstance(entry, dict)
                        and entry.get("type") in ("trojan", "hysteria2", "hy2")
                        and node_import._tls_bool(entry.get("skip-cert-verify")) is True)
            if upgraded:
                entry["skip-cert-verify"] = False
            node, raw_name = node_import.parse_item(entry, allow_domain=True)
            if upgraded and not node.get("sni"):
                raise node_import.InsecureTLS
            if _notice(raw_name):
                skipped["notice"] += 1
                continue
            country = check_node(node, countries)
            fingerprint = key(node)
            if fingerprint in seen:
                skipped["duplicate"] += 1
                continue
            seen.add(fingerprint)
            fallback = f"{node['type'].upper()} · {len(accepted) + 1:02d}"
            name = label(raw_name, fallback)
            if any(node.get(k) and node[k] in name for k in ("password", "username", "uuid", "obfs-password")):
                name = fallback
            accepted.append(dict(node=node, name=name, country=country))
            if upgraded:
                accepted[-1]["forcedVerify"] = True
        except node_import.InsecureTLS:
            skipped["insecure"] += 1
        except core.PolicyDenied:
            skipped["blocked"] += 1
        except (ValueError, TypeError, AttributeError, KeyError, RecursionError) as exc:
            skipped["invalid"] += 1
            failures[exc.category if isinstance(exc, node_import.InvalidNode) else "other"] += 1
    if invalid_reasons is not None:
        invalid_reasons.update(failures)
    if not accepted:
        hint = " 可勾选「改用强制验签」重试兼容的 Trojan 或 Hysteria2 订阅。" if skipped["insecure"] and not force_verify else ""
        if failures:
            labels = {"endpoint": "地址或端口", "protocol": "协议", "transport": "传输",
                      "tls": "证书或 ALPN", "extension": "额外参数", "other": "节点格式或认证"}
            hint += " 请检查" + labels[failures.most_common(1)[0][0]] + "。"
        raise PublicError(f"没有可导入的节点。地区限制 {skipped['blocked']} 条，跳过证书校验 {skipped['insecure']} 条，"
                          f"公告 {skipped['notice']} 条，格式不支持 {skipped['invalid']} 条。原节点库未变。" + hint)
    return accepted, dict(skipped)


def endpoint(url):
    try:
        if (not isinstance(url, str) or not 0 < len(url) <= 4096 or not url.isascii()
                or not url.isprintable() or any(c in url for c in (" ", "#", "\\"))
                or re.search(r"%(?![a-fA-F0-9]{2})|%0[ad]|%00", url, re.I)):
            raise ValueError
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.hostname or parts.port not in (443, None)
                or parts.netloc.lower() not in (parts.hostname, parts.hostname + ":443")):
            raise ValueError
        host = core._hostname(parts.hostname, True)
        if host != parts.hostname:
            raise ValueError
        return host, (parts.path or "/") + ("?" + parts.query if parts.query else "")
    except (TypeError, ValueError, UnicodeError):
        raise PublicError(BAD_URL) from None


def _decode_body(data, encoding, media):
    if encoding == b"gzip":
        try:
            stream = zlib.decompressobj(16 + zlib.MAX_WBITS)
            data = stream.decompress(data, MAX_BYTES + 1)
            if not stream.eof or stream.unused_data or stream.unconsumed_tail or len(data) > MAX_BYTES:
                raise ValueError
        except (ValueError, zlib.error):
            raise DownloadError("订阅压缩数据不完整、包含多段或超过 512 KiB。") from None
    try:
        text = data.decode("utf-8-sig")
        normalized, _ = _content(text)
    except (UnicodeError, PublicError):
        raise DownloadError("订阅正文无法识别。请检查链接与有效期，或使用本地配置。") from None
    # A few providers mark YAML or base64 as HTML. Accept data, never
    # collect links embedded in a login, error or challenge page.
    if re.search(r"<(?:[!?/]|[A-Za-z][\w:-]*(?:[\s/>]|$))", normalized):
        raise DownloadError("订阅返回网页，已停止。请检查链接与有效期，或使用本地配置。")
    if media == b"text/html" and not (normalized.startswith(("{", "[")) or
            re.search(r"(?m)^[ \t]*(?:proxies|outbounds)[ \t]*:", normalized) or
            re.match(r"(?i)^(?:ss|vmess|vless|trojan|hy2|hysteria2|tuic|socks5?|https?)://", normalized)):
        raise DownloadError("网页中没有可识别的订阅数据。请使用订阅原始链接或文件。")
    return text


async def fetch(session, url):
    """One HTTPS GET on a preflighted strict chain. No OS DNS, redirect, proxy or cookie handling."""
    if not (session.config.regional and session.config.second and session.exit_marker and session.countries):
        raise core.Denied("订阅需要已验证的固定双跳。")
    host, path = endpoint(url)
    addresses = await core._resolve(session, host)
    if not addresses:
        raise core.Denied("订阅地址解析失败。")
    addr = [core._public_ip(ip, session.countries) for ip in addresses][0]
    reader, writer = await core._tunnel(session, addr, 443)
    try:
        tls = core.InnerTLS(reader, writer, host)
        await tls.request((f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: clash.meta\r\n"
                           "Accept: */*\r\nAccept-Encoding: gzip, identity\r\nConnection: close\r\n\r\n").encode("ascii"))
        head, headers = core._parse_headers(await tls.until(b"\r\n\r\n", core.HEADER_LIMIT))
        media = headers.get(b"content-type", [b""])[0].split(b";")[0].strip().lower()
        if not re.fullmatch(rb"HTTP/1\.[01] 200(?: .*)?", head):
            status = head.split(b" ")[1:2]
            if status in ([b"401"], [b"403"]):
                raise DownloadError("订阅服务拒绝访问，请检查链接与有效期。")
            if status == [b"429"]:
                raise DownloadError("订阅服务限流，请稍后手动重试。")
            raise DownloadError("订阅响应异常，未跟随跳转或改用直连。")
        encodings = [v.lower() for v in headers.get(b"content-encoding", [b"identity"])]
        if (len(headers.get(b"content-type", [])) != 1 or
                (media not in MIME and media != b"text/html") or
                encodings not in ([b"identity"], [b"gzip"]) or
                ((media == b"text/html" or encodings == [b"gzip"]) and
                 b"content-length" not in headers and b"transfer-encoding" not in headers)):
            raise DownloadError("订阅格式、压缩方式或长度信息不受支持。")
        data = await tls.body(headers, media, MAX_BYTES)
        return _decode_body(data, encodings[0], media)
    finally:
        session.drop(writer)
