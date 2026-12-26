"""Side-effect-free reviews and bounded rule-only snapshots for the active guest."""
from datetime import datetime, timezone
import hmac
import json
import re
import secrets

import claude_rules
from claude_rules import catalog, normalize_custom, normalize_ids, permanent

HISTORY_LIMIT = 10
NETWORK_FIELDS = {"interfaceAlias": "隔离网卡", "listenIp": "监听地址", "listenPort": "监听端口",
                  "prefixLength": "子网前缀", "guestIp": "来宾地址"}


def rule_set(config):
    return dict(allowedRuleIds=normalize_ids(config),
                customRules=permanent(normalize_custom(config.get("customRules", []))))


def load_history(items):
    """Reject the entire optional history on any malformed record. Never apply it on load."""
    if not isinstance(items, list) or len(items) > HISTORY_LIMIT:
        return [], True
    clean = []
    try:
        for item in items:
            if not isinstance(item, dict) or set(item) != {"replacedAt", "allowedRuleIds", "customRules"}:
                return [], True
            stamp = item["replacedAt"]
            if not isinstance(stamp, str) or len(stamp) > 36 or datetime.fromisoformat(stamp).tzinfo is None:
                return [], True
            parsed = dict(replacedAt=stamp, **rule_set(item))
            if parsed != item:
                return [], True
            clean.append(parsed)
    except (ValueError, TypeError, KeyError, OverflowError):
        return [], True
    return clean, False


def custom_map(cfg):
    return {item["domain"]: item["enabled"] for item in cfg.get("customRules", [])}


def rules_changed(old, new):
    return (normalize_ids(old) != normalize_ids(new) or custom_map(old) != custom_map(new))


def remember(history, old, new):
    if not rules_changed(rule_set(old), rule_set(new)):
        return history
    item = dict(replacedAt=datetime.now(timezone.utc).isoformat(timespec="seconds"), **rule_set(old))
    return [item, *history[:HISTORY_LIMIT - 1]]


def rebind(old, new):
    return any(old[key] != new[key] for key in NETWORK_FIELDS)


def _flag(value):
    return "未添加" if value is None else "启用" if value else "停用"


def _rule_label(item, now):
    if not item or "expiresAt" not in item:
        return _flag(item and item["enabled"])
    end = item["expiresAt"]
    stamp = datetime.fromtimestamp(end).astimezone().strftime("%m-%d %H:%M:%S")
    if end <= now:
        return "已到期 · " + stamp
    return ("临时启用" if item["enabled"] else "临时停用") + " · 至 " + stamp


def rule_diff(old, new):
    before, after = set(normalize_ids(old)), set(normalize_ids(new))
    for item in catalog():
        key = item["id"]
        if (key in before) != (key in after):
            yield dict(kind="builtin", label=item["domain"], before=_flag(key in before), after=_flag(key in after))
    a, b = ({item["domain"]: item for item in cfg.get("customRules", [])} for cfg in (old, new))
    now = claude_rules.grant_now()
    for host in sorted(a.keys() | b.keys()):
        if a.get(host) != b.get(host):
            after = _rule_label(b.get(host), now)
            if a.get(host, {}).get("expiresAt") and host in b and "expiresAt" not in b[host]:
                after = "长期" + after
            yield dict(kind="custom", label=host, before=_rule_label(a.get(host), now), after=after)


def _endpoint(hop):
    if not hop:
        return "未使用"
    if hop["port"] is None:
        return "未配置"
    host = hop["host"]
    if ":" in host:
        host = "[" + host + "]"
    protocol = "HTTP 账号登录" if hop["scheme"] == "http-basic" else hop["scheme"].upper()
    if hop["scheme"] == "mihomo":
        protocol = "Mihomo / " + hop["node"]["type"].upper()
    return f'{protocol} · {host}:{hop["port"]}'


def _credentials(hop):
    if hop and hop["scheme"] == "mihomo":
        return "内核节点"
    if not hop or not hop.get("username"):
        return "未设置"
    return "已设账号和口令" if hop.get("password") else "仅有账号"


def describe(target, old, new, submitted):
    """Return display fields only. Do not compare supplied secrets with stored secrets."""
    rows = []
    for key, title in NETWORK_FIELDS.items():
        if old[key] != new[key]:
            rows.append(dict(kind="network", label=title, before=str(old[key]), after=str(new[key])))
    if old["blockRegions"] != new["blockRegions"]:
        rows.append(dict(kind="region", label="地区封锁", before=_flag(old["blockRegions"]), after=_flag(new["blockRegions"])))
    if target == "save":
        for key, title in (("upstream", "第一跳"), ("secondHop", "第二跳")):
            before, after = old.get(key), new.get(key)
            if _endpoint(before) != _endpoint(after):
                rows.append(dict(kind="proxy", label=title, before=_endpoint(before), after=_endpoint(after)))
            supplied = submitted.get(key) or {}
            updating = bool(supplied.get("node") or supplied.get("nodeId") or supplied.get("password") or supplied.get("username") and
                            (key == "secondHop" or supplied["username"] != (before or {}).get("username")))
            if updating or _credentials(before) != _credentials(after):
                value = _credentials(after)
                if updating:
                    value += "（重新写入）"
                rows.append(dict(kind="auth", label=title + "凭据", before=_credentials(before), after=value))
    rows.extend(rule_diff(old, new))
    now = claude_rules.grant_now()
    active = [item for item in new.get("customRules", [])
              if item["enabled"] and ("expiresAt" not in item or item["expiresAt"] > now)]
    return dict(target=target, rows=rows, rebind=rebind(old, new), blockRegions=new["blockRegions"],
                adjustedPrefix=new["prefixLength"] if target == "save" and submitted.get("prefixLength") != new["prefixLength"] else None,
                temporaryRules=sum("expiresAt" in row for row in active),
                activeRules=len(normalize_ids(new)) + len(active))


def _seal(key, nonce, action, revision, payload, cfg):
    # The random nonce prevents comparing independent previews to infer saved credentials.
    body = json.dumps([nonce, action, revision, payload, cfg], sort_keys=True, separators=(",", ":")).encode("ascii")
    return nonce + hmac.digest(key, body, "sha256").hex()


def issue(key, action, revision, payload, cfg):
    return _seal(key, secrets.token_hex(12), action, revision, payload, cfg)


def matches(proof, key, action, revision, payload, cfg):
    return (isinstance(proof, str) and re.fullmatch("[0-9a-f]{88}", proof) is not None and
            hmac.compare_digest(proof, _seal(key, proof[:24], action, revision, payload, cfg)))
