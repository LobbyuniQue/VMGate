"""Built-in TLS exceptions and per-profile exact-host exceptions for the explicit proxy."""
from dataclasses import dataclass
import ipaddress
import re
import threading
import time

import domain_policy

MAX_CUSTOM_RULES = 64
TEMPORARY_MINUTES = (15, 60)


class GrantClock:
    """Process-local UNIX time that never grants extra time on a clock rollback."""
    def __init__(self):
        self._lock = threading.Lock()
        self._offset = time.time() - time.monotonic()

    def __call__(self):
        with self._lock:
            tick = time.monotonic()
            # Include forward wall-clock jumps (including suspended time). Never
            # wind back an existing deadline, even across a new listener session.
            self._offset = max(self._offset, time.time() - tick)
            return tick + self._offset


grant_now = GrantClock()


@dataclass(frozen=True)
class Rule:
    id: str
    purpose: str
    ip_policy: str
    match: str = "exact"
    expires_at: int | None = None


_ROTATING = re.compile(r"[0-9a-f]{12}\.w\.hcaptcha\.com")
_ROTATING_ID = "rotating.w.hcaptcha.com"
_RULES = (
    Rule("claude.ai", "Claude 登录和聊天界面", "anthropic"),
    Rule("api.anthropic.com", "Claude API 请求", "anthropic"),
    Rule("assets-proxy.anthropic.com", "Claude 客户端资源", "anthropic"),
    Rule("s-cdn.anthropic.com", "Claude 共享 CDN 静态资源", "regional"),
    Rule("hcaptcha.com", "hCaptcha 验证服务", "regional"),
    Rule("js.hcaptcha.com", "加载 hCaptcha 验证脚本", "regional"),
    Rule("newassets.hcaptcha.com", "加载 hCaptcha 验证资源", "regional"),
    Rule("api.hcaptcha.com", "hCaptcha 验证接口", "regional"),
    Rule("api2.hcaptcha.com", "hCaptcha 验证接口", "regional"),
    Rule(_ROTATING_ID, "hCaptcha 轮换验证主机", "regional", "rotating12"),
)
_BY_ID = {rule.id: rule for rule in _RULES}


def catalog():
    return [
        dict(id=rule.id, domain=rule.id if rule.match == "exact" else "[0-9a-f]{12}.w.hcaptcha.com",
             match=rule.match, purpose=rule.purpose, port=443, ipPolicy=rule.ip_policy)
        for rule in _RULES
    ]


def normalize_ids(config):
    if "allowedRuleIds" not in config:
        legacy = config.get("claudeEch", False)
        if type(legacy) is not bool:
            raise ValueError("Claude ECH 兼容开关必须是布尔值")
        return ["claude.ai", "api.anthropic.com"] if legacy else []
    selected = config["allowedRuleIds"]
    if not isinstance(selected, list):
        raise ValueError("允许的规则必须是规则标识数组")
    if any(not isinstance(item, str) or item not in _BY_ID for item in selected):
        raise ValueError("所选出站规则包含未登记的标识")
    return [rule.id for rule in _RULES if rule.id in selected]


def custom_domain(value):
    """Canonicalize once and keep all built-in policies reserved, even when disabled."""
    if not isinstance(value, str) or not value.isprintable():
        raise ValueError("请输入完整的公网域名。")
    value = value.strip()
    if any(c in value for c in "*:/?#@[]\\%") or any(c.isspace() for c in value):
        raise ValueError("只填写精确域名，不带通配符、协议、路径或端口。")
    name = domain_policy.hostname(value, True)
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        raise ValueError("白名单只接受域名，不能使用 IP 地址。")
    try:
        # Catch invalid xn-- labels and avoid IDNA mappings that silently change
        # the requested host (for example, an invisible character or sharp s).
        decoded = name.encode("ascii").decode("idna")
        if not value.isascii():
            supplied = value.translate(str.maketrans("。．｡", "...")).removesuffix(".")
            if supplied.lower() != decoded.lower():
                raise ValueError("该国际化域名有歧义，请填写浏览器显示的 ASCII 域名。")
    except UnicodeError:
        raise ValueError("域名编码无效。") from None
    if name in _BY_ID or _ROTATING.fullmatch(name):
        raise ValueError("此域名已有内置规则，请在内置列表中调整。")
    return name


def check_custom(payload):
    """A draft receives one fixed host deadline. Preview and save never renew it."""
    if set(payload) - {"domain", "minutes"}:
        raise ValueError("域名校验只接受精确域名和可选时长。")
    result = {"domain": custom_domain(payload.get("domain"))}
    minutes = payload.get("minutes", 0)
    if type(minutes) is not int or minutes not in (0, *TEMPORARY_MINUTES):
        raise ValueError("请选择长期、15 分钟或 1 小时。")
    if minutes:
        now = grant_now()
        if abs(now - time.time()) > 2:
            raise ValueError("宿主时钟已回拨，请核对时间并重启网关后再添加临时规则。")
        result["expiresAt"] = int(now) + minutes * 60
    return result


def permanent(items):
    """Never persist a temporary grant, even as an ordinary disabled rule."""
    return [row for row in items if "expiresAt" not in row]


def normalize_custom(items):
    if not isinstance(items, list) or len(items) > MAX_CUSTOM_RULES:
        raise ValueError(f"自定义白名单必须是列表，最多 {MAX_CUSTOM_RULES} 条。")
    result, seen = [], set()
    for row in items:
        if (not isinstance(row, dict) or set(row) - {"expiresAt"} != {"domain", "enabled"}
                or type(row["enabled"]) is not bool):
            raise ValueError("每条自定义规则需要一个完整域名和启用状态。")
        name = custom_domain(row["domain"])
        if name in seen:
            raise ValueError("此域名已在自定义白名单中，请勿重复添加。")
        seen.add(name)
        clean = {"domain": name, "enabled": row["enabled"]}
        if "expiresAt" in row:
            end = row["expiresAt"]
            if type(end) is not int or not 0 < end <= int(grant_now()) + max(TEMPORARY_MINUTES) * 60:
                raise ValueError("临时白名单的截止时间无效。请移除后重新添加。")
            clean["expiresAt"] = end
        result.append(clean)
    return result


def match_host(host, enabled, custom=frozenset(), deadlines=None):
    """Match the canonical CONNECT hostname, never the rotating rule's synthetic ID."""
    identifier = _ROTATING_ID if _ROTATING.fullmatch(host) else host
    if identifier in _BY_ID:
        return _BY_ID[identifier] if identifier in enabled and host != _ROTATING_ID else None
    if host in custom:
        end = deadlines.get(host) if deadlines else None
        if end is not None and grant_now() >= end:
            return None
        return Rule(host, "自定义白名单", "regional", expires_at=end)
    return None
