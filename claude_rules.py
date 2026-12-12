"""Closed catalog of destination-specific TLS exceptions for the explicit proxy."""
from dataclasses import dataclass
import re


@dataclass(frozen=True)
class Rule:
    id: str
    purpose: str
    ip_policy: str
    match: str = "exact"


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


def match_host(host, enabled):
    """Match the canonical CONNECT hostname, never the rotating rule's synthetic ID."""
    identifier = _ROTATING_ID if _ROTATING.fullmatch(host) else host
    if identifier not in enabled or host == _ROTATING_ID:
        return None
    return _BY_ID.get(identifier)
