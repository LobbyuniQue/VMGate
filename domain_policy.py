"""Offline CN/HK/MO destination-name policy for proxy authorities, DNS aliases and SNI."""

import hashlib
import ipaddress
import re
from functools import lru_cache
from pathlib import Path


ASSET = Path(__file__).resolve().parent / "data" / "cn-services.txt"
VERSION = "v2fly-20261210040053+cn-hk-mo-1"
SHA256 = "0a44015f4c2ea86c1d780f9389cd68e3233f49cd3e20ad82c8528b40ef2fd572"
BLOCKED_TLDS = {"cn", "hk", "mo"} | {
    name.encode("idna").decode("ascii") for name in ("中国", "中國", "香港", "澳门", "澳門")
}
RESERVED_TLDS = {"arpa", "local", "localhost", "localdomain", "lan", "home", "corp",
                 "internal", "test", "example", "invalid", "onion", "alt"}
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class DomainPolicyError(ValueError):
    """The client must deny this request, including when the policy is unavailable."""


@lru_cache(maxsize=1)
def _read_rules(path, file_identity):
    # The file identity invalidates the cache when a published asset is replaced.
    try:
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != SHA256:
            raise ValueError("unexpected digest")
        suffixes, full, patterns = set(), set(), []
        for line in data.decode("ascii").splitlines():
            if line.startswith("#") or not line:
                continue
            kind, rule = line.split("\t", 1)
            if kind == "suffix":
                suffixes.add(rule)
            elif kind == "full":
                full.add(rule)
            elif kind == "regexp":
                patterns.append(re.compile(rule))
            else:
                raise ValueError("unknown rule type")
        return frozenset(suffixes), frozenset(full), tuple(patterns)
    except (OSError, ValueError, re.error):
        raise DomainPolicyError("地区域名规则读取或完整性校验失败，已阻断出网") from None


def _rules():
    try:
        info = ASSET.stat()
    except OSError:
        raise DomainPolicyError("地区域名规则不可用，已阻断出网") from None
    return _read_rules(ASSET, (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))


def verify_policy():
    """Return verified metadata. Raise DomainPolicyError if the rules cannot be used."""
    rules = _rules()
    return {"ready": True, "ok": True, "version": VERSION, "ruleCount": sum(map(len, rules))}


def hostname(value, region_filter=False):
    if not isinstance(value, str) or not value or len(value) > 255 or "%" in value:
        raise DomainPolicyError("目标主机名无效")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    try:
        name = value.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        raise DomainPolicyError("目标域名无效") from None
    labels = name.split(".")
    if (len(name) > 253 or len(labels) < 2 or not all(LABEL.fullmatch(label) for label in labels)
            or not re.search(r"[a-z]", labels[-1]) or re.fullmatch(r"(?:0x[0-9a-f]+|[0-9]+)", labels[-1])
            or labels[-1] in RESERVED_TLDS):
        raise DomainPolicyError("仅允许有效公网域名")
    if region_filter and labels[-1] in BLOCKED_TLDS:
        raise DomainPolicyError("目标域名属于已封锁地区 CN/HK/MO")
    if region_filter:
        check_domain(name)
    return name


def check_domain(host):
    """Deny blocked names and invalid input. IP literals need separate destination-IP checks."""
    suffixes, full, patterns = _rules()
    if not isinstance(host, str) or not host or len(host) > 255 or "%" in host:
        raise DomainPolicyError("目标主机名无效")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    try:
        name = host.encode("idna").decode("ascii").lower().removesuffix(".")
    except UnicodeError:
        raise DomainPolicyError("目标域名无效") from None
    labels = name.split(".")
    if len(name) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        raise DomainPolicyError("目标域名无效")
    suffix = name
    while suffix:
        if suffix in suffixes:
            raise DomainPolicyError(f"目标域名命中地区封锁规则 {suffix}")
        suffix = suffix.partition(".")[2]
    if name in full or any(pattern.search(name) for pattern in patterns):
        raise DomainPolicyError(f"目标域名命中地区封锁规则 {name}")
