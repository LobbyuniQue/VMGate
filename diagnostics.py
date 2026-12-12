"""Bounded per-profile measurements without credentials, URLs or IP addresses."""
from collections import deque
from datetime import datetime, timezone, timedelta
import math

STAGES = ("firstHop", "secondHop", "exit", "dns", "targetTls", "total")
CHECK_TTL = 600
REGION_HOSTS = {"cn":"www.baidu.com", "hk":"www.gov.hk", "mo":"www.gov.mo"}


def evaluate(report, challenge, online, regional, started, denied):
    if (not isinstance(report, dict) or type(report.get("schema")) is not int
            or report["schema"] != 1 or not challenge or report.get("challenge") != challenge):
        raise ValueError("请导入本轮体检生成的报告。")
    try:
        checked = datetime.fromisoformat(report["checkedAt"])
        if checked.tzinfo is None:
            raise ValueError()
        checked = checked.astimezone(timezone.utc)
    except (TypeError, ValueError, KeyError, OverflowError):
        raise ValueError("来宾检查时间无效，请重新检查。") from None
    now = datetime.now(timezone.utc)
    tolerance = timedelta(minutes=5)
    skew = checked < started - tolerance or checked > now + tolerance
    checks = {}
    for key in ("adapter","boundary","dns","proxy"):
        value = report.get(key)
        if value is not None and type(value) is not bool:
            raise ValueError("体检项目格式无效。")
        checks[key] = value
    policy_ok = all(checks.values())
    for key in ("gateway", *REGION_HOSTS):
        raw = report.get(key)
        if raw is None:
            checks[key] = None
            continue
        if isinstance(raw, dict) and "tcp" in raw:
            if (key != "gateway" or online or set(raw) != {"tcp"}
                    or raw["tcp"] not in ("connected", "refused", "timeout")):
                raise ValueError("来宾锁网测试结果无效。")
            checks[key] = raw["tcp"] in ("refused", "timeout")
            continue
        if (not isinstance(raw, dict) or any(type(raw.get(field)) is not int
                or not 0 <= raw[field] <= 999 for field in ("connect","https","code"))):
            raise ValueError("来宾连接测试结果无效。")
        code = raw["connect"], raw["https"], raw["code"]
        if key == "gateway":
            checks[key] = code == (200, 200, 0) if online else code in ((0,0,7), (0,0,28))
        elif online and regional:
            # A generic 403 (e.g. a DNS failure) is not evidence of a regional rejection.
            checks[key] = code == (403, 0, 56) and key in denied
        else:
            checks[key] = None
    region_ok = not (online and regional) or all(checks[k] for k in REGION_HOSTS)
    return dict(checks=checks, online=online, policy=policy_ok, regional=regional,
                passed=policy_ok and region_ok and checks["gateway"] is True,
                clockSkew=skew, checkedAt=checked.isoformat(), importedAt=now.isoformat())


class Measurements:
    def __init__(self, clock):
        self.clock = clock
        self.rows = deque(maxlen=240)

    def record(self, success, result):
        ms = result.get("timingsMs") or {}
        row = {"ok":bool(success), "time":datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "ms":{k:ms[k] for k in STAGES if type(ms.get(k)) is int and 0 <= ms[k] <= 3600000}}
        if result.get("failedStage") in STAGES[:-1]:
            row["stage"] = result["failedStage"]
        self.rows.append((self.clock(), row))

    def snapshot(self):
        since = self.clock() - 3600
        rows = [r for t,r in self.rows if t >= since]
        durations = sorted(r["ms"]["total"] for r in rows if "total" in r["ms"] and r["ok"])
        return {"count":len(rows), "passed":sum(r["ok"] for r in rows),
                "p95":durations[math.ceil(len(durations)*.95)-1] if durations else None,
                "samples":rows[-60:]}
