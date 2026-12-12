"""Host-side observations for migration previews. Never used to authorize a rule change."""
import hashlib
import json
from datetime import datetime, timezone
from uuid import UUID

from settings import atomic_write
from .kit import _guest


def _target(cfg):
    alias = cfg["interfaceAlias"]
    if not isinstance(alias, str) or not alias.strip() or len(alias) > 160 or any(c in "*?[]" or ord(c) < 32 for c in alias):
        raise ValueError("无效的宿主接口名。")
    addr = _guest(cfg)
    return dict(alias=alias, guest=addr["guest"], gateway=addr["gateway"], port=addr["port"], prefix=addr["prefix"])


def _read_target(data):
    return _target(dict(interfaceAlias=data["alias"], guestIp=data["guest"], listenIp=data["gateway"],
                        listenPort=data["port"], prefixLength=data["prefix"]))


def _guid(value):
    guid = UUID(value)
    if not guid.int:
        raise ValueError("网卡标识无效。")
    return str(guid)


def _snapshot(data):
    target = _read_target(data)
    guid = _guid(data["guid"])
    key = hashlib.sha256(f"{target['alias'].lower()}|{target['guest']}".encode()).hexdigest()[:18]
    expected = {f"VMGate-{key}-{tag}" for tag in ("TCP", "UDP", "Gateway", "Guard")}
    if data["id"] != key:
        raise ValueError("宿主网卡或规则标识不匹配。")
    rules = []
    for rule in data["rules"]:
        if rule["name"] not in expected or rule["owner"] not in ("managed", "absent", "foreign", "unknown"):
            raise ValueError("宿主规则归属记录无效。")
        expected.remove(rule["name"])
        rules.append(dict(name=rule["name"], owner=rule["owner"]))
    if expected:
        raise ValueError("宿主规则记录缺失。")
    return dict(target, id=key, guid=guid, rules=rules)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _change(record, target, interfaces):
    selected = [n for n in interfaces if n.get("alias") == target["alias"] and n.get("ip") == target["gateway"]]
    if len(selected) == 1 and selected[0].get("guid"):
        same_guid = str(selected[0]["guid"]).lower().strip("{}") == record["guid"]
        if same_guid and record["alias"] != target["alias"]:
            return "renamed"
        if not same_guid and record["alias"] == target["alias"]:
            return "recreated"
    if record["alias"] != target["alias"]:
        return "selection"
    if any(record[k] != v for k, v in target.items()):
        return "network"
    return "same" if len(selected) == 1 and selected[0].get("guid") else "unverified"


class DeploymentHistory:
    """Only the controller's serialized operations write. Polls read immutable snapshots."""
    def __init__(self, path):
        self.path = path
        self.warning = ""
        self.data = dict(schema=1, items=[], pending=None)
        try:
            raw = json.loads(path.read_bytes())
            if raw["schema"] != 1 or not isinstance(raw["items"], list):
                raise ValueError()
            rows = []
            for item in raw["items"]:
                if type(item["ok"]) is not bool:
                    raise ValueError()
                rows.append(dict(_snapshot(item), ok=item["ok"], time=datetime.fromisoformat(item["time"]).isoformat()))
            pending = raw["pending"]
            if pending is not None:
                if pending["action"] not in ("harden", "undo-host"):
                    raise ValueError()
                identity = {"guid": _guid(pending["guid"])} if "guid" in pending else {}
                pending = dict(_read_target(pending), action=pending["action"],
                               time=datetime.fromisoformat(pending["time"]).isoformat(), **identity)
            self.data = dict(schema=1, items=rows, pending=pending)
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            self.warning = "无法读取部署记录。已保留原文件，请在锁网后核对 deployments.json。"

    def _save(self, items, pending):
        if self.warning:
            raise ValueError(self.warning)
        data = dict(schema=1, items=items, pending=pending)
        atomic_write(self.path, json.dumps(data, ensure_ascii=False).encode())
        self.data = data

    def begin(self, cfg, action, interfaces=()):
        if action not in ("harden", "undo-host"):
            raise ValueError("无效的维护操作。")
        target = _target(cfg)
        selected = [n for n in interfaces if n.get("alias") == target["alias"] and n.get("ip") == target["gateway"]]
        guid = _guid(selected[0]["guid"]) if len(selected) == 1 and selected[0].get("guid") else None
        pending = self.data["pending"]
        if pending:
            if (any(pending[k] != v for k, v in target.items()) or
                    (pending.get("guid") and pending["guid"] != guid)):
                raise ValueError(f'请先复核 {pending["alias"]} 上的维护操作，原来宾地址为 {pending["guest"]}，'
                                 f'网关为 {pending["gateway"]}:{pending["port"]}。')
        entry = dict(target, action=action, time=_now())
        if guid:
            entry["guid"] = guid
        self._save(self.data["items"], entry)
        return guid

    def observe(self, cfg, result):
        undo = result.get("operation") == "undo-host"
        if undo and result.get("ok") is not True:
            # A partial deletion or a failed readback is not a new trusted baseline.
            return
        if not result.get("deployment"):
            if undo:
                raise ValueError("撤销结果缺少规则读回记录。")
            return
        target = _target(cfg)
        row = _snapshot(result["deployment"])
        if any(row[k] != v for k, v in target.items()):
            raise ValueError("检查结果与当前网关配置不一致。")
        row["ok"] = result.get("ok") is True
        pending = self.data["pending"]
        items = self.data["items"]
        same = pending and all(pending[k] == v for k, v in target.items())
        if same and pending.get("guid") and pending["guid"] != row["guid"]:
            raise ValueError("维护期间网卡标识发生变化，原部署仍待复核。")
        if undo and not (same and pending["action"] == "undo-host"):
            raise ValueError("撤销结果与待复核的维护操作不匹配。")
        owners = {rule["owner"] for rule in row["rules"]}
        if undo and owners != {"absent"}:
            raise ValueError("未确认本来宾的全部专属规则已撤销。")
        # A subsequent audit can confirm an interrupted undo. Absence is expected
        # here even though an ordinary isolation audit would not pass.
        older = [r for r in items if r["guid"] != row["guid"] or any(r[k] != v for k, v in target.items())]
        if same and pending["action"] == "undo-host" and owners == {"absent"}:
            self._save(older, None)
            return
        if same:
            if "unknown" in owners:
                return
            pending = None
        if items and all(items[0][k] == v for k, v in row.items()) and self.data["pending"] == pending:
            return
        # Keep the latest ownership observation per interface and address combination.
        self._save([dict(row, time=_now()), *older], pending)

    def plan(self, cfg, interfaces):
        data = self.data
        try:
            target = _target(cfg)
        except (KeyError, ValueError, TypeError):
            target = None
        return dict(warning=self.warning, pending=data["pending"], items=[
            dict(row, change=_change(row, target, interfaces) if target else "unverified") for row in data["items"]
        ])
