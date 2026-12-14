"""Local, independent gateway profiles. The original data folder stays in place."""
from copy import deepcopy
import ipaddress
import json
from pathlib import Path
import re
import secrets
import settings

DEFAULT = "default"


def valid_name(value):
    value = settings.string(value, "档案名", 48).strip()
    if not value:
        raise ValueError("请填写档案名称。")
    return value


class Profiles:
    def __init__(self, root):
        self.root = Path(root)
        self.path = self.root / "profiles.json"
        self.error = ""
        self.current, self.names = DEFAULT, {DEFAULT: "原有配置"}
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text("utf-8"))
            names = data["profiles"]
            if (type(data["schema"]) is not int or data["schema"] != 1 or not isinstance(names, dict) or DEFAULT not in names
                    or data["current"] not in names or len(names) > 32):
                raise ValueError()
            for key, name in names.items():
                if not re.fullmatch("default|[0-9a-f]{24}", key) or valid_name(name) != name:
                    raise ValueError()
            if len(set(name.casefold() for name in names.values())) != len(names):
                raise ValueError()
            self.names, self.current = names, data["current"]
        except (OSError, ValueError, TypeError, KeyError):
            self.error = "档案索引损坏，已锁定。请从本机备份恢复 profiles.json。"

    def location(self, key):
        if key not in self.names:
            raise ValueError("档案不存在。")
        return self.root if key == DEFAULT else self.root / "profiles" / key

    def info(self):
        return {"current":self.current, "error":self.error,
                "items":[dict(id=k, name=v) for k, v in self.names.items()]}

    def _store(self, names, active):
        if self.error:
            raise ValueError(self.error)
        data = dict(schema=1, current=active, profiles=names)
        settings.atomic_write(self.path, json.dumps(data, ensure_ascii=False).encode())
        self.current, self.names = active, names

    def _unique(self, cfg, exclude=None):
        for key in self.names:
            if key == exclude:
                continue
            path = self.location(key) / "config.json"
            if not path.is_file():
                raise ValueError("其他档案缺少配置，请先恢复后重试。")
            other, _ = settings.load(path, require_existing=True)
            if cfg["guestIp"] == other["guestIp"]:
                raise ValueError("该固定地址已分配给其他档案，请为每台来宾使用独立地址。")

    def ensure_available(self, cfg):
        self._unique(cfg, self.current)

    def create(self, source, pairing, name, guest):
        name = valid_name(name)
        if len(self.names) >= 32 or any(v.casefold() == name.casefold() for v in self.names.values()):
            raise ValueError("档案名称已使用或已达 32 个档案上限。")
        # New VMs inherit the network layout, never another VM's proxy, secrets or exceptions.
        base = deepcopy(settings.DEFAULT)
        for key in ("interfaceAlias", "listenIp", "listenPort", "prefixLength"):
            base[key] = source[key]
        try:
            base["guestIp"] = str(ipaddress.IPv4Address(guest)) if isinstance(guest, str) else ""
            cfg = settings.validate(base)
        except ValueError:
            raise ValueError("请输入同一隔离子网中的可用来宾 IPv4 地址。") from None
        if cfg["guestIp"] == source["guestIp"]:
            raise ValueError("请为新档案选择另一个固定地址。")
        self.ensure_available(cfg)
        current = self.location(self.current) / "config.json"
        if not current.exists():
            settings.save(current, source, pairing)
        key = secrets.token_hex(12)
        path = self.root / "profiles" / key
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
        settings.save(path / "config.json", cfg, secrets.token_urlsafe(24))
        self._store({**self.names, key:name}, self.current)

    def select(self, key, *, with_history=False):
        if not isinstance(key, str) or key not in self.names:
            raise ValueError("所选档案不存在。")
        directory = self.location(key)
        path = directory / "config.json"
        if not path.is_file():
            raise ValueError("档案配置丢失，请先恢复原文件。")
        loaded = settings.load(path, with_history=with_history, require_existing=True)
        self._unique(loaded[0], key)
        if key != self.current:
            self._store(self.names, key)
        return directory, *loaded
