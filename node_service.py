"""User-triggered catalog operations. No background updates, listener or automatic failover."""
import asyncio
import contextlib
import ipaddress
import secrets
import threading
import time
from pathlib import Path

import core
import domain_policy
import geodb
import mihomo
import node_library
import settings
import subscriptions
from subscriptions import PublicError

OFFLINE = "请先锁定网关再使用网络操作。不会中断正在使用的出口。"
NO_ROUTE = "请先配置固定第二跳，并选用可用的入口节点或已保存的严格双跳。也可先从文件或文本导入。"
CANCELLED = "操作已停止或链路已变更。请刷新节点库后重试。"
STAGES = {"firstHop": "第一跳连接失败", "secondHop": "固定第二跳失败", "exit": "出口核验失败",
          "dns": "受保护的 DNS 查询失败", "targetTls": "HTTPS 验证失败"}


def probe_reason(exc):
    if exc.failure_code == "auth" and exc.failed_stage in ("firstHop", "secondHop"):
        return "第二跳拒绝认证" if exc.failed_stage == "secondHop" else "第一跳拒绝认证"
    if exc.failed_stage == "secondHop":
        reason = {"relayGreeting": "中继握手无应答", "relayProtocol": "中继协议不符",
                  "relayAuthReply": "认证应答中断", "relayConnect": "中继连接中断",
                  "relayTarget": "中继未连通目标"}.get(exc.failure_code)
        if reason:
            return reason
    return STAGES.get(exc.failed_stage, "双跳验证失败")


class NodeService:
    def __init__(self, root=None, db_path=None):
        self.library = node_library.Library(root)
        self.db_path = db_path or geodb.path_for(Path(__file__).resolve().parent)
        self._cache = self._pending = self._active = None
        self._generation = secrets.token_hex(16)
        self._mutex = threading.Lock()
        self._operation = threading.Lock()

    def _countries(self):
        domain_policy.verify_policy()
        path = self.db_path
        stat = path.stat()
        stamp = (stat.st_ino, stat.st_mtime_ns, stat.st_size)
        if not self._cache or self._cache[0] != stamp:
            if not geodb.verified(path):
                raise PublicError("地区库验证失败，无法导入或联网。")
            self._cache = (stamp, core.Countries(path))
        return self._cache[1]

    def cancel(self):
        # Also revoke queued clicks, including the next row of a UI speed test.
        with self._mutex:
            self._generation = secrets.token_hex(16)
            self._pending = None
            active = self._active
        if active:
            with contextlib.suppress(RuntimeError):
                active.get_loop().call_soon_threadsafe(active.cancel)

    def _check(self, token):
        if token != self._generation:
            raise PublicError(CANCELLED)

    def _route(self, cfg, data, ident, fixed, countries):
        try:
            if ident != "saved":
                upstream = dict(scheme="mihomo", node=self.library.node(ident, data))
                # Same credential retention and endpoint checks as an actual save.
                route = settings.validate(dict(cfg, upstream=upstream, blockRegions=True,
                                               secondHop=fixed if fixed is not None else cfg.get("secondHop")), cfg)
            else:
                route = cfg
            if not route.get("secondHop") or route.get("blockRegions") is not True:
                raise ValueError
            if mihomo.enabled(route):
                mihomo.check_route(route, countries)
            else:
                # Never let OS DNS bootstrap a subscription or a provider name.
                if route["upstream"]["host"] == "localhost" and route["upstream"]["scheme"] == "http":
                    route = dict(route, upstream=dict(route["upstream"], host="127.0.0.1"))
                first = ipaddress.ip_address(route["upstream"]["host"])
                if not first.is_loopback:
                    core._public_ip(str(first), countries)
                core._public_ip(route["secondHop"]["host"], countries)
                core.Config.read(route)
            return route
        except (KeyError, ValueError, TypeError, AttributeError):
            raise PublicError(NO_ROUTE) from None

    async def _exchange(self, token, route, countries, op, value):
        task = asyncio.current_task()
        with self._mutex:
            self._check(token)
            self._active = task
        cleanup = contextlib.ExitStack()
        kernel = None
        try:
            if mihomo.enabled(route):
                loop = asyncio.get_running_loop()
                kernel = mihomo.FirstHop(on_certificate_error=lambda: loop.call_soon_threadsafe(task.cancel))
                cleanup.callback(kernel.close)
                route = kernel.start(route, countries)
            self._check(token)
            session = core.Session(core.Config.read(route))
            cleanup.callback(session.cancel)
            session.countries = countries
            core._check_chain(session)
            started = time.monotonic()
            async with asyncio.timeout(35):
                result = await core._probe(session)
                if not session.exit_marker or not result.get("exitCountry"):
                    raise PublicError("双跳出口未通过核验，已停止。")
                if op == "test":
                    return {"ok": True, "ms": result["timingsMs"]["targetTls"],
                            "total": result["timingsMs"]["total"], "exit": result["exitCountry"]}
                if op == "resolve":
                    answers = await core._resolve(session, value)
                    approved = [core._public_ip(ip, countries) for ip in answers]
                    ipv4 = next((ip for ip in approved if ":" not in ip), None)
                    if not ipv4:
                        raise PublicError("没有可用的境外 IPv4，未修改节点。")
                    return ipv4
                return await subscriptions.fetch(session, value)
        except PublicError:
            raise
        except asyncio.CancelledError:
            self._check(token)  # A user cancellation always revokes the result.
            if kernel and kernel.dial_issue() == mihomo.CERTIFICATE_REJECTED:
                if op == "test":
                    return {"ok": False, "reason": mihomo.CERTIFICATE_REJECTED,
                            "total": round((time.monotonic() - started) * 1000)}
                raise PublicError(mihomo.CERTIFICATE_REJECTED + "，已停止。") from None
            raise PublicError(CANCELLED) from None
        except subscriptions.DownloadError as exc:
            raise PublicError(str(exc)) from None
        except core.PolicyDenied:
            if op in ("prepare", "update"):
                raise PublicError("订阅域名或解析结果未通过地区检查，已停止下载。") from None
            raise PublicError("解析结果包含受限地址，未修改节点。") from None
        except core.ProbeError as exc:
            reason = probe_reason(exc)
            if session.config.local_core and exc.failure_code == "relayGreeting":
                reason = session.config.local_core.dial_issue() or reason
            if op == "test":
                return {"ok": False, "reason": reason, "total": exc.timings_ms.get("total", 0)}
            raise PublicError(reason + "。已停止，未使用直连。") from None
        except (ValueError, OSError, RuntimeError, asyncio.IncompleteReadError):
            if op == "test":
                return {"ok": False, "reason": "内核或双跳验证失败"}
            if op == "resolve":
                raise PublicError("域名解析失败或包含受限地区的地址，未修改节点。") from None
            raise PublicError("订阅下载失败。请检查双跳、有效期、证书和响应格式。不会跟随重定向或改用直连。") from None
        finally:
            try:
                cleanup.close()
            finally:
                with self._mutex:
                    self._active = None

    def command(self, payload, cfg, scope, online=False):
        if payload.get("op") == "cancel":
            self.cancel()
            return {"ok": True}
        if not self._operation.acquire(False):
            raise PublicError("节点库正在处理其他请求。可随时停止测速。")
        try:
            if not mihomo.installed():
                raise PublicError(mihomo.MISSING)
            return self._command(payload, cfg, scope, online)
        except PublicError:
            raise
        except (UnicodeError, RecursionError, TypeError, AttributeError, OSError, KeyError, IndexError):
            raise PublicError("无法处理节点数据。请检查格式、地区库和当前用户权限。") from None
        except ValueError:
            raise PublicError("节点输入或地区规则无效。未应用更改。") from None
        finally:
            self._operation.release()

    def _command(self, p, cfg, scope, online):
        op, ident = p.get("op"), p.get("id")
        token = self._generation
        stamp = f"{scope}.{token}"
        with self._mutex:
            if self._pending and (self._pending[1] != stamp or self._pending[2] <= time.monotonic()):
                self._pending = None
        data = self.library.read()

        def view():
            return {**self.library.view(data), "token": stamp, "online": online,
                    "saved": bool(cfg.get("secondHop") and cfg.get("blockRegions") and cfg["upstream"].get("port"))}

        if op == "list":
            return view()
        if p.get("token") != stamp:
            raise PublicError(CANCELLED)
        if p.get("revision") != data["revision"]:
            raise PublicError(node_library.STALE)
        if op == "discard":
            if self._pending and self._pending[0] == p.get("proposal"):
                self._pending = None
            return {"ok": True}
        if op == "confirm":
            pending, self._pending = self._pending, None
            if (not pending or pending[0] != p.get("proposal") or pending[1] != stamp or
                    pending[2] <= time.monotonic() or pending[3]["revision"] != data["revision"]):
                raise PublicError("导入预览已过期。请重新检查来源。")
            data = pending[3]
        elif op in ("prepare", "update", "test", "resolve"):
            countries = self._countries()
            url, content, name, source = "", p.get("text"), p.get("name"), None
            force_verify = p.get("forceVerify") is True
            if op == "update":
                source = ident
                prev = self.library.find(data, source, "sources")
                url, name = prev["url"], prev["name"]
                force_verify = prev.get("forceVerify") is True
                if not url:
                    raise PublicError("只有在线订阅可以更新。")
            if op == "prepare":
                name = subscriptions.label(name)
                if "url" in p:
                    if content is not None:
                        raise PublicError("请只选择一种导入方式。")
                    url = p["url"]
                    subscriptions.endpoint(url)
            if url or op in ("test", "resolve"):
                if online:
                    raise PublicError(OFFLINE)
                if url:
                    subscriptions.endpoint(url)
                item = self.library.find(data, ident) if not url else None
                if op == "resolve" and not node_library.record(item)["domain"]:
                    raise PublicError("仅域名节点需要解析。")
                via = ident if op == "test" else p.get("via")
                route = self._route(cfg, data, via, p.get("fixed"), countries)
                value = item["node"]["server"] if op == "resolve" else url
                content = asyncio.run(self._exchange(token, route, countries, op, value))
                self._check(token)
                if op == "test":
                    item["last"] = dict(content, at=int(time.time()))
                elif op == "resolve":
                    self.library.pin(data, ident, content, countries)
            if op in ("prepare", "update"):
                items, counts = subscriptions.parse(content, countries, force_verify=force_verify,
                                                    format="auto" if url else p.get("format", "auto"))
                updated, summary = self.library.prepare(data, items, counts, name, url, source,
                                                        force_verify=force_verify)
                proposal = secrets.token_hex(16)
                with self._mutex:
                    self._check(token)
                    self._pending = (proposal, stamp, time.monotonic() + 180, updated)
                return dict(proposal=proposal, preview=summary)
        elif op == "select":
            if online:
                raise PublicError("请先锁网再更换节点。")
            node = self.library.node(ident, data)
            subscriptions.check_node(node, self._countries())
            return {"selected": node_library.record(self.library.find(data, ident))}
        else:
            self.library.edit(data, op, ident, p.get("value"))
        self._check(token)
        self.library.save(data)
        return view()
