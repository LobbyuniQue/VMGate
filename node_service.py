"""User-triggered catalog operations. No background updates, listener or automatic failover."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import contextlib
from dataclasses import dataclass
import ipaddress
import secrets
import threading
import time
from pathlib import Path

import core
import domain_policy
import geodb
import link_guard
import mihomo
import node_library
import settings
import subscriptions
from subscriptions import PublicError

OFFLINE = "请先锁定网关再使用网络操作。不会中断正在使用的出口。"
NO_ROUTE = "请先配置固定第二跳，并选用可用的入口节点或已保存的严格双跳。也可先从文件或文本导入。"
CANCELLED = "操作已停止或链路已变更。请刷新节点库后重试。"
MAX_BATCH = 100
MAX_CONCURRENT = 3
EXPIRED = "预览已过期。请重新检查来源或解析域名。"
BAD_CHOICE = "请选择本次解析已核验的 IPv4，未修改节点。"
TRUST = "第二跳使用未加密的认证。请先确认本次使用的所有第一跳均可信。"
BAD_FIXED = "请填写有效的固定境外第二跳和所需凭据。"
STAGES = {"firstHop": "第一跳连接失败", "secondHop": "固定第二跳失败", "exit": "出口核验失败",
          "dns": "受保护的 DNS 查询失败", "targetTls": "HTTPS 验证失败"}


@dataclass
class _Proposal:
    id: str
    stamp: str
    deadline: float
    revision: str
    imported: dict | None = None
    answers: dict | None = None
    preview_revision: str | None = None


def _risk(relay):
    return bool(relay and relay.get("scheme") != "https" and relay.get("username"))


def _check_trust(request, relay):
    if _risk(relay) and request.get("trusted") is not True:
        raise PublicError(TRUST)


def _fixed(cfg, value, countries):
    """Apply the same keep/clear rules as a save, independently of the first hop."""
    if not value or countries is None:
        raise PublicError(BAD_FIXED)
    old = cfg.get("secondHop")
    try:
        draft = dict(cfg, upstream=value, secondHop=None)
        previous = dict(upstream=old, prefixLength=cfg["prefixLength"]) if old else None
        relay = settings.validate(draft, previous, second_hop=True)["upstream"]
        core._public_ip(core.Hop.read(relay).address, countries)
        if "%" in relay["host"]:
            raise ValueError
        return relay
    except (KeyError, ValueError, TypeError, AttributeError):
        raise PublicError(BAD_FIXED) from None


def _allowed_country(code):
    return (isinstance(code, str) and len(code) == 2 and code.isascii() and code.isalpha() and code.isupper()
            and code not in core.UNKNOWN_COUNTRIES and code not in core.BLOCKED_COUNTRIES)


def _candidates(answers, countries):
    # Never filter out a disallowed record and offer the rest. Re-run the
    # complete check on confirmation too, in case region data has changed.
    candidates = []
    for raw in dict.fromkeys(answers):
        if not isinstance(raw, str) or "%" in raw:
            raise core.PolicyDenied("无效地址")
        address = core._public_ip(raw, countries)
        ip = ipaddress.ip_address(address)
        country = countries.lookup(ip)
        if not _allowed_country(country):
            raise core.PolicyDenied("地区未知或受限")
        if ip.version == 4:
            candidates.append(dict(address=address, country=country))
    if not candidates:
        raise PublicError("没有可用的境外 IPv4，未修改节点。")
    return candidates


def _resolution_denial(exc):
    if isinstance(exc, core.BlockedRegion):
        region = {"CN": "中国大陆（CN）", "HK": "香港（HK）", "MO": "澳门（MO）"}.get(exc.country)
        if region:
            return f"入口解析到{region}，已按地区规则拒绝整组。"
    return "包含非公网、受限或地区未知的地址，已拒绝整组。"


def _counts(total=0):
    return dict(total=total, done=0, success=0, failed=0, active=[])


def _route_hint(route):
    # Informational only. Never admit or reject a route based on adapter type.
    try:
        hint = link_guard.route_hint(route["upstream"]["host"])
    except (OSError, ValueError, link_guard.Unavailable):
        return "unknown"
    return hint if hint in ("tunnel", "virtual", "ethernet", "wifi", "other") else "unknown"


def probe_reason(exc, diagnostics=None):
    if diagnostics and diagnostics.get("failedStage") == "firstHop":
        reason = mihomo.DIAL_REASONS.get(diagnostics.get("failureCode"))
        if reason:
            return reason
    if exc.failure_code == "auth" and exc.failed_stage in ("firstHop", "secondHop"):
        return "第二跳拒绝认证" if exc.failed_stage == "secondHop" else "第一跳拒绝认证"
    if exc.failed_stage == "exit" and exc.failure_code == "policy":
        return "出口地区未通过核验"
    if exc.failed_stage == "secondHop":
        if exc.failure_code == "timeout":
            # Once DNS starts, these timings may aggregate multiple tunnels.
            # Only the first tunnel can be attributed to one handshake step.
            timings = (diagnostics or {}).get("timingsMs", {})
            if "dns" not in timings and "targetTls" not in timings:
                for stage, message in (("relayConnect", "中继连接目标超时"), ("relayAuth", "第二跳认证超时"),
                                       ("relayGreeting", "入口至中继握手超时"), ("relayTls", "中继 TLS 超时")):
                    if stage in timings:
                        return message
            return "双跳连接超时"
        reason = {"relayGreeting": "中继握手无应答", "relayProtocol": "中继协议不符",
                  "relayAuthReply": "认证应答中断", "relayConnect": "中继连接中断",
                  "relayTarget": "中继未连通目标"}.get(exc.failure_code)
        if reason:
            return reason
    return STAGES.get(exc.failed_stage, "双跳验证失败")


class NodeService:
    def __init__(self, root=None, db_path=None, *, entry_transport=None):
        self._entry_transport = entry_transport
        self._transport_session = secrets.token_hex(16) if entry_transport is not None else None
        self.library = node_library.Library(root)
        self.db_path = db_path or geodb.path_for(Path(__file__).resolve().parent)
        self._cache = self._pending = self._active = self._progress = None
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
        # A stop must not wait for a worker, disk I/O or process cleanup.
        with self._mutex:
            self._generation = secrets.token_hex(16)
            self._pending = self._progress = None
            active = tuple((self._active or {}).items())
        for task, kernel in active:
            if kernel:
                kernel.closed.set()  # Also interrupt the synchronous port readiness wait.
            with contextlib.suppress(RuntimeError):
                task.get_loop().call_soon_threadsafe(task.cancel)

    def _check(self, token):
        if token != self._generation:
            raise PublicError(CANCELLED)

    def progress(self, payload):
        # Bypasses the operation lock, so expose counts/IDs only to this batch.
        with self._mutex:
            stamp, revision = payload.get("token"), payload.get("revision")
            if not isinstance(stamp, str) or not stamp.endswith("." + self._generation) or not revision:
                raise PublicError(CANCELLED)
            if self._progress is None:
                return _counts()
            if self._progress[:2] != (stamp, revision):
                raise PublicError(node_library.STALE)
            counts = self._progress[2]
            return dict(counts, active=counts["active"].copy())

    def _mark(self, token, ids, success=None):
        with self._mutex:
            self._check(token)
            counts = self._progress[2]
            if success is None:
                counts["active"].extend(ids)
            else:
                for ident in ids:
                    counts["active"].remove(ident)
                counts["done"] += len(ids)
                counts["success" if success else "failed"] += len(ids)

    def _measurement_scope(self, data, relay, *, create=False):
        return node_library.measurement_scope(data, relay, create=create, transport_session=self._transport_session)

    def _view(self, data, cfg, p, stamp, online):
        info = dict(token=stamp, online=online, fixedReady=False, fixedRisk=False,
                    migrateAvailable=not online and self.library.preview_source() is not None,
                    saved=False, savedRisk=False, fixedReason=BAD_FIXED, savedReason=NO_ROUTE)
        relay = None
        try:
            countries = self._countries()
        except (OSError, ValueError):
            # Keep the encrypted catalog readable even if the region data is absent.
            info["fixedReason"] = info["savedReason"] = "地区库未就绪，无法联网。"
        else:
            with contextlib.suppress(PublicError):
                relay = _fixed(cfg, p.get("fixed", cfg.get("secondHop")), countries)
                info.update(fixedReady=True, fixedRisk=_risk(relay), fixedReason="")
            with contextlib.suppress(PublicError):
                saved = self._route(cfg, data, "saved", None, countries)
                info.update(saved=True, savedRisk=_risk(saved["secondHop"]), savedReason="")
                if info["savedRisk"]:
                    up = saved["upstream"]
                    kind = node_library.protocol(up["node"]) if mihomo.enabled(saved) else up["scheme"]
                    info["savedPeer"] = dict(id="saved", name="已保存的第一跳", type=kind,
                                             address=up["host"], port=up["port"])
        return dict(self.library.view(data, self._measurement_scope(data, relay)), **info)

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

    async def _resolve_groups(self, token, session, by_host):
        # One verified session, one A+AAAA pair per distinct host. Do not fan
        # out across hosts on the same entry or cache answers between batches.
        groups, accepted = [], {}
        for host, ids in by_host.items():
            self._mark(token, ids)
            core._check_chain(session)
            group = dict(ids=ids, candidates=[])
            try:
                async with asyncio.timeout(core.SETUP_TIMEOUT):
                    answers = tuple(await core._resolve(session, host))
                group["candidates"] = _candidates(answers, session.countries)
                accepted[host] = (tuple(ids), answers)
            except core.PolicyDenied as exc:
                group["reason"] = _resolution_denial(exc)
            except PublicError:
                group["reason"] = "没有可用的境外 IPv4。"
            except (ValueError, OSError, asyncio.IncompleteReadError):
                group["reason"] = "受保护的 DNS 查询失败，未使用直连。"
            self._mark(token, ids, bool(group["candidates"]))
            groups.append(group)
        core._check_chain(session)
        return groups, accepted

    async def _exchange(self, token, route, countries, op, value):
        task = asyncio.current_task()
        loop = asyncio.get_running_loop()
        kernel = (mihomo.FirstHop(on_certificate_error=lambda: loop.call_soon_threadsafe(task.cancel),
                                  entry_transport=self._entry_transport)
                  if mihomo.enabled(route) else None)
        with self._mutex:
            self._check(token)
            if self._active is None:
                self._active = {}
            self._active[task] = kernel
        cleanup = contextlib.ExitStack()
        started = time.monotonic()
        session = None
        try:
            if kernel:
                cleanup.callback(kernel.close)
                route = kernel.start(route, countries)
            self._check(token)
            session = core.Session(core.Config.read(route))
            cleanup.callback(session.cancel)
            session.countries = countries
            session.speed_test = op == "test"
            core._check_chain(session)
            started = time.monotonic()
            async with asyncio.timeout(35):
                result = await core._probe(session)
                if not session.exit_marker or not _allowed_country(result.get("exitCountry")):
                    if op == "test":
                        return dict(ok=False, reason=STAGES["exit"], failedStage="exit",
                                    failureCode="unverified", timingsMs={})
                    raise PublicError("双跳出口未通过核验，已停止。")
                if op == "test":
                    diagnostics = core.probe_diagnostics(session, result)
                    timings = diagnostics.get("timingsMs", {})
                    if "targetTls" not in timings or "total" not in timings:
                        return dict(ok=False, reason=STAGES["targetTls"], failedStage="targetTls",
                                    failureCode="unverified", **diagnostics)
                    return dict(ok=True, ms=timings["targetTls"], total=timings["total"],
                                exit=result["exitCountry"], **diagnostics)
                if op == "resolve":
                    options = _candidates(await core._resolve(session, value), countries)
                    if len(options) != 1:
                        raise PublicError("解析得到多个 IPv4，请预览并选择要固定的地址。")
                    return options[0]["address"]
                if op in ("prepare", "update"):
                    return await subscriptions.fetch(session, value)
            if op == "resolve-preview":
                return await self._resolve_groups(token, session, value)
            raise PublicError("节点操作无效。")
        except PublicError:
            raise
        except asyncio.CancelledError:
            self._check(token)  # A user cancellation always revokes the result.
            if kernel and kernel.dial_issue() == mihomo.CERTIFICATE_REJECTED:
                if op == "test":
                    diagnostics = core.probe_diagnostics(session) if session else {}
                    diagnostics.update(failedStage="firstHop", failureCode="certificate")
                    return dict(ok=False, reason=mihomo.CERTIFICATE_REJECTED,
                                total=round((time.monotonic() - started) * 1000), **diagnostics)
                raise PublicError(mihomo.CERTIFICATE_REJECTED + "，已停止。") from None
            raise PublicError(CANCELLED) from None
        except subscriptions.DownloadError as exc:
            raise PublicError(str(exc)) from None
        except core.PolicyDenied as exc:
            if op == "test":
                return dict(ok=False, reason="入口未通过链路策略检查", failedStage="firstHop",
                            failureCode="policy", timingsMs={})
            if op in ("prepare", "update"):
                raise PublicError("订阅域名或解析结果未通过地区检查，已停止下载。") from None
            raise PublicError(_resolution_denial(exc) + "未修改节点。") from None
        except core.ProbeError as exc:
            diagnostics = core.probe_diagnostics(session, exc)
            reason = probe_reason(exc, diagnostics)
            if op == "test":
                return dict(ok=False, reason=reason, total=diagnostics.get("timingsMs", {}).get("total"),
                            **diagnostics)
            raise PublicError(reason + "。已停止，未使用直连。") from None
        except (ValueError, OSError, RuntimeError, asyncio.IncompleteReadError):
            if op == "test":
                return dict(ok=False, reason="内核或双跳验证失败", failedStage="firstHop",
                            failureCode="kernel", timingsMs={})
            if op in ("resolve", "resolve-preview"):
                raise PublicError("域名解析失败或包含受限地区的地址，未修改节点。") from None
            raise PublicError("订阅下载失败。请检查双跳、有效期、证书和响应格式。不会跟随重定向或改用直连。") from None
        finally:
            try:
                cleanup.close()
            finally:
                with self._mutex:
                    del self._active[task]
                    if not self._active:
                        self._active = None

    def _proposal(self, token, stamp, revision, **contents):
        pending = _Proposal(secrets.token_hex(16), stamp, time.monotonic() + 180, revision, **contents)
        with self._mutex:
            self._check(token)
            self._pending = pending
        return pending.id

    def _measure(self, token, route, countries):
        self._check(token)
        hint = _route_hint(route) if self._entry_transport is None else "unknown"
        result = asyncio.run(self._exchange(token, route, countries, "test", None))
        self._check(token)
        return dict(result, routeHint=hint)

    def _confirm(self, p, data, stamp, online):
        with self._mutex:
            pending, self._pending = self._pending, None
        if (not pending or pending.id != p.get("proposal") or pending.stamp != stamp
                or pending.deadline <= time.monotonic() or pending.revision != data["revision"]):
            raise PublicError(EXPIRED)
        if pending.imported is not None:
            if "choices" in p:
                raise PublicError(BAD_CHOICE)
            if pending.preview_revision is not None:
                if online:
                    raise PublicError(OFFLINE)
                source = self.library.preview_source()
                if not source or source.read()["revision"] != pending.preview_revision:
                    raise PublicError(EXPIRED)
                countries = self._countries()
                for ident in pending.imported["nodes"].keys() - data["nodes"].keys():
                    row = pending.imported["nodes"][ident]
                    if subscriptions.check_node(row["node"], countries) != row["country"]:
                        raise PublicError(EXPIRED)
            return pending.imported
        if online:
            raise PublicError(OFFLINE)
        choices = p.get("choices")
        if not isinstance(choices, list) or not 1 <= len(choices) <= MAX_BATCH:
            raise PublicError(BAD_CHOICE)
        countries = self._countries()
        checked, selected = {}, {}
        for choice in choices:
            if not isinstance(choice, dict) or set(choice) != {"id", "address"}:
                raise PublicError(BAD_CHOICE)
            ident, address = choice["id"], choice["address"]
            host = self.library.find(data, ident)["node"]["server"]
            if host not in pending.answers or ident in selected:
                raise PublicError(BAD_CHOICE)
            ids, answers = pending.answers[host]
            if host not in checked:
                checked[host] = {row["address"] for row in _candidates(answers, countries)}
            if ident not in ids or not isinstance(address, str) or address not in checked[host]:
                raise PublicError(BAD_CHOICE)
            selected[ident] = address
        for ident, address in selected.items():
            self.library.pin(data, ident, address, countries)
        return data

    def _batch(self, p, cfg, data, stamp, token):
        ids = p.get("ids")
        if (not isinstance(ids, list) or not 1 <= len(ids) <= MAX_BATCH
                or not all(isinstance(i, str) for i in ids) or len(set(ids)) != len(ids)):
            raise PublicError("请选择 1 至 100 个不同的节点。")
        rows = [self.library.find(data, ident) for ident in ids]
        countries = self._countries()
        fixed = p.get("fixed", cfg.get("secondHop")) or {}
        with self._mutex:
            self._check(token)
            self._pending = None
            self._progress = (stamp, data["revision"], _counts(len(rows)))
        if p["op"] == "resolve-preview":
            by_host = {}
            for row in rows:
                if not node_library.record(row)["domain"]:
                    raise PublicError("仅域名节点需要解析。")
                by_host.setdefault(row["node"]["server"], []).append(row["id"])
            route = self._route(cfg, data, p.get("via"), fixed, countries)
            _check_trust(p, route["secondHop"])
            groups, answers = asyncio.run(self._exchange(token, route, countries, p["op"], by_host))
            self._check(token)
            if self.library.read()["revision"] != data["revision"]:
                raise PublicError(node_library.STALE)
            proposal = self._proposal(token, stamp, data["revision"], answers=answers) if answers else None
            return dict(groups=groups, proposal=proposal, progress=self.progress(p))

        relay = _fixed(cfg, fixed, countries)
        _check_trust(p, relay)
        tag = self._measurement_scope(data, relay, create=True)
        by_ip = {}
        for row in rows:
            by_ip.setdefault(row.get("pin") or row["node"]["server"], []).append(row["id"])

        def measure_group(group):
            # FirstHop.start/close wait synchronously on Windows. Isolate each
            # lane's loop so a slow kernel cannot delay the other probes or stop.
            results = []
            for ident in group:
                self._mark(token, [ident])
                try:
                    route = self._route(cfg, data, ident, fixed, countries)
                except PublicError:
                    result = dict(ok=False, failedStage="firstHop", failureCode="policy",
                                  timingsMs={}, reason="入口未解析或未通过链路检查")
                else:
                    result = self._measure(token, route, countries)
                self._mark(token, [ident], result["ok"])
                results.append((ident, dict(result, at=int(time.time()))))
            return results

        with ThreadPoolExecutor(max_workers=MAX_CONCURRENT, thread_name_prefix="VMGate probe") as pool:
            measured = list(pool.map(measure_group, by_ip.values()))
        # Only the command thread stages results. No worker can touch the disk.
        for group in measured:
            for ident, result in group:
                node_library.remember(data["nodes"][ident], result, tag)
        return dict(progress=self.progress(p))

    def command(self, payload, cfg, scope, online=False):
        if payload.get("op") == "cancel":
            self.cancel()
            return {"ok": True}
        if payload.get("op") == "progress":
            return self.progress(payload)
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
            with self._mutex:
                self._progress = None
            self._operation.release()

    def _command(self, p, cfg, scope, online):
        op, ident = p.get("op"), p.get("id")
        token = self._generation
        stamp = f"{scope}.{token}"
        with self._mutex:
            if self._pending and (self._pending.stamp != stamp or self._pending.deadline <= time.monotonic()):
                self._pending = None
        data = self.library.read()
        extra = {}
        if op == "list":
            return self._view(data, cfg, p, stamp, online)
        if p.get("token") != stamp:
            raise PublicError(CANCELLED)
        if p.get("revision") != data["revision"]:
            raise PublicError(node_library.STALE)
        if op == "discard":
            with self._mutex:
                if self._pending and self._pending.id == p.get("proposal"):
                    self._pending = None
            return {"ok": True}
        if op == "confirm":
            data = self._confirm(p, data, stamp, online)
        elif op == "migrate-preview":
            if online:
                raise PublicError(OFFLINE)
            with self._mutex:
                self._pending = None
            source = self.library.preview_source()
            if source is None:
                raise PublicError(node_library.NO_PREVIEW)
            preview = source.read()
            updated, summary = self.library.migration(data, preview, self._countries())
            proposal = None
            if summary["sources"]:
                proposal = self._proposal(token, stamp, data["revision"], imported=updated,
                                          preview_revision=preview["revision"])
            self._check(token)
            return dict(proposal=proposal, migration=summary)
        elif op in ("test-batch", "resolve-preview"):
            if online:
                raise PublicError(OFFLINE)
            extra = self._batch(p, cfg, data, stamp, token)
            if op == "resolve-preview":
                return extra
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
                route = self._route(cfg, data, via, p.get("fixed", cfg.get("secondHop")) or {}, countries)
                _check_trust(p, route["secondHop"])
                value = item["node"]["server"] if op == "resolve" else url
                content = (self._measure(token, route, countries) if op == "test"
                           else asyncio.run(self._exchange(token, route, countries, op, value)))
                self._check(token)
                if op == "test":
                    tag = self._measurement_scope(data, route["secondHop"], create=True)
                    node_library.remember(item, dict(content, at=int(time.time())), tag)
                elif op == "resolve":
                    self.library.pin(data, ident, content, countries)
            if op in ("prepare", "update"):
                invalid_reasons = {}
                items, counts = subscriptions.parse(content, countries, force_verify=force_verify,
                                                    format="auto" if url else p.get("format", "auto"),
                                                    invalid_reasons=invalid_reasons)
                updated, summary = self.library.prepare(data, items, counts, name, url, source,
                                                        force_verify=force_verify)
                if invalid_reasons:
                    summary["invalidReasons"] = invalid_reasons
                proposal = self._proposal(token, stamp, data["revision"], imported=updated)
                return dict(proposal=proposal, preview=summary)
        elif op == "select":
            if online:
                raise PublicError("请先锁网再更换节点。")
            node = self.library.node(ident, data)
            subscriptions.check_node(node, self._countries())
            self._check(token)
            if self.library.read()["revision"] != data["revision"]:
                raise PublicError(node_library.STALE)
            return {"selected": node_library.record(self.library.find(data, ident))}
        else:
            self.library.edit(data, op, ident, p.get("value"))
        self._check(token)
        self.library.save(data, before_write=lambda: self._check(token))
        return dict(self._view(data, cfg, p, stamp, online), **extra)
