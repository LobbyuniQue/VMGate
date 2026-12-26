"""Private child of the Windows launcher. No HTTP control port or saved VM state."""
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import core
from deploy import identity
import domain_policy
import geodb
import link_guard
import node_import
import settings

from . import VERSION, cable, flows, offline
from .binding import Binding, IsolationError, local_file
from .gateway import Gateway, verify_adapter


class RouteError(IsolationError):
    """Fixed UI field and wording only. Never echo a submitted value."""
    def __init__(self, field, message):
        super().__init__(message)
        self.field = field


def route(request, target):
    """Use only the explicit source. No automatic discovery or fallback."""
    if request["proxy"] in ("dual", "https", "mihomo"):
        data = request["fixed"]
        remote = dict(scheme=data["scheme"], host=data["host"], port=data["port"],
                      username=data["username"], password=data["password"])
        try:
            ip = ipaddress.ip_address(remote["host"])
        except ValueError:
            ip = None
        if (not ip or not isinstance(remote["host"], str) or not ip.is_global or ip.is_multicast
                or getattr(ip, "ipv4_mapped", None) or "%" in remote["host"]):
            raise RouteError("fixed", "请重填固定代理，使用境外公网 IP，不能填写内网地址或域名。")
        if type(remote["port"]) is not int or not 1 <= remote["port"] <= 65535:
            raise RouteError("fixed", "请重填固定代理端口，范围为 1 至 65535。")
        user, password = remote["username"], remote["password"]
        if remote["scheme"] == "http-basic" and not (user and password):
            raise RouteError("fixed", "HTTP Basic 需要用户名和密码，请重填第二跳。")
        if bool(user) != bool(password) or ":" in user:
            raise RouteError("fixed", "请同时填写用户名和密码，用户名不能带冒号。")
        if request["proxy"] == "https":
            if remote["scheme"] != "https":
                raise IsolationError("固定单跳必须使用 HTTPS。")
            return dict(settings.DEFAULT, upstream=remote)
        if request["proxy"] == "mihomo":
            try:
                if request.get("nodeId") is not None:
                    from node_library import Library
                    if request.get("node"):
                        raise ValueError
                    value = Library().node(request["nodeId"])
                else:
                    value = request.get("node")
                node = node_import.upstream({"scheme": "mihomo", "node": value})
            except ValueError:
                raise RouteError("node", node_import.INVALID) from None
            return dict(settings.DEFAULT, upstream=node, secondHop=remote)
        port = request["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise RouteError("port", "请填写宿主机 HTTP 代理端口。")
        return dict(settings.DEFAULT, upstream=dict(settings.DEFAULT["upstream"], port=port),
                    secondHop=remote)
    if request["proxy"] != "profile":
        raise IsolationError("请选择本机代理或已保存的链路。")
    try:
        path = local_file(request["profile"], ".json")
        if path.name.lower() != "config.json":
            raise RouteError("profile", "请从已有档案选择 config.json。")
        cfg, pair = settings.load(path, require_existing=True)
        metadata = path.with_name("g7.json")
        # Path.exists() can also be false on access errors. Only a genuinely
        # absent metadata file can take the classic, unpaired profile path.
        try:
            metadata.lstat()
        except FileNotFoundError:
            return cfg
        pin = json.loads(local_file(metadata, ".json").read_bytes())["target"]
        if (pin.get("mac"), pin.get("pairingId")) != (target.mac, pair):
            raise RouteError("profile", "G7 档案与所选网卡不匹配。请选择该来宾的档案。")
    except PermissionError:
        raise RouteError("profile", "当前权限无法读取档案或配对记录。请用原用户和原权限打开 VMGate，或手动填写链路。") from None
    except OSError:
        raise RouteError("profile", "档案或配对记录读取失败。请检查原文件，再选择 config.json。") from None
    return cfg


def send(phase, detail, **data):
    record = dict(phase=phase, detail=detail, **data)
    sys.stdout.buffer.write(json.dumps(record, ensure_ascii=True).encode("ascii") + b"\n")
    sys.stdout.buffer.flush()


def explain(cause):
    if cause.startswith("vm.") and cause[3:] in identity.AdapterError.messages:
        return identity.AdapterError.messages[cause[3:]]
    if cause.startswith("switch."):
        return {
            "switch.address": "90 秒内未收到有效 DHCP 请求。请检查虚拟网线和自动获取 IPv4、DNS，再重新验证。",
            "switch.offered": "已提供地址，90 秒内未完成租约。请检查来宾 DHCP，重新验证后在来宾运行 ipconfig /renew。",
            "switch.nak": "来宾请求了旧地址，90 秒内未取得新租约。请改为自动获取地址，再重新验证并接线。",
            "switch.lease": "来宾地址续租超时。请检查来宾 DHCP 和网卡状态，再重新验证。",
            "switch.control": "网卡组件未及时回应。请检查宿主机负载，再重新验证。",
            "switch.queue": "网卡组件接收队列已满。请检查宿主机负载，再重新验证。",
            "switch.dns": "加密 DNS 准备异常。请检查代理链路，再重新验证。",
            "switch.adapter": "网卡组件已退出或通信中断。请核对虚拟网卡，再重新验证。",
        }.get(cause, "网卡状态无法核实。请检查网卡和地址后重新验证。")
    stage, _, reason = cause.partition(".")
    if stage in ("firstHop", "secondHop"):
        hop = "第一跳" if stage == "firstHop" else "第二跳"
        if reason == "auth":
            return f"{hop}代理拒绝认证，已锁网。请核对认证方式和凭据。"
        if reason == "tls":
            return f"{hop}代理 TLS 握手失败，已锁网。请核对代理和证书。"
        if reason == "kernel":
            return core.HeartbeatError.REASONS["kernel"]
    if reason.startswith("heartbeat."):
        detail = core.HeartbeatError.REASONS.get(reason.removeprefix("heartbeat."))
        if detail:
            return {"firstHop": "第一跳 · ", "secondHop": "第二跳 · "}.get(stage, "") + detail
    return {
        "vm": "虚拟机或网络清单变化，请检查唯一网卡与 VMnet。",
        "host": "宿主路由或本机代理发生变化，请复核第一跳。",
        "guard": "隔离信息过期或无法核验，请重新检查宿主机。",
        "kernel": "Mihomo 已退出，网关已锁定。请重新验证。",
        "firstHop": "第一跳失联，请检查本机代理。",
        "secondHop": "第二跳失联，请检查代理链路。",
        "exit": "出口变化或心跳失效，请重新验证出网链路。",
        "manual": "已结束本次会话。"
    }.get(stage, "链路或隔离检查失败，请检查后重新开启。")


def watch_owner(gate, watching):
    # This pipe can only change visibility or revoke. It cannot grant access,
    # edit configuration, resume a session or change the chosen VM.
    fd = sys.stdin.fileno()
    try:
        while not gate.stopped.is_set():
            action = os.read(fd, 1)
            if action == b"+":
                watching.set()
            elif action == b"-":
                watching.clear()
            elif action == b"x" and watching.is_set():
                while len(action) < 37 and not action.endswith(b"\n"):
                    byte = os.read(fd, 1)
                    if not byte:
                        return
                    action += byte
                gate.engine.disconnect(*flows.command(action))
            else:
                return
    except (OSError, ValueError, core.Denied):
        return
    finally:
        gate.stop()


def probe_port(binary, number):
    result = subprocess.run([str(binary), "-probe", "-vmnet", str(number)],
                            stdin=subprocess.DEVNULL, capture_output=True, timeout=6,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode or result.stdout.strip() != f"VMnet{number} attach/close OK".encode():
        raise IsolationError("专用 VMnet 无法独占，请检查 VMware 驱动、权限和其他网关。")


def run(request, binary, digest):
    action = request["action"]
    if action in ("deploy", "restore"):
        send("editing", "正在检查关机状态、网卡和本机回退记录。请勿启动 VMware。")
        if action == "deploy":
            verify_adapter(binary, digest)
        number = offline.configure(request["vmx"], request["vmnet"],
                                   lambda n: probe_port(binary, n), restore=action == "restore")
        if number is None:
            send("restored", "网卡已恢复原网络，开机仍断开。确认原有保护后再手动连接。")
        else:
            send("deployed", f"已部署到 VMnet{number}。保持网卡断开，启动这台来宾，选择链路后点击“验证并开启”。",
                 vmnet=number)
        return
    if action not in ("check", "open"):
        raise IsolationError("无法识别操作。")
    send("checking", "正在核对唯一网卡、路由、NAT 及 DHCP 归属。")
    number = request["vmnet"]
    if number is None:
        number = offline.detected_network(request["vmx"])
    target = Binding.inspect(request["vmx"], number)
    if action == "check":
        target.confirm(first=True)
        verify_adapter(binary, digest)
        probe_port(binary, target.number)
        send("checked", f"VMnet{number} 隔离检查通过。没有接线或开放出网。选择链路后点击“验证并开启”。",
             vmnet=number)
        return
    auto = request.get("autoConnect", False)
    if type(auto) is not bool:
        raise IsolationError("请选择自动接线或手动接线。")
    if auto:
        offline.managed_card(target)

    def connect(machine, allowed):
        send("connecting", f"正在通过 VMware 操作 VMnet{number}。请保持目标来宾窗口打开，暂勿切换标签页。",
             vmnet=number)
        cable.connect(machine, allowed)

    try:
        gate = Gateway(target, route(request, target), binary, digest)
    except IsolationError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        if request.get("proxy") == "profile":
            raise RouteError("profile", "档案不可用。请选择本机同一用户保存的有效代理配置。") from None
        raise RouteError("fixed", "请重填固定代理，检查协议、公网 IP、端口和凭据格式。") from None
    try:
        watching = threading.Event()
        threading.Thread(target=watch_owner, args=(gate, watching), daemon=True).start()
        send("starting", "正在复核隔离和上游出口。验证通过前不转发。")
        try:
            gate.start(connect=connect if auto else None)
        except Exception:
            if gate.reason and gate.reason != "startup":
                send("locked", explain(gate.reason), cause=gate.reason)
                return
            raise
        previous = None
        refresh_at = 0
        while not gate.stopped.is_set():
            state = gate.status()
            if state != previous:
                previous = state
                if state["open"]:
                    send("online", f"来宾 {target.guest}    DNS {target.service}    出口 {state['country']}",
                         probes=state["probes"], active=state["active"],
                         dns=state["dnsHealth"]["answers"], timings=state["timings"],
                         pulseHealth=state["pulseHealth"],
                         dnsHealth=state["dnsHealth"])
                elif state["waiting"]:
                    step = state["dhcpStage"]
                    if step == "offered":
                        text = "已提供地址，等待来宾确认。若一直停在此处，请在来宾运行 ipconfig /renew。"
                    elif step == "nak":
                        text = "已拒绝旧地址，等待重新申请。请确认来宾已设为自动获取 IPv4 和 DNS。"
                    elif auto:
                        text = f"VMnet{number} 已接线，等待来宾申请地址。请检查来宾是否自动获取 IPv4 和 DNS。"
                    else:
                        text = f"请在 VMware 连接 VMnet{number} 网卡。若已连接，请重新接线或在来宾运行 ipconfig /renew。"
                    send("leasing" if auto or step in ("offered", "nak") else "waiting",
                         text + "限时 90 秒。", vmnet=number)
                else:
                    send("checking", "正在复核通行条件。")
            if state["open"] and watching.is_set() and time.monotonic() >= refresh_at:
                refresh_at = time.monotonic() + .6
                view = gate.engine.connections()
                if view and gate.peer_allowed():
                    send("flows", "", **flows.visible(view))
            gate.stopped.wait(.15)
        send("locked", explain(gate.reason), cause=gate.reason)
    finally:
        gate.close()


def main():
    from ._adapter_build import DIGEST
    binary = Path(__file__).resolve().with_name("vmgate-vmnet.exe")
    if sys.argv[1:] == ["--verify"]:
        verify_adapter(binary, DIGEST)
        domain_policy.verify_policy()
        countries = core.Countries(geodb.path_for(Path(core.__file__).parent))
        if not core.BLOCKED_COUNTRIES <= countries.country_codes:
            raise IsolationError("地区数据库不完整。")
        send("verified", VERSION)
        return 0
    if sys.argv[1:] != ["--pipe"]:
        return 2
    try:
        data = sys.stdin.buffer.readline(16385)
        if not data.endswith(b"\n") or len(data) > 16384:
            raise ValueError()
        request = json.loads(data)
        if request.get("action") == "nodes":
            from node_panel import serve
            serve(request, send)
        else:
            run(request, binary, DIGEST)
        return 0
    except RouteError as exc:
        send("error", str(exc), field=exc.field)
    except (identity.IdentityError, IsolationError, link_guard.Unavailable) as exc:
        send("error", str(exc))
    except core.ProbeError as exc:
        step = {"firstHop": "第一跳代理", "secondHop": "固定第二跳", "exit": "出口地区",
                "dns": "加密 DNS", "targetTls": "目标 HTTPS"}.get(exc.failed_stage, "上游")
        public = core.probe_fields(exc.timings_ms, exc.failed_stage, exc.failure_code)
        send("error", f"{step}验证失败，本次未操作网卡。{exc}。请检查链路后重新开启。", **public)
    except core.Denied:
        send("error", "网关开启失败。请检查代理、出口地区和网卡占用。")
    except (ValueError, KeyError, TypeError, AttributeError):
        send("error", "请求格式有误，请重新选择虚拟机和链路。")
    except (OSError, subprocess.SubprocessError):
        send("error", "读取失败。请检查本地文件、VMware 运行状态和访问权限。")
    except Exception:
        send("error", "未能完成核验，已取消开启。")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
