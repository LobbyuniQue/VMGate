#!/bin/sh
# Debian/Ubuntu systemd-networkd guest console. No downloads.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec python3 - "$root" "$@" <<'PY'
import ipaddress, json, os, pathlib, re, shutil, subprocess, sys, tempfile, time
GUEST_BUILD = 6
REMOVAL_ONLY = False
P = pathlib.Path
kit = P(sys.argv[1])
action = sys.argv[2] if len(sys.argv) > 2 else "help"
base = P("/etc/vmgate-guest")
state = base / "state.json"
policy = base / "egress.nft"
unit = P("/etc/systemd/system/vmgate-guard.service")
dependency = P("/etc/systemd/system/systemd-networkd.service.d/90-vmgate-guard.conf")
network = P("/etc/systemd/network/00-00-vmgate.network")
envfile = P("/etc/environment.d/60-vmgate.conf")
shellenv = P("/etc/profile.d/vmgate-proxy.sh")
receipt = kit/"VMGate-Receipt.json"
paths = [unit,dependency,network,envfile,shellenv]

def cmd(*args, check=True):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
                       env=dict(os.environ, LC_ALL="C"))
    if check and p.returncode:
        raise RuntimeError(" ".join(map(str,args[:3]))+": "+(p.stderr.strip() or p.stdout.strip()))
    return p

def data(*args): return json.loads(cmd(*args).stdout)
def ask(text):
    with open("/dev/tty","w",encoding="utf-8") as output: output.write(text);output.flush()
    with open("/dev/tty","r",encoding="utf-8") as terminal: return terminal.readline().strip()
def write(path, text, perm=0o644):
    path.parent.mkdir(exist_ok=True,parents=True)
    fd,temp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f: f.write(text)
        os.chmod(temp,perm)
        os.replace(temp,path)
    finally:
        if os.path.exists(temp): os.unlink(temp)

def read_version(s):
    if not isinstance(s,dict):
        raise ValueError("无法识别来宾恢复记录")
    legacy="pairing" in s and not {"guestFormat","guestBuild","bindingId"}.intersection(s)
    if legacy:
        if not isinstance(s["pairing"],str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}",s["pairing"]):
            raise ValueError("旧版配对记录损坏")
        return 0
    if ("pairing" in s or s.get("guestFormat")!=2 or type(s.get("guestBuild")) is not int
            or s["guestBuild"]<1 or type(s.get("prefix")) is not int or not 8<=s["prefix"]<=30
            or not isinstance(s.get("bindingId"),str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}",s["bindingId"])):
        raise ValueError("版本记录损坏，已停止。请保留原恢复文件")
    if s["guestBuild"]>GUEST_BUILD:
        raise ValueError("禁止旧版覆盖新版。请先断开虚拟网线并使用已安装版本的卸载包")
    return s["guestBuild"]

def verify_cable(dev,disconnected=False):
    links=[a for a in data("ip","-j","link","show") if a.get("ifname")!="lo"]
    if len(links)!=1 or links[0].get("ifname")!=dev:
        raise ValueError("请仅保留原来的隔离网卡")
    flags=links[0].get("flags")
    if disconnected and (not isinstance(flags,list) or "UP" not in flags
                         or "LOWER_UP" in flags or links[0].get("operstate")!="DOWN"):
        raise ValueError("请保持原网卡启用，并在虚拟机设置中断开虚拟网线，再执行卸载")

def restore_guest(s, nft):
    guard = unit.name
    link = unit.parent / "network-pre.target.wants" / guard
    def remove_file(path):
        path.unlink(missing_ok=True)
        if os.path.lexists(path):
            raise ValueError(f"文件尚未移除：{path}")
    def guard_state():
        # A failed query is not evidence that the service is gone.
        result = cmd("systemctl","show",guard,"--all","--property=LoadState,ActiveState,UnitFileState",
                     check=False)
        props = dict(line.split("=",1) for line in result.stdout.splitlines() if "=" in line)
        load,active,enabled = (props.get(k) for k in ("LoadState","ActiveState","UnitFileState"))
        missing = load=="not-found" and active=="inactive"
        if (result.returncode and not (result.returncode==4 and missing)) or not load or not active:
            raise ValueError("无法核验保护服务状态")
        if not enabled and not missing:
            raise ValueError("无法核验保护服务的启动状态")
        return load,active,enabled or ""
    def disabled(status):
        return status[2] in ("disabled","") and not os.path.lexists(link)
    def disable():
        if not disabled(guard_state()):
            cmd("systemctl","disable",guard)
        if not disabled(guard_state()):
            raise ValueError("保护服务仍有启动配置")
    def verify_dependency():
        deps = cmd("systemctl","show","systemd-networkd.service","--property=Requires,After","--value").stdout.split()
        if not deps or guard in deps:
            raise ValueError("无法确认 networkd 已解除对保护服务的依赖")
    def detach():
        # Stopping a required service before reloading its consumer could stop networkd.
        remove_file(dependency)
        cmd("systemctl","daemon-reload")
        verify_dependency()
    def restore_network():
        for path in (network,envfile,shellenv):
            remove_file(path)
        if s.get("undoNetwork",True):
            cmd("networkctl","reload")
            cmd("networkctl","reconfigure",s["dev"])
    def stop():
        verify_dependency()
        if guard_state()[1]!="inactive":
            cmd("systemctl","stop",guard)
        status = guard_state()
        if status[1]!="inactive" or not disabled(status):
            raise ValueError("保护服务仍在运行或仍已启用")
    def remove_unit():
        remove_file(unit)
        cmd("systemctl","daemon-reload")
        verify_services()
    def verify_services():
        verify_dependency()
        status = guard_state()
        if status[:2]!=("not-found","inactive") or not disabled(status):
            raise ValueError("保护服务尚未完全移除")
        if cmd("systemctl","is-active","systemd-networkd.service").stdout.strip()!="active":
            raise ValueError("systemd-networkd 未运行")
        if any(os.path.lexists(path) for path in paths):
            raise ValueError("仍存在来宾部署文件")
    def table_present():
        rows = data(nft,"-j","list","tables").get("nftables")
        if not isinstance(rows,list):
            raise ValueError("无法核验 nftables 表")
        for item in rows:
            if isinstance(item,dict) and "metainfo" in item:
                continue
            table = item.get("table") if isinstance(item,dict) else None
            if not isinstance(table,dict) or not table.get("family") or not table.get("name"):
                raise ValueError("无法识别 nftables 表")
            if (table["family"],table["name"])==("inet","vmgate_guest"):
                return True
        return False
    def remove_table():
        if s is not None: verify_cable(s["dev"],True)
        verify_services()
        if table_present():
            cmd(nft,"delete","table","inet","vmgate_guest")
        if table_present():
            raise ValueError("内核中仍有 VMGate 防火墙表")
    def verify_removed():
        verify_services()
        if table_present() or os.path.lexists(receipt):
            raise ValueError("防火墙表或旧回执尚未移除")
    def cleanup():
        # Verify again even on a retry that starts at the final checkpoint.
        verify_removed()
        if any(path not in (state,policy) for path in base.iterdir()):
            raise ValueError("恢复目录含有其他文件，请先检查")
        remove_file(policy)
        remove_file(state)
        try:
            base.rmdir()
        except OSError:
            write(state,json.dumps(s),0o600)
            raise
    if s is None:
        if os.path.lexists(base):
            raise ValueError("缺少恢复记录，请检查来宾部署目录")
        verify_removed()
        print("未发现来宾部署，无需重复恢复。")
        return
    steps = {
        "receipt": lambda: remove_file(receipt),
        "disable": disable, "detach": detach, "network": restore_network,
        "stop": stop, "unit": remove_unit, "nft": remove_table, "cleanup": cleanup,
    }
    # Save the next operation before changing anything. Each operation is replayable.
    if s.get("stage")!="undoing":
        s["undoNetwork"] = s.get("stage") in ("applying","installed") or os.path.lexists(network)
    pending = s.get("undoStep") if s.get("stage")=="undoing" else "receipt"
    if pending not in steps:
        raise ValueError("无法识别恢复进度，请保留记录")
    for name,operation in steps.items():
        if pending and name!=pending:
            continue
        pending = None
        try:
            s.update(stage="undoing",undoStep=name)
            write(state,json.dumps(s),0o600)
            operation()
        except Exception as exc:
            raise RuntimeError(f"恢复未完成（{name}），请修正后重试 undo。{exc}") from exc
    print("已移除来宾保护，原网络配置将在重新配置或重启后接管。")

def main():
    if REMOVAL_ONLY != (action=="undo"):
        raise ValueError("卸载须断线后单独运行专用卸载包 sudo sh linux-remove.sh undo")
    if action not in ("freeze","install","check","update","undo"):
        print("从来宾控制台运行 sudo sh linux-setup.sh freeze | install | check | update")
        return
    if os.geteuid() != 0: raise ValueError("请使用来宾本机 root 权限")
    cfg=json.loads((kit/"gateway.json").read_text(encoding="utf-8-sig"))
    if cfg.get("guestBuild")!=GUEST_BUILD or cfg.get("guestFormat")!=2 or cfg.get("removalOnly") is not REMOVAL_ONLY:
        raise ValueError("部署文件与版本不符，请将整个压缩包解压到空目录")
    gw=ipaddress.IPv4Address(cfg["gateway"]); guest=ipaddress.IPv4Address(cfg["guest"])
    prefix=int(cfg["prefix"]);port=int(cfg["port"]);pairing=cfg["pairingId"]
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}",pairing) or not 1<=port<=65535 or not 8<=prefix<=30 or not gw.is_private or guest==gw or guest not in ipaddress.ip_network(f"{gw}/{prefix}",strict=False):
        raise ValueError("部署包地址格式错误")
    virt=cmd("systemd-detect-virt","--vm",check=False).stdout.strip()
    if virt not in {"vmware","oracle","kvm","microsoft","qemu","xen","parallels","bochs","bhyve","amazon"}:
        raise ValueError("请只在支持的虚拟机本地控制台运行")
    if not cmd("systemctl","is-active","systemd-networkd.service",check=False).stdout.strip()=="active":
        raise ValueError("仅支持由 systemd-networkd 管理的 Linux 来宾")
    nft=shutil.which("nft")
    if not nft: raise ValueError("需要来宾本机已安装 nftables 命令")
    def routes():
        return [r for af in ("-4","-6") for r in data("ip","-j",af,"route","show","table","all")
                if r.get("dst") in ("default","0.0.0.0/0","::/0")]
    def saved(updating=False):
        if base.is_symlink() or state.is_symlink() or not state.is_file():
            raise ValueError("来宾恢复路径异常，已停止")
        s=json.loads(state.read_text())
        build=read_version(s)
        if (s.get("ip")!=str(guest) or s.get("gw")!=str(gw) or s.get("port")!=port
                or (build and s["prefix"]!=prefix) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}",s.get("dev",""))):
            raise ValueError("与原先的隔离网络不同，请核对地址、端口和网卡")
        if not updating and (build!=GUEST_BUILD or s.get("bindingId")!=pairing):
            raise ValueError("请用已安装版本的配套卸载包" if REMOVAL_ONLY else "请先用本包执行 update 升级或重新配对")
        return s
    held_rules='''table inet vmgate_guest {
 chain out { type filter hook output priority -200; policy drop; oifname "lo" accept; }
 chain fwd { type filter hook forward priority -200; policy drop; }
}
'''
    def replace_live(text):
        fd,name=tempfile.mkstemp(dir=base);os.close(fd)
        try:
            tables=data(nft,"-j","list","tables")["nftables"]
            existing=any(row.get("table",{}).get("name")=="vmgate_guest" and
                         row["table"].get("family")=="inet" for row in tables)
            remove="delete table inet vmgate_guest\n" if existing else ""
            P(name).write_text(remove+text,encoding="utf-8")
            cmd(nft,"-c","-f",name);cmd(nft,"-f",name)
        finally:P(name).unlink(missing_ok=True)
    def lock_again(s):
        try:
            replace_live(held_rules)
        finally:
            write(policy,held_rules,0o600)
            s["stage"]="held";write(state,json.dumps(s),0o600)
    def verify(s, held=False):
        dev=s["dev"]
        if cmd("systemctl","is-active","vmgate-guard").stdout.strip()!="active" or cmd("systemctl","is-enabled","vmgate-guard").stdout.strip()!="enabled":
            raise ValueError("启动期防火墙未就绪")
        req=cmd("systemctl","show","systemd-networkd.service","--property=Requires","--value").stdout.split()
        if "vmgate-guard.service" not in req: raise ValueError("网络服务缺少强制防火墙依赖")
        live=data(nft,"-j","list","table","inet","vmgate_guest")["nftables"]
        chains={x["chain"]["name"]:x["chain"] for x in live if "chain" in x}
        if any(chains.get(n,{}).get("policy")!="drop" or chains[n].get("hook")!=h
               for n,h in (("out","output"),("fwd","forward"))):
            raise ValueError("防火墙默认策略未通过核对")
        rules=[x["rule"] for x in live if "rule" in x]
        if any(x["chain"]!="out" for x in rules):raise ValueError("检测到意外放行规则")
        # Compare the actual kernel expressions against a normalized expected rule list.
        def match(left,right):return {"match":{"op":"==","left":left,"right":right}}
        devmatch=lambda name:match({"meta":{"key":"oifname"}},name)
        expected=[[devmatch("lo"),{"accept":None}],[devmatch(dev),match({"payload":{"protocol":"ip","field":"saddr"}},str(guest)),match({"payload":{"protocol":"ip","field":"daddr"}},str(gw)),match({"payload":{"protocol":"tcp","field":"dport"}},port),{"accept":None}]]
        if held: expected=expected[:1]
        if [r["expr"] for r in rules] != expected: raise ValueError("防火墙允许的目标与部署配置不符")
        if held: return
        links=[d for d in data("ip","-j","link","show") if d["ifname"]!="lo"]
        if len(links)!=1 or links[0]["ifname"]!=dev:
            raise ValueError("请保持唯一的原隔离网卡")
        addresses=data("ip","-j","-4","addr","show","dev",dev)
        if not any(x.get("local")==str(guest) and x.get("prefixlen")==prefix for a in addresses for x in a["addr_info"]) or routes():
            raise ValueError("固定地址或默认路由不符")
    def export():
        try:
            write(receipt,json.dumps(dict(schema=1,installed=True,guestBuild=GUEST_BUILD,pairingId=pairing,guestIp=str(guest),
                  checkedAt=time.strftime("%Y-%m-%dT%H:%M:%SZ",time.gmtime()),
                  listenIp=str(gw),listenPort=port,platform="Linux"),indent=2))
        except OSError as exc:
            raise ValueError("网络自检通过，回执写入失败。请检查目录权限并重试 check") from exc
        print("已验证保护并导出 "+str(receipt))
    if action=="update":
        if not state.exists():
            raise ValueError("尚未部署，先断开网线并执行 freeze")
        old=saved(updating=True)
        if old.get("stage") not in ("installed","held"):
            raise ValueError("请先用原包完成保护或恢复操作，再更新来宾")
        verify_cable(old["dev"])
        if ask(f"确认宿主已锁定，原地升级或重新配对到 Guest G{GUEST_BUILD}。请输入 UPDATE: ")!="UPDATE":
            raise ValueError("已取消")
        held=old["stage"]=="held"
        try:
            verify(old,held)
        except Exception as exc:
            lock_again(old)
            raise ValueError("旧版保护复核失败，保持锁网。请先修复再更新") from exc
        if old!=saved(updating=True):
            raise ValueError("复核期间记录发生变化，已停止")
        updated=dict(old,guestBuild=GUEST_BUILD,guestFormat=2,bindingId=pairing,prefix=prefix)
        updated.pop("pairing",None)
        receipt.unlink(missing_ok=True)
        write(state,json.dumps(updated),0o600)
        try:
            actual=saved()
            verify(actual,held)
        except Exception as exc:
            lock_again(updated)
            raise ValueError("升级后复核失败，已转入全阻断，请使用本版本 install 修复") from exc
        if held:
            print("已更新配对，保持全阻断。接回原隔离网卡并执行 install。")
        else:
            export()
        return
    if action=="undo":
        s=saved() if state.exists() else None
        if s is not None: verify_cable(s["dev"],True)
        if s is not None and ask("恢复原网络权限请输入 RESTORE: ")!="RESTORE": raise ValueError("已取消")
        if s is not None:
            # The confirmation prompt can remain open across a cable change.
            verify_cable(s["dev"],True)
            if s!=saved(): raise ValueError("确认期间恢复记录发生变化，请重新核对")
        restore_guest(s,nft)
        return
    if state.exists() and saved().get("stage")=="undoing":
        raise ValueError("恢复未完成，请使用相同部署包重试 undo")
    if action=="check" or (action=="install" and state.exists() and saved().get("stage")=="installed"):
        s=saved()
        try:
            receipt.unlink(missing_ok=True)
        except OSError:
            pass  # A read-only export directory must not prevent the network audit.
        if s.get("stage")!="installed":
            verify(s,held=True);print("离线保护已生效。接通 Host-only 网卡后运行 install。");return
        try:
            verify(s)
        except Exception as exc:
            lock_again(s)
            raise ValueError("来宾复检失败，已恢复全阻断。修正后重新运行 install。"+str(exc)) from exc
        export();return
    if any(cmd("systemctl","is-active",u,check=False).stdout.strip()=="active" or
           cmd("systemctl","is-enabled",u,check=False).stdout.strip() in ("enabled","enabled-runtime")
           for u in ("NetworkManager","networking","nftables","firewalld","ufw","docker","kubelet")):
        raise ValueError("检测到其他网络或防火墙管理器，拒绝覆盖")
    if re.search(r"(?:^|\s)(ip=|root=/dev/nfs|rd.neednet=1|netroot=)",P("/proc/cmdline").read_text()):
        raise ValueError("不支持依赖网络启动的来宾")
    links=[d for d in data("ip","-j","link","show") if d["ifname"]!="lo"]
    if len(links)!=1 or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}",links[0]["ifname"]):
        raise ValueError("请只保留一张专用 Host-only 网卡")
    dev=links[0]["ifname"]
    carrier= "LOWER_UP" in links[0].get("flags",[]) or links[0].get("operstate")=="UP"
    rules=f'''table inet vmgate_guest {{
 chain out {{ type filter hook output priority -200; policy drop;
  oifname "lo" accept
  oifname "{dev}" ip saddr {guest} ip daddr {gw} tcp dport {port} accept
 }}
 chain fwd {{ type filter hook forward priority -200; policy drop; }}
}}
'''
    if state.exists():
        pending=saved()
        if pending.get("stage")=="applying":
            write(policy,held_rules,0o600); replace_live(held_rules)
            pending["stage"]="held"; write(state,json.dumps(pending),0o600)
    if action=="freeze":
        if state.exists():
            s=saved()
            if s.get("stage")=="installed":raise ValueError("已部署，请使用 check")
            if s.get("stage")=="held":
                verify(s,held=True);print("持久全阻断已经生效。现在可接通 Host-only 网卡。");return
        else:
            if base.exists() or any(p.exists() for p in paths):raise ValueError("预定配置路径已被使用，请检查恢复记录")
            if carrier:raise ValueError("请从虚拟机管理器断开网线，再执行 freeze")
            if any("table" in e for e in data(nft,"-j","list","tables")["nftables"]):raise ValueError("来宾已有 nftables 表，拒绝覆盖")
            if ask(f"将对 {dev} 设置持久全阻断。继续请输入 APPLY: ")!="APPLY":raise ValueError("已取消")
            base.mkdir(mode=0o700)
            s=dict(guestFormat=2,guestBuild=GUEST_BUILD,bindingId=pairing,prefix=prefix,ip=str(guest),gw=str(gw),port=port,dev=dev,stage="snapshot")
            write(state,json.dumps(s),0o600)
        if carrier or dev!=s["dev"]:raise ValueError("离线锁定核验前请断开原来宾的虚拟网线")
        receipt.unlink(missing_ok=True)
        write(policy,held_rules,0o600)
        write(unit,f"[Unit]\nDescription=VMGate guest egress firewall\nDefaultDependencies=no\nAfter=local-fs.target\nBefore=network-pre.target systemd-networkd.service\n[Service]\nType=oneshot\nExecStart={nft} -f {policy}\nRemainAfterExit=yes\n[Install]\nWantedBy=network-pre.target\n")
        write(dependency,"[Unit]\nRequires=vmgate-guard.service\nAfter=vmgate-guard.service\n")
        cmd("systemctl","daemon-reload");cmd("systemctl","enable","--now","vmgate-guard.service")
        verify(s,held=True)
        s["stage"]="held";write(state,json.dumps(s),0o600)
        print("持久全阻断已生效。现在可接通 Host-only 网卡并运行 install。");return
    if not state.exists():raise ValueError("请先断开虚拟网线运行 freeze，再接线运行 install")
    s=saved()
    if s.get("stage")!="held" or s["dev"]!=dev:raise ValueError("离线保护阶段尚未通过，请保持断线并完成 freeze")
    verify(s,held=True)
    if not carrier or routes():raise ValueError("全阻断保持有效；请接上唯一 Host-only 网卡，确认没有默认路由，再次执行 install")
    write(network,f"[Match]\nName={dev}\n[Network]\nDHCP=no\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nAddress={guest}/{prefix}\n")
    proxy=f"http://{gw}:{port}"
    env=f"http_proxy={proxy}\nhttps_proxy={proxy}\nHTTP_PROXY={proxy}\nHTTPS_PROXY={proxy}\n"
    write(envfile,env);write(shellenv,"".join("export "+l+"\n" for l in env.splitlines()))
    cmd("networkctl","reload");cmd("networkctl","reconfigure",dev)
    try:
        for i in range(12):
            ips=data("ip","-j","-4","addr","show","dev",dev)
            if any(x.get("local")==str(guest) for a in ips for x in a["addr_info"]) and not routes():break
            time.sleep(1)
        else:raise ValueError("固定地址或路由未就绪；全阻断继续有效")
        s["stage"]="applying";write(state,json.dumps(s),0o600)
        replace_live(rules)
        verify(s)
        write(policy,rules,0o600)
        s["stage"]="installed";write(state,json.dumps(s),0o600)
    except BaseException:
        lock_again(s)
        raise
    export()
if __name__=="__main__":
    try:
        import fcntl
        if os.geteuid()!=0: raise ValueError("请使用来宾本机 root 权限")
        with open("/run/vmgate-guest-setup.lock","a") as handle:
            fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
            main()
    except Exception as e: sys.exit("VMGate: "+str(e))
PY
