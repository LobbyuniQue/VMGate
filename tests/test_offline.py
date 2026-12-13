"""Exercise the two-phase Linux guest installer against a fake kernel and networkd."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from deploy.kit import HERE, GUEST_BUILD


class OfflineGuestTests(unittest.TestCase):
    def test_offline_freeze_precedes_any_receipt_or_allowance(self):
        code=(HERE/"linux-setup.sh").read_text(encoding="utf-8").split("<<'PY'\n",1)[1].rsplit("\nPY\n",1)[0]
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            root=Path(directory)
            kit=root/"kit";kit.mkdir()
            (kit/"gateway.json").write_text(json.dumps(dict(gateway="192.168.163.1",guest="192.168.163.20",prefix=24,port=18443,pairingId="test",guestFormat=2,guestBuild=GUEST_BUILD,removalOnly=False)))
            ns={"__name__":"isolated"}
            with patch.object(sys,"argv",["test",str(kit),"freeze"]):
                exec(compile(code,"linux-setup.sh","exec"),ns)
            base=root/"vmgate"
            ns.update(base=base,state=base/"state.json",policy=base/"egress.nft")
            for key in ("unit","dependency","network","envfile","shellenv"):ns[key]=root/key
            ns["paths"]=[ns[k] for k in ("unit","dependency","network","envfile","shellenv")]
            cmdline=root/"cmdline";cmdline.write_text("quiet",encoding="utf-8")
            ns["P"]=lambda p: cmdline if p=="/proc/cmdline" else Path(p)
            ns["os"]=Mock(wraps=os)
            ns["os"].geteuid=Mock(return_value=0)
            ns["shutil"]=Mock();ns["shutil"].which.return_value="nft"
            ns["ask"]=lambda _: "APPLY"
            carrier=True
            mode=None
            trusted_unit=True
            def cmd(*a,check=True):
                nonlocal mode
                a=tuple(map(str,a))
                out=""
                if a[:1]==("systemd-detect-virt",):out="vmware"
                if a[:2]==("systemctl","is-active"):
                    out="active" if a[2] in ("systemd-networkd.service","vmgate-guard") else "inactive"
                if a[:2]==("systemctl","is-enabled"):out="enabled" if a[2]=="vmgate-guard" and trusted_unit else "disabled"
                if a[:2]==("systemctl","show"):out="vmgate-guard.service"
                if a[:3]==("systemctl","enable","--now"):mode="frozen"
                if a[:2]==("nft","-f"):mode="ready" if "tcp dport" in Path(a[2]).read_text() else "frozen"
                return types.SimpleNamespace(stdout=out,returncode=0)
            def data(*a):
                if a[:3]==("ip","-j","link"):return [{"ifname":"lo"},{"ifname":"eth0","flags":["LOWER_UP"] if carrier else []}]
                if a[:4]==("ip","-j","-4","addr"):return [{"addr_info":[{"local":"192.168.163.20","prefixlen":24}]}]
                if a[:1]==("ip",):return []
                if a[-1]=="tables":return {"nftables":[]}
                def match(left,right):return {"match":{"op":"==","left":left,"right":right}}
                def dev(name):return match({"meta":{"key":"oifname"}},name)
                def payload(proto,field,right):return match({"payload":{"protocol":proto,"field":field}},right)
                rows=[{"chain":{"name":n,"hook":h,"policy":"drop"}} for n,h in (("out","output"),("fwd","forward"))]
                rows.append({"rule":{"chain":"out","expr":[dev("lo"),{"accept":None}]}})
                if mode=="ready":
                    rows.append({"rule":{"chain":"out","expr":[dev("eth0"),payload("ip","saddr","192.168.163.20"),payload("ip","daddr","192.168.163.1"),payload("tcp","dport",18443),{"accept":None}]}})
                return {"nftables":rows}
            ns["cmd"]=cmd;ns["data"]=data
            def run(action):
                ns["action"]=action;ns["main"]()
            with self.assertRaises(ValueError):run("install")
            with self.assertRaises(ValueError):run("freeze")
            self.assertFalse(base.exists())
            carrier=False
            run("freeze")
            self.assertEqual(mode,"frozen")
            self.assertFalse(ns["receipt"].exists())
            with self.assertRaises(ValueError):run("install")
            carrier=True
            trusted_unit=False
            with self.assertRaises(ValueError):run("install")
            self.assertFalse(ns["receipt"].exists())
            trusted_unit=True
            run("install")
            self.assertEqual(mode,"ready")
            self.assertEqual(json.loads(ns["receipt"].read_text())["pairingId"],"test")
            self.assertTrue(json.loads(ns["receipt"].read_text())["checkedAt"].endswith("Z"))
            original_write = ns["write"]
            def readonly_export(path,*args):
                if path == ns["receipt"]:
                    raise PermissionError("read-only")
                original_write(path,*args)
            with patch.dict(ns, write=readonly_export), self.assertRaisesRegex(ValueError, "回执写入失败"):
                run("check")
            self.assertEqual(mode,"ready")
            self.assertEqual(json.loads(ns["state"].read_text())["stage"],"installed")
            run("check")
            trusted_unit=False
            with self.assertRaisesRegex(ValueError,"已恢复全阻断"):
                run("check")
            self.assertFalse(ns["receipt"].exists())
            self.assertEqual(mode,"frozen")
            self.assertEqual(json.loads(ns["state"].read_text())["stage"],"held")
            trusted_unit=True
            run("install")
            self.assertEqual(mode,"ready")
            self.assertTrue(ns["receipt"].exists())
            # A legacy record and G1 can be adopted on the verified link,
            # never by replacing the original network baseline.
            current=json.loads(ns["state"].read_text())
            self.assertEqual(current["guestBuild"],GUEST_BUILD)
            legacy=dict(current,pairing="old")
            for field in ("guestBuild","guestFormat","bindingId","prefix"):legacy.pop(field)
            ns["state"].write_text(json.dumps(legacy))
            with self.assertRaisesRegex(ValueError,"update"):
                run("install")
            with self.assertRaisesRegex(ValueError,"取消"):
                run("update")
            self.assertEqual(json.loads(ns["state"].read_text()),legacy)
            ns["ask"]=lambda _:"UPDATE"
            run("update")
            saved=json.loads(ns["state"].read_text())
            self.assertEqual(saved,current)
            self.assertNotIn("pairing",saved)
            self.assertEqual(json.loads(ns["receipt"].read_text())["guestBuild"],GUEST_BUILD)
            for version in range(1,GUEST_BUILD):
                ns["state"].write_text(json.dumps(dict(current,guestBuild=version,bindingId="other")))
                run("update")
                self.assertEqual(json.loads(ns["state"].read_text()),current)
            with self.assertRaisesRegex(ValueError,"卸载"):
                run("undo")
            future=dict(current,guestBuild=GUEST_BUILD+1)
            ns["state"].write_text(json.dumps(future))
            for action in ("freeze","check","install","update"):
                with self.assertRaisesRegex(ValueError,"旧版"):
                    run(action)
                self.assertEqual(json.loads(ns["state"].read_text()),future)
            self.assertEqual(mode,"ready")
