"""VMware DHCP diagnostics and adapter identities, without host configuration access."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deploy import kit


CONFIG = dict(interfaceAlias="VMnet1", listenIp="192.168.163.1", guestIp="192.168.163.20",
              listenPort=18443, prefixLength=24)
SCOPE = """subnet 192.168.163.0 netmask 255.255.255.0 {
    range 192.168.163.128 192.168.163.254;
    # fixed-address 192.168.163.20;
}
"""


@unittest.skipUnless(os.name == "nt", "Windows PowerShell VMware host checks")
class HostDhcpTest(unittest.TestCase):
    def fixture(self, *cases):
        script = (kit.HERE / "host.ps1").read_text(encoding="utf-8-sig")
        source = (script[script.index("function Check("):script.index("function Inventory")]
                  + script[script.index("function NumberFor("):script.index("function Baseline(")]
                  + "\nfunction CheckAdapter($a){\n"
                  + script[script.index(" if($a.platform -eq 'VMware')"):script.index(" try{\n  $sharing=")]
                  + "\n}\n")
        # Only the DHCP branch and the row formatter run. No access to the registry,
        # files or real interfaces, even if a fixture function is accidentally omitted.
        for command in ("Get-Item", "Get-Content", "Get-NetIPAddress", "Join-Path"):
            source = source.replace(command, "Mock" + command)
        ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
        run = subprocess.run(
            [str(ps), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", FIXTURE],
            env={**os.environ, "VMGATE_TEST_SOURCE": source, "VMGATE_TEST_CASES": json.dumps(cases),
                 "VMGATE_LOCAL_REQUEST": json.dumps(kit._guest(CONFIG))},
            capture_output=True, timeout=30,
        )
        self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", errors="replace"))
        rows = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual(len(rows), len(cases))
        return rows

    def translated(self, row, failure="Host isolation incomplete"):
        result = {"ok": row["lease"]["ok"], "checks": [row["lease"]],
                  "message": failure if not row["lease"]["ok"] else "Host isolation verified"}
        response = subprocess.CompletedProcess([], 0, json.dumps(result).encode())
        with patch.object(kit.subprocess, "run", return_value=response):
            return kit.audit_host(CONFIG)

    def test_moved_program_recommends_repair_without_exposing_paths(self):
        for key in ("ruleGateway", "ruleDNS"):
            result = self.translated({"lease": dict(id=key, ok=False, reason="programMismatch")})
            item = result["checks"][0]
            self.assertEqual(item["detail"], result["message"])
            self.assertIn("安装位置", item["detail"])
            self.assertIn("断开虚拟网线", item["detail"])

    def test_pool_reservation_and_success(self):
        inside = SCOPE.replace("192.168.163.128", "192.168.163.20")
        reserved = "host example { fixed-address 192.168.163.22, 192.168.163.20; }"
        cases = [(inside, "inPool", "位于"), (SCOPE + reserved, "reserved", "已有"),
                 (inside + reserved, "inPoolAndReserved", "已有"), (SCOPE, "outsidePool", "未被预留")]
        rows = self.fixture(*(dict(text=text) for text, _, _ in cases))
        for row, (_, reason, message) in zip(rows, cases):
            with self.subTest(reason=reason):
                result = self.translated(row)
                item = result["checks"][0]
                self.assertEqual(item["reason"], reason)
                self.assertEqual(item["ok"], reason == "outsidePool")
                self.assertIn(message, item["detail"])
                self.assertIn("192.168.163.20", item["detail"])
                self.assertIn("192.168.163.254", item["detail"])
                if not result["ok"]:
                    self.assertIn(message, result["message"])

    def test_second_pool_upper_bound_and_harden_message(self):
        both = SCOPE.replace("}", "range dynamic-bootp 192.168.163.10 192.168.163.20; }")
        bad, good = self.fixture(dict(text=both), dict(text=both.replace(".20;", ".19;")))
        failure = "Fix the failed Host-only, sharing or firewall checks before applying"
        result = self.translated(bad, failure)
        self.assertFalse(result["ok"])
        self.assertIn("192.168.163.10-192.168.163.20", result["message"])
        self.assertTrue(self.translated(good)["ok"])
        self.assertEqual(self.translated(bad, "Other failure")["message"], "Other failure")

    def test_unreadable_or_inconsistent_configuration_never_passes(self):
        cases = [
            dict(fault="missing-key"), dict(fault="missing-value"), dict(fault="read-file"),
            dict(text=SCOPE + SCOPE), dict(text=SCOPE.replace("255.255.255.0", "255.255.0.0")),
            dict(text=SCOPE.replace("128", "255")), dict(text=SCOPE.replace("128", "garbage")),
            dict(text=SCOPE.replace("}", "range 1.2.3.4; }")), dict(text=SCOPE + "fixed-address invalid;"),
        ]
        stages = ("settings", "settings", "file", "subnet", "subnet", "ranges", "ranges", "ranges", "reservations")
        for row, stage in zip(self.fixture(*cases), stages):
            result = self.translated(row)
            item = result["checks"][0]
            self.assertFalse(item["ok"], item)
            self.assertEqual(item["reason"], "readFailed")
            self.assertEqual(item["stage"], stage)
            self.assertIn("无法", item["detail"])
            self.assertNotIn("raw-path", str(result))

    def test_explicitly_disabled_and_guid_validation(self):
        guid = "84B41C26-B7B3-4845-9D85-E312615C9761"
        rows = self.fixture(*(dict(guid=value, fault="disabled") for value in (
            "{" + guid + "}", "", "invalid", "00000000-0000-0000-0000-000000000000")))
        self.assertEqual(rows[0]["interfaces"][0]["guid"], guid.lower())
        for row in rows[1:]:
            self.assertEqual(row["interfaces"], [])
        item = self.translated(rows[0])["checks"][0]
        self.assertTrue(item["ok"])
        self.assertIn("关闭", item["detail"])


FIXTURE = r"""
$ErrorActionPreference='Stop'
$c=$env:VMGATE_LOCAL_REQUEST | ConvertFrom-Json
. ([scriptblock]::Create($env:VMGATE_TEST_SOURCE))
function MockGet-NetIPAddress {[pscustomobject]@{AddressState='Preferred';IPAddress=$c.gateway;PrefixLength=24}}
function MockJoin-Path {'mock'}
function MockGet-Content {
 if($case.fault -eq 'read-file'){throw 'raw-path: access denied'}
 $case.text
}
function MockGet-Item {
 $key=[pscustomobject]@{}
 $key|Add-Member ScriptMethod OpenSubKey {if($case.fault -ne 'missing-key'){return $this}}
 $key|Add-Member ScriptMethod GetValue {
  if($case.fault -eq 'missing-value'){return $args[1]}
  if($case.fault -eq 'disabled'){return 0}
  return 1
 }
 $key|Add-Member ScriptMethod Close {}
 $key
}
foreach($case in (ConvertFrom-Json $env:VMGATE_TEST_CASES)){
 $checks=New-Object Collections.Generic.List[object]
 $a=[pscustomobject]@{Name='VMnet1';InterfaceGuid=$case.guid;ifIndex=1;Status='Up';device='vmnet1';platform='VMware'}
 CheckAdapter $a
 [pscustomobject]@{lease=$checks[0];interfaces=@(Rows $a 'vmnet1' $true 'VMware')}|ConvertTo-Json -Compress -Depth 7
}
"""
