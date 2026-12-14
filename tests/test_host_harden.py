"""Run host policy changes in Windows PowerShell against isolated in-memory stores."""
import json
import os
from pathlib import Path
import re
import subprocess
import unittest


HOST = Path(__file__).resolve().parents[1] / "deploy" / "host.ps1"


@unittest.skipUnless(os.name == "nt", "Windows PowerShell host deployment")
class HostHardenTest(unittest.TestCase):
    def run_fixture(self, fault, *modes):
        source = HOST.read_text(encoding="utf-8-sig")
        # Omit inventory and baseline entirely. Rename every networking cmdlet so a
        # missing mock can never fall through to a real PowerShell networking module.
        source = source[:source.index("function Rows(")] + source[source.index("function Forwarding("):]
        source = re.sub(r"\b(\w+-Net\w+)\b", r"Mock\1", source).replace(";exit", ";return")
        self.assertNotRegex(source, r"\b(?!Mock)\w+-Net")
        request = dict(alias="VMnet1", id="test", guest="192.168.163.20", prefix=24,
                       gateway="192.168.163.1", port=18443, program=r"C:\Test\gateway.exe")
        if fault == "web" or fault.startswith("web-"):
            request.update(webGuest=True, expectedAdapterGuid="1e58eac0-18b9-4008-a880-d503454e02ee")
        if fault == "recreated":
            request["expectedAdapterGuid"] = "c598d1aa-d903-4496-83de-5eb2ec17c503"
        ps = Path(os.environ["SystemRoot"], "System32/WindowsPowerShell/v1.0/powershell.exe")
        run = subprocess.run(
            [str(ps), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", FIXTURE],
            env={**os.environ, "VMGATE_LOCAL_REQUEST": json.dumps(request),
                 "VMGATE_TEST_SOURCE": source, "VMGATE_TEST_FAULT": fault,
                 "VMGATE_TEST_MODES": ",".join(modes)},
            capture_output=True, timeout=60,
        )
        self.assertEqual(run.returncode, 0, run.stderr.decode("utf-8", errors="replace"))
        rows = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual(len(rows), len(modes))
        for row in rows:
            row["checks"] = {item["id"]: item for item in row["result"]["checks"]}
        return rows

    def owners(self, step):
        deployment = dict(step["result"]["deployment"])
        rules = deployment.pop("rules")
        self.assertEqual(deployment, dict(
            guid="1e58eac0-18b9-4008-a880-d503454e02ee", alias="VMnet1", gateway="192.168.163.1",
            guest="192.168.163.20", port=18443, prefix=24, id="test"))
        self.assertEqual([r["name"] for r in rules],
                         ["VMGate-test-" + tag for tag in ("TCP", "UDP", "Gateway", "Guard")])
        return [r["owner"] for r in rules]

    def test_deployment_snapshot_tracks_final_state_without_extra_audit_queries(self):
        before, applied, audit, undo = self.run_fixture("", "Audit", "Harden", "Audit", "Undo")
        self.assertEqual(self.owners(before), ["absent"] * 4)
        for step in applied, audit:
            self.assertTrue(step["result"]["ok"], step)
            self.assertEqual(self.owners(step), ["managed"] * 3 + ["absent"])
        for step in before, audit:
            self.assertEqual(step["writes"], [])
            self.assertEqual(len([r for r in step["reads"] if not r.startswith("forwarding:")]), 8)
        self.assertTrue(undo["result"]["ok"])
        self.assertEqual(undo["result"]["operation"], "undo-host")
        self.assertEqual(self.owners(undo), ["absent"] * 4)
        self.assertEqual(undo["writes"], ["remove:Gateway", "remove:TCP", "remove:UDP"])
        self.assertEqual(set(undo["reads"][-8:]), {
            f"{tag}:{store}" for tag in ("TCP", "UDP", "Gateway", "Guard")
            for store in ("ActiveStore", "PersistentStore")
        })

    def test_g7_distinct_web_rules_and_cleanup(self):
        applied, audit, undo = self.run_fixture("web", "Harden", "Audit", "Undo")
        for row in applied, audit, undo:
            self.assertTrue(row["result"]["ok"], row["result"])
            names = [rule["name"] for rule in row["result"]["deployment"]["rules"]]
            self.assertEqual(set(names), {"VMGate-G7-test-" + tag
                                         for tag in ("TCP", "UDP", "Gateway", "DNS", "Guard")})
        self.assertEqual(audit["ruleCount"], 4)
        self.assertEqual(audit["writes"], [])
        self.assertEqual([r for r in audit["reads"] if not r.startswith("forwarding:")],
                         ["batch:ActiveStore", "batch:PersistentStore",
                          "Guard:ActiveStore", "Guard:PersistentStore"])
        self.assertIn("53,80,443", audit["checks"]["ruleGateway"]["detail"])
        self.assertTrue(audit["checks"]["ruleDNS"]["detail"].endswith("/ 53"))
        self.assertEqual(undo["ruleCount"], 0)

    def test_moved_runtime_requires_explicit_guarded_repair(self):
        for fault in ("moved", "web-moved"):
            with self.subTest(fault=fault):
                original, audit, repair, verify = self.run_fixture(fault, "Harden", "Audit", "Harden", "Audit")
                self.assertTrue(original["result"]["ok"])
                self.assertFalse(audit["result"]["ok"])
                self.assertEqual(audit["writes"], [])
                failures = {k: v.get("reason") for k, v in audit["checks"].items() if not v["ok"]}
                expected = {"ruleGateway": "programMismatch"}
                if fault == "web-moved":
                    expected["ruleDNS"] = "programMismatch"
                self.assertEqual(failures, expected)
                self.assertNotIn("gateway.exe", json.dumps(audit["result"]))
                self.assertTrue(repair["result"]["ok"], repair)
                self.assertRegex(repair["writes"][0], r"^add:.*Guard$")
                self.assertRegex(repair["writes"][-1], r"^remove:.*Guard$")
                self.assertFalse(any(w.endswith(("TCP", "UDP")) for w in repair["writes"]))
                self.assertTrue(verify["result"]["ok"])
                self.assertEqual(verify["writes"], [])

    def test_g7_audit_requires_complete_verified_rules_and_fresh_guard(self):
        for fault in ("missing", "duplicate", "read-failed", "changed-port", "guard"):
            with self.subTest(fault=fault):
                applied, audit = self.run_fixture("web-" + fault, "Harden", "Audit")
                self.assertTrue(applied["result"]["ok"], applied)
                self.assertFalse(audit["result"]["ok"], audit)
                self.assertEqual(audit["writes"], [])
                check = "ready" if fault == "guard" else "ruleDNS"
                self.assertFalse(audit["checks"][check]["ok"])
                self.assertEqual(audit["reads"][-2:], ["Guard:ActiveStore", "Guard:PersistentStore"])

    def test_undo_needs_confirmed_absence_in_both_stores(self):
        for fault in ("undo-active", "undo-persistent", "undo-read-failed"):
            with self.subTest(fault=fault):
                applied, undo = self.run_fixture(fault, "Harden", "Undo")
                self.assertTrue(applied["result"]["ok"], applied)
                self.assertFalse(undo["result"]["ok"], undo)
                self.assertEqual(undo["result"]["operation"], "undo-host")
                self.assertEqual(self.owners(undo), ["absent", "absent", "unknown", "absent"])
                self.assertIn("both policy stores", undo["result"]["message"])

    def test_undo_preflights_all_scopes_and_owners_before_first_removal(self):
        for fault in ("undo-port", "undo-target", "undo-interface", "undo-foreign", "undo-duplicate"):
            with self.subTest(fault=fault):
                applied, undo = self.run_fixture(fault, "Harden", "Undo")
                self.assertTrue(applied["result"]["ok"], applied)
                self.assertFalse(undo["result"]["ok"], undo)
                self.assertEqual(undo["writes"], [])
                self.assertEqual(undo["ruleCount"], 3)

    def test_repeated_undo_is_read_only_if_already_absent(self):
        applied, undo, again = self.run_fixture("equivalent", "Harden", "Undo", "Undo")
        self.assertTrue(applied["result"]["ok"])
        for step in undo, again:
            self.assertTrue(step["result"]["ok"], step)
            self.assertEqual(self.owners(step), ["absent"] * 4)
        self.assertEqual(again["writes"], [])

    def test_recreated_adapter_rejected_before_any_maintenance_write(self):
        for mode in "Harden", "Undo":
            with self.subTest(mode=mode):
                bad, = self.run_fixture("recreated", mode)
                self.assertFalse(bad["result"]["ok"])
                self.assertIn("identity changed", bad["result"]["message"])
                self.assertEqual(bad["writes"], [])

    def test_deployment_skips_unverified_adapter_and_reports_blocked_harden(self):
        for fault in ("no-adapter", "unverified-adapter"):
            with self.subTest(fault=fault):
                bad, = self.run_fixture(fault, "Harden")
                self.assertFalse(bad["result"]["ok"])
                self.assertNotIn("deployment", bad["result"])
                self.assertEqual(bad["writes"], [])
        blocked, = self.run_fixture("unrelated-failure", "Harden")
        self.assertFalse(blocked["result"]["ok"])
        self.assertEqual(self.owners(blocked), ["absent"] * 4)
        self.assertEqual(blocked["writes"], [])

    def test_mixed_ownership_and_query_failures_are_never_managed(self):
        for fault, owners in (
            ("foreign", ["foreign", "foreign", "foreign", "foreign"]),
            ("unknown", ["unknown", "unknown", "unknown", "unknown"]),
        ):
            with self.subTest(fault=fault):
                audit, = self.run_fixture(fault, "Audit")
                self.assertFalse(audit["result"]["ok"])
                self.assertEqual(self.owners(audit), owners)
                self.assertEqual(audit["writes"], [])

    def test_forwarding_mismatch_holds_until_retry_then_undo(self):
        bad, audit, retry, again, undo = self.run_fixture(
            "persistent-enabled", "Harden", "Audit", "Harden", "Harden", "Undo")
        for step in (bad, audit):
            self.assertFalse(step["result"]["ok"])
            self.assertEqual(self.owners(step), ["managed"] * 4)
            self.assertTrue(step["held"])
            self.assertFalse(step["checks"]["ready"]["ok"])
            self.assertIn("PersistentStore", step["checks"]["forwarding"]["detail"])
            self.assertIn("IPv4=Enabled", step["checks"]["forwarding"]["detail"])
        self.assertEqual(audit["writes"], [])
        for step in (retry, again):
            self.assertTrue(step["result"]["ok"], step)
            self.assertFalse(step["held"])
            self.assertEqual(step["ruleCount"], 3)
            self.assertIn("forwarding:PersistentStore", step["beforeRelease"])
            self.assertIn("Gateway:ActiveStore", step["beforeRelease"])
            self.assertIn("Gateway:PersistentStore", step["beforeRelease"])
        self.assertTrue(undo["result"]["ok"])
        self.assertEqual(undo["ruleCount"], 0)
        self.assertEqual(undo["active"], "Disabled")

    def test_rule_mismatch_in_either_store_keeps_guard(self):
        for store in ("ActiveStore", "PersistentStore"):
            with self.subTest(store=store):
                bad, audit, retry = self.run_fixture(store, "Harden", "Audit", "Harden")
                for step in (bad, audit):
                    self.assertFalse(step["result"]["ok"])
                    self.assertTrue(step["held"])
                    self.assertFalse(step["checks"]["ruleTCP"]["ok"])
                    self.assertIn(store, step["checks"]["ruleTCP"]["detail"])
                self.assertEqual(audit["writes"], [])
                self.assertTrue(retry["result"]["ok"], retry)

    def test_ineffective_guard_stops_before_policy_changes(self):
        bad, = self.run_fixture("ineffective-guard", "Harden")
        self.assertFalse(bad["result"]["ok"])
        self.assertEqual(bad["writes"], ["add:Guard"])
        self.assertIn("ActiveStore", bad["result"]["message"])

    def test_partial_write_error_requires_explicit_retry(self):
        bad, retry = self.run_fixture("write-failed", "Harden", "Harden")
        self.assertFalse(bad["result"]["ok"])
        self.assertTrue(bad["held"])
        self.assertIn("write failed", bad["result"]["message"])
        self.assertTrue(bad["checks"]["ruleGateway"]["ok"])
        self.assertTrue(retry["result"]["ok"], retry)

    def test_failed_forwarding_query_keeps_guard(self):
        for fault, detail in (("read-failed", "PersistentStore = read failed"),
                              ("missing-active", "IPv4=missing")):
            with self.subTest(fault=fault):
                bad, retry = self.run_fixture(fault, "Harden", "Harden")
                self.assertFalse(bad["result"]["ok"])
                self.assertTrue(bad["held"])
                self.assertIn(detail, bad["checks"]["forwarding"]["detail"])
                self.assertTrue(retry["result"]["ok"], retry)

    def test_missing_persistent_family_and_equivalent_filters(self):
        applied, audit = self.run_fixture("equivalent", "Harden", "Audit")
        for step in (applied, audit):
            self.assertTrue(step["result"]["ok"], step)
            self.assertFalse(step["held"])
            self.assertIn("PersistentStore", step["checks"]["forwarding"]["detail"])
        self.assertEqual(audit["writes"], [])


FIXTURE = r"""
$ErrorActionPreference='Stop'
function Inventory {
 if($mock.fault -eq 'no-adapter'){return}
 [pscustomobject]@{alias='VMnet1';platform='VMware';device='vmnet1';ip='192.168.163.1';index=7;hostOnly=($mock.fault -ne 'unverified-adapter')
  guid='1e58eac0-18b9-4008-a880-d503454e02ee';prefix=24;up=$true}
}
function Baseline($a){
 Check adapter 'Adapter' $a.hostOnly 'mock'
 if($mock.fault -eq 'unrelated-failure'){Check ics 'Sharing' $false 'mock'}
}
$stores='ActiveStore','PersistentStore'
$mock=@{
 fault=$env:VMGATE_TEST_FAULT;rules=@{ActiveStore=@{};PersistentStore=@{}}
 forward=@{ActiveStore='Enabled';PersistentStore='Enabled'}
}
function MockGet-NetIPInterface($InterfaceIndex,$PolicyStore){
 if($InterfaceIndex -ne 7){throw 'wrong interface'}
 $mock.reads+="forwarding:$PolicyStore"
 if($mock.fault -eq 'read-failed' -and $PolicyStore -eq 'PersistentStore'){throw 'read failed'}
 [pscustomobject]@{AddressFamily='IPv6';Forwarding='Disabled'}
 if($mock.fault -eq 'missing-active' -and $PolicyStore -eq 'ActiveStore'){return}
 if($mock.forward[$PolicyStore]){
  [pscustomobject]@{AddressFamily='IPv4';Forwarding=$mock.forward[$PolicyStore]}
 }
}
function MockSet-NetIPInterface($InterfaceIndex,$AddressFamily,$Forwarding){
 if($InterfaceIndex -ne 7 -or $Forwarding -ne 'Disabled'){throw 'unexpected forwarding change'}
 $mock.reads=@()
 $mock.writes+="set:$AddressFamily"
 if($AddressFamily -eq 'IPv4'){
  $mock.forward.ActiveStore=$Forwarding
  if($mock.fault -eq 'equivalent'){$mock.forward.PersistentStore=$null}
  elseif($mock.fault -ne 'persistent-enabled'){$mock.forward.PersistentStore=$Forwarding}
 }
}
function MockGet-NetFirewallRule($Name,$PolicyStore='PersistentStore'){
 if($Name -is [array]){
  $expected=@('TCP','UDP','Gateway','DNS') | ForEach-Object {'VMGate-G7-test-'+$_}
  if($Mode -ne 'Audit' -or (Compare-Object $expected $Name)){throw 'unexpected grouped request'}
  $mock.reads+="batch:$PolicyStore"
  $rules=@($Name | ForEach-Object {$mock.rules[$PolicyStore][$_]})
  if($PolicyStore -eq 'PersistentStore'){
   switch($mock.fault){
    'web-read-failed' {throw 'read failed'}
    'web-missing' {return $rules[0..2]}
    'web-duplicate' {return $rules[0,1,2,2]}
    'web-changed-port' {$rules[3].LocalPort='54'}
   }
  }
  return $rules[3,2,1,0]
 }
 $mock.reads+=(($Name -replace '^VMGate-(G7-)?test-','')+':'+$PolicyStore)
 if($Mode -eq 'Audit' -and $mock.fault -eq 'web-guard' -and $PolicyStore -eq 'ActiveStore' -and
    $Name -eq 'VMGate-G7-test-Guard'){return [pscustomobject]@{Name=$Name}}
 if($Name -eq 'VMGate-test-Gateway' -and $PolicyStore -eq 'ActiveStore' -and
    $mock.fault -eq 'undo-read-failed' -and $mock.writes -contains 'remove:UDP'){throw 'read failed'}
 if($mock.fault -eq 'undo-duplicate' -and $Name -eq 'VMGate-test-UDP' -and
    $PolicyStore -eq 'PersistentStore' -and $mock.inUndo){
  return $mock.rules[$PolicyStore][$Name],$mock.rules[$PolicyStore][$Name]
 }
 if($mock.fault -in 'unknown','foreign'){
  $tag=$Name.Substring(12)
  $rule=[pscustomobject]@{Name=$Name;Group='VMGate managed guest boundary';PolicyStoreSourceType='Local'}
  if($mock.fault -eq 'foreign'){
   if(($tag -eq 'TCP' -and $PolicyStore -eq 'ActiveStore') -or
      ($tag -eq 'UDP' -and $PolicyStore -eq 'PersistentStore') -or $tag -eq 'Guard'){$rule.Group='Other'}
   if($tag -eq 'Gateway'){$rule.PolicyStoreSourceType='GroupPolicy'}
  }else{
   if($tag -eq 'TCP' -and $PolicyStore -eq 'ActiveStore'){throw 'read failed'}
   if($tag -eq 'UDP' -and $PolicyStore -eq 'ActiveStore'){return}
   if($tag -eq 'Gateway' -and $PolicyStore -eq 'PersistentStore'){return $rule,$rule}
   if($tag -eq 'Guard' -and $PolicyStore -eq 'PersistentStore'){throw 'access denied'}
  }
  return $rule
 }
 if($mock.rules[$PolicyStore][$Name]){return $mock.rules[$PolicyStore][$Name]}
 throw [System.Management.Automation.ErrorRecord]::new(
  [Exception]::new('missing rule'),'missing',[System.Management.Automation.ErrorCategory]::ObjectNotFound,$Name)
}
function MockNew-NetFirewallRule($Name,$DisplayName,$Group,$Direction,$Enabled,$Profile,$InterfaceAlias,
  $Protocol,$LocalPort,$LocalAddress,$RemoteAddress,$Program,$Action,$PolicyStore){
 if($PolicyStore -ne 'PersistentStore'){throw 'wrong policy store'}
 $tag=$Name.Substring(12)
 $mock.reads=@()
 $mock.writes+="add:$tag"
 foreach($st in $stores){
  $rule=[pscustomobject]@{
   Name=$Name;Group=$Group;Direction=$Direction;Enabled=$Enabled;Profile=$Profile
   InterfaceAlias=$InterfaceAlias;Protocol=$Protocol;LocalPort=$LocalPort;RemotePort='Any'
   LocalAddress=$LocalAddress;RemoteAddress=$RemoteAddress;Program=$Program;Action=$Action;Service='Any'
  }
  if($tag -eq 'Guard' -and $mock.fault -eq 'ineffective-guard' -and $st -eq 'ActiveStore'){$rule.Enabled='False'}
  if($tag -eq 'TCP' -and $mock.fault -eq $st){$rule.LocalPort='1-1024'}
  if($mock.fault -eq 'equivalent'){
   $rule.Protocol=if($Protocol -eq 'TCP'){6}else{17}
   $rule.RemoteAddress+='/32'
   if($tag -eq 'TCP'){$rule.LocalPort='18444-65535,1-18442'}
  }
  $mock.rules[$st][$Name]=$rule
 }
 if($tag -eq 'Gateway' -and $mock.fault -eq 'write-failed'){throw 'write failed'}
}
function MockGet-NetFirewallPortFilter {process{$_}}
function MockGet-NetFirewallAddressFilter {process{$_}}
function MockGet-NetFirewallInterfaceFilter {process{$_}}
function MockGet-NetFirewallApplicationFilter {process{$_}}
function MockGet-NetFirewallServiceFilter {process{$_}}
function MockRemove-NetFirewallRule {
 process{
  $mock.writes+=('remove:'+$_.Name.Substring(12))
  if($_.Name -eq 'VMGate-test-Guard'){$mock.beforeRelease=$mock.reads}
  foreach($st in $stores){
   if($_.Name -eq 'VMGate-test-Gateway' -and (($mock.fault -eq 'undo-active' -and $st -eq 'ActiveStore') -or
      ($mock.fault -eq 'undo-persistent' -and $st -eq 'PersistentStore'))){continue}
   $mock.rules[$st].Remove($_.Name)
  }
 }
}
$scriptBlock=[scriptblock]::Create($env:VMGATE_TEST_SOURCE)
foreach($mode in $env:VMGATE_TEST_MODES.Split(',')){
 $mock.writes=@();$mock.reads=@();$mock.beforeRelease=@()
 if($mode -eq 'Audit' -and $env:VMGATE_TEST_FAULT -in 'moved','web-moved'){
  $next=$env:VMGATE_LOCAL_REQUEST | ConvertFrom-Json
  $next.program='C:\Updated\gateway.exe'
  $env:VMGATE_LOCAL_REQUEST=$next | ConvertTo-Json -Compress
 }
 $mock.inUndo=$mode -eq 'Undo'
 if($mock.inUndo){
  switch($mock.fault){
   'undo-port' {$mock.rules.ActiveStore['VMGate-test-TCP'].LocalPort='1-65535'}
   'undo-target' {$mock.rules.PersistentStore['VMGate-test-UDP'].RemoteAddress='192.168.163.21'}
   'undo-interface' {$mock.rules.ActiveStore['VMGate-test-UDP'].InterfaceAlias='VMnet2'}
   'undo-foreign' {$mock.rules.PersistentStore['VMGate-test-UDP']|Add-Member PolicyStoreSourceType GroupPolicy}
  }
 }
 $result=(& $scriptBlock -Mode $mode) | ConvertFrom-Json
 [pscustomobject]@{
  result=$result;writes=$mock.writes;reads=$mock.reads;beforeRelease=$mock.beforeRelease
  held=$mock.rules.PersistentStore.ContainsKey('VMGate-test-Guard')
  active=$mock.forward.ActiveStore;ruleCount=$mock.rules.PersistentStore.Count
 } | ConvertTo-Json -Depth 9 -Compress
 if($mock.fault -notlike 'web-*' -and ($mock.fault -notlike 'undo-*' -or $mock.inUndo)){$mock.fault=''}
}
"""
