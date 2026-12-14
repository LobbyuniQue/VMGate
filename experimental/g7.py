"""Windows G7 web gateway. Generate separate, paired installation and recovery kits."""
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import secrets
import zipfile

from deploy import kit

HERE = Path(__file__).resolve().parent
MODE = "web-dns-v1"
BUILD = 7
RECEIPT_SECONDS = 900
MAX_AHEAD_SECONDS = 120
BASE = "15743a5075eb8cf227db1554de0344c485f9a129ed94419f822ad0966eb60fcf"


def spec(config, mac, pairing=None):
    mac = mac.replace("-", "").replace(":", "").lower()
    if not re.fullmatch("[0-9a-f]{12}", mac) or int(mac[:2], 16) & 1 or int(mac, 16) == 0:
        raise ValueError("需要来宾的唯一单播网卡地址")
    pair = secrets.token_hex(24) if pairing is None else pairing
    if not re.fullmatch("[0-9a-f]{48}", pair):
        raise ValueError("无效 G7 配对")
    return dict(**kit._guest(dict(config, listenPort=443)), mode=MODE, mac=mac,
                guestBuild=BUILD, guestFormat=2, pairingId=pair)


def _validate_target(target):
    try:
        normalized = spec(dict(listenIp=target["gateway"], guestIp=target["guest"],
                               prefixLength=target["prefix"]), target["mac"], target["pairingId"])
        if json.dumps(target, sort_keys=True) == json.dumps(normalized, sort_keys=True):
            return
    except (KeyError, TypeError, AttributeError, ValueError):
        pass
    raise ValueError("G7 清单不完整")


def receipt_stamp(target, data):
    """Validate the complete guest document before considering its age."""
    _validate_target(target)
    expected = dict(schema=2, guestBuild=BUILD, mode=MODE, installed=True, platform="Windows",
                    pairingId=target["pairingId"], guestIp=target["guest"], listenIp=target["gateway"],
                    prefix=target["prefix"], mac=target["mac"], proxyEnabled=False,
                    tcp=[53, 80, 443], udp=[53], dns=target["gateway"], defaultRoute=False)
    if not isinstance(data, dict) or set(data) != set(expected) | {"checkedAt"}:
        raise ValueError("回执字段不匹配")
    for name, value in expected.items():
        if json.dumps(data[name]) != json.dumps(value):
            raise ValueError("回执未通过核对 " + name)
    if not isinstance(data["checkedAt"], str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", data["checkedAt"]):
        raise ValueError("回执时间格式无效")
    try:
        return datetime.strptime(data["checkedAt"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise ValueError("回执时间无效") from None


def receipt_deadline(stamp, received):
    checked = stamp.timestamp()
    if not -MAX_AHEAD_SECONDS <= received - checked < RECEIPT_SECONDS:
        raise ValueError("请在来宾重新核验并导出新回执")
    return min(received, checked) + RECEIPT_SECONDS


def check_receipt(target, data, now=None):
    receipt_deadline(receipt_stamp(target, data), (now or datetime.now(timezone.utc)).timestamp())
    return True


def script(removal=False):
    # Use the reviewed G6 recovery, ACL, rollback and network primitives only.
    # Refuse a changed template rather than silently inheriting new behaviour.
    raw = (kit.HERE/"guest-windows.ps1").read_bytes()
    if hashlib.sha256(raw).hexdigest() != BASE or kit.GUEST_BUILD != 6:
        raise ValueError("G6 模板已变化，请先复核 G7 生成器")
    base = raw.decode("utf-8-sig").replace("\r\n", "\n")

    def span(first, last):
        start = base.index(first)
        return base[start:base.index(last, start)]

    front = span("param(", "function Assert-UpgradeTarget")
    front = front.replace("$guestBuild=6", "$guestBuild=7").replace(
        "param([switch]$Elevated)", "param([switch]$Elevated,[ValidateSet('Panel','Offline','Finish','Check','Seal')][string]$Action='Panel')")
    front = front.replace("if($Elevated){throw", "if($Elevated -or $Action -ne 'Panel'){throw")
    front = front.replace("$removalOnly=$false", "$removalOnly="+("$true" if removal else "$false"))
    front = front.replace("Use Update / re-pair or review the original kit.",
                          "Keep the cable disconnected and review the original kit.")
    front = front.replace("Lock the host and choose Update / re-pair in the current setup kit.",
                          "Use the removal kit for the installed pairing." if removal else
                          "Lock the host, disconnect the virtual cable and choose 1. Offline lock.")
    shared = (front + span("function Convert-GuestRecord", "function Update-Guest")
              + span("function Rule(", "function OtherTcpPorts")
              + span("function FilterSet", "function Verify(")
              + span("function EdgeHive", "function ApplyEdgePolicy")
              + span("function LoadEdgeBackup", "function VerifyEdgePolicy")
              + span("function RestoreEdgePolicy", "function Snapshot")
              + span("function Snapshot", "function CheckAndExport"))
    guard = span("$mutex=[Threading.Mutex]", "if($removalOnly){\n try{")
    code = (HERE/"guest-g7.ps1").read_text(encoding="utf-8")
    common, setup = code.split("# INSTALL-ONLY\n")
    if removal:
        body = span("function Assert-RemovalTarget", "$mutex=[Threading.Mutex]") + guard + span(
            "if($removalOnly){\n try{", "$installed='New installation'")
        # Assert-RemovalTarget runs both before changing the network and again
        # before importing the firewall backup. Never restore changed bytes.
        body = body.replace("function Assert-RemovalTarget($s){",
                            "function Assert-RemovalTarget($s){\n Confirm-G7State $s")
    else:
        # Bind the first snapshot before writing it so interrupted installations
        # can be removed with the same identity and backup checks as upgrades.
        shared = shared.replace("  $s|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $stateFile",
                                "  Set-G7Recovery $s (Get-GuestDigest $policy)\n"
                                "  $s|ConvertTo-Json -Depth 6|Set-Content -LiteralPath $stateFile")
        body = guard + setup
    return (shared + common + body).replace("\n", "\r\n").encode("utf-8-sig")


def bundle(target, removal=False):
    _validate_target(target)
    cmd = (kit.HERE/"Windows-Setup.cmd").read_text("ascii").replace("\n", "\r\n")
    name = "guest-remove.ps1" if removal else "guest-windows.ps1"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("gateway.json", json.dumps(dict(target, removalOnly=removal), indent=2))
        z.writestr(name, script(removal))
        z.writestr("Windows-Remove.cmd" if removal else "Windows-Setup.cmd",
                   cmd.replace("guest-windows.ps1", name))
        if not removal:
            z.writestr("VMGate-Guest-Remove-G7.zip", bundle(target, True))
    return out.getvalue()
