"""Issue one revocable, display-only Windows observer per guest pairing."""
import hashlib
import hmac
import io
import re
import secrets
import zipfile

from .kit import HERE, _guest

FILE = "observer.salt"


def _derive(pairing, salt, purpose):
    return hmac.digest(pairing.encode("ascii"), b"VMGate/observer/v1/" + purpose + b"/" + salt, hashlib.sha256)


def load(directory, pairing):
    try:
        with (directory / FILE).open("rb") as stream:
            marker = stream.read(129)
        if not re.fullmatch(b"[a-f0-9]{128}", marker):
            return None
        salt, proof = marker[:64], marker[64:]
        if not hmac.compare_digest(proof, _derive(pairing, salt, b"binding").hex().encode()):
            return None
        return _derive(pairing, salt, b"labels")
    except OSError:
        return None


def issue(config, pairing):
    # No pairing ID, upstream address, password, receipt or control credentials
    # are copied into the kit. Changing pairing or salt retires the old kit.
    target = _guest(config)
    salt = secrets.token_hex(32).encode("ascii")
    marker = salt + _derive(pairing, salt, b"binding").hex().encode()
    key = _derive(pairing, salt, b"labels")
    local = "\r\n".join((target["gateway"], target["guest"], str(target["port"]), key.hex(), ""))
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for filename in ("Observer.cs", "Start-Observer.cmd"):
            data = (HERE / filename).read_text("utf-8").replace("\n", "\r\n")
            archive.writestr(filename, data.encode("utf-8"))
        archive.writestr("observer.ini", local.encode("ascii"))
        archive.writestr("使用说明.txt", (
            "仅在已配对的 Windows 来宾中解压，双击 Start-Observer.cmd。无需管理员权限。\r\n"
            "查看系统托盘中的 VMGate 图标。右键退出，退出后可删除解压目录和 ZIP。\r\n"
            "组件不自启、不改网络设置，仅向已配置的隔离网关发送相关 TCP 连接的源端口、进程名和 PID。\r\n"
            "数据经双方认证和完整性校验，不加密。只在受信任的仅主机网络中使用。\r\n"
            "此包带有当前来宾的识别密钥，请勿分享。重新发包或撤销后旧包失效。\r\n"
        ).encode("utf-8-sig"))
    return stream.getvalue(), key, marker
