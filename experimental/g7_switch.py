"""Optional Windows helper. Its key and mode belong to one G7 pairing only."""
from contextlib import contextmanager
import io
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import zipfile

import settings
from experimental.g7_control import MODES

HERE = Path(__file__).resolve().parent
MARKER = "mode-switch.dat"


@contextmanager
def prepare(directory, pairing, key, mode):
    # DPAPI and flushing can block. Do this outside the admission mutex, then
    # let the caller recheck the session epoch before the atomic rename.
    if type(key) is not bytes or len(key) != 32 or mode not in MODES:
        raise ValueError("切换助手配置无效。")
    encrypted = settings.protect("|".join(("G7", pairing, key.hex(), mode)))
    pending = directory / ("." + MARKER + "-" + secrets.token_hex(12))
    settings.atomic_write(pending, encrypted.encode("ascii"))
    try:
        yield lambda: pending.replace(directory / MARKER)
    finally:
        pending.unlink(missing_ok=True)


def save(directory, pairing, key, mode):
    with prepare(directory, pairing, key, mode) as commit:
        commit()


def load(directory, pairing):
    path = directory / MARKER
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return None, "transparent"
    try:
        if not 1 <= len(data) <= 8192:
            raise ValueError
        tag, owner, key, mode = settings.protect(data.decode("ascii"), True).split("|")
        if tag != "G7" or owner != pairing or mode not in MODES or not re.fullmatch("[a-f0-9]{64}", key):
            raise ValueError
        return bytes.fromhex(key), mode
    except (ValueError, OSError, UnicodeError):
        raise ValueError("无法核验切换助手与 G7 档案的配对，请先恢复本机档案。") from None


def compile_helper(destination):
    # Source checkout only. Portable builds ship the resulting executable.
    compiler = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    if not compiler.is_file() or not (HERE / "G7Switch.cs").is_file():
        raise ValueError("未找到 G7 切换助手，请恢复本版本的完整程序包。")
    args = [str(compiler), "/nologo", "/optimize+", "/target:winexe", "/platform:x64",
            "/codepage:65001", "/r:System.Windows.Forms.dll", "/r:System.Drawing.dll",
            "/out:" + str(destination), str(HERE / "G7Switch.cs")]
    subprocess.run(args, check=True, timeout=40, capture_output=True,
                   creationflags=subprocess.CREATE_NO_WINDOW)


def helper():
    exe = HERE / "G7Switch.exe"
    if exe.is_file():
        return exe.read_bytes()
    with tempfile.TemporaryDirectory() as work:
        temp = Path(work) / "G7Switch.exe"
        compile_helper(temp)
        return temp.read_bytes()


def bundle(target, key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("缺少切换助手密钥。")
    local = "\r\n".join(("VMGATE-G7-MODE-1", target["guest"], target["gateway"], target["mac"], key.hex(), ""))
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("G7Switch.exe", helper())
        z.writestr("G7Switch.ini", local.encode("ascii"))
        z.writestr("使用说明.txt", (
            "仅给已安装 G7 的配对来宾。请勿分享此包或里面的密钥。\r\n"
            "解压到当前用户的专用目录，普通权限双击 G7Switch.exe，保持托盘运行。\r\n"
            "在宿主控制台选择透明网关或系统代理。后者仅将当前用户代理设为配对宿主的 80 端口。\r\n"
            "没有新开端口、安装服务或添加启动项。退出助手前请先锁网，等待系统代理关闭。\r\n"
            "原 G7 保护和 15 分钟回执要求不变。到期后重新检查时请确认代理已经关闭。\r\n"
        ).encode("utf-8-sig"))
    return stream.getvalue()
