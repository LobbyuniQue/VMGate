"""Local VMX wake-up hint. Only a fresh, complete parse can establish identity."""
from contextlib import contextmanager
import ctypes as ct
import sys

from deploy import identity

RECHECK = .25


@contextmanager
def directory_events(parent):
    """Observe renames as well as writes. If unavailable, check on every guard tick."""
    if sys.platform != "win32":
        yield None
        return
    from ctypes import wintypes as w
    kernel = ct.WinDLL("kernel32.dll", winmode=0x800)
    begin = kernel.FindFirstChangeNotificationW
    begin.argtypes, begin.restype = [w.LPCWSTR, w.BOOL, w.DWORD], w.HANDLE
    wait = kernel.WaitForSingleObject
    wait.argtypes, wait.restype = [w.HANDLE, w.DWORD], w.DWORD
    again = kernel.FindNextChangeNotification
    close = kernel.FindCloseChangeNotification
    for func in (again, close):
        func.argtypes, func.restype = [w.HANDLE], w.BOOL
    handle = begin(str(parent), False, 0x01 | 0x08 | 0x10)  # names, sizes, writes
    if not handle or handle == ct.c_void_p(-1).value:
        yield None
        return

    def changed():
        nonlocal failed
        if failed:
            return True
        result = wait(handle, 0)
        if result == 258:  # WAIT_TIMEOUT
            return False
        # Rearm before reading. Fall back to stat checks if the watch fails.
        failed = result != 0 or not again(handle)
        return True

    failed = False
    try:
        yield changed
    finally:
        close(handle)


class Monitor:
    def __init__(self, target, changed):
        self.target, self.changed = target, changed
        self.last = None
        self.deadline = 0

    def check(self, now):
        # Disk images and logs in the same folder can be very busy. Only a
        # different VMX signature or the periodic deadline requires parsing.
        full = now >= self.deadline
        if not full and self.changed is not None and not self.changed():
            return
        try:
            s = self.target.path.stat()
        except OSError:
            raise identity.AdapterError("unverified") from None
        signature = s.st_ino, s.st_size, s.st_mtime_ns
        if full or self.last != signature:
            self.target.check_file()
            self.last = signature
            self.deadline = now + RECHECK
