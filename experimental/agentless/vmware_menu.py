"""Narrow Win32 interface to the unlocked Workstation window. No global input."""
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
import os
import time

from .binding import IsolationError

# Workstation's native popup menus use Win32 handles, including on an encrypted VM.
# Resolve all handles and captions anew. Never dispatch a cached WM_COMMAND number.
_user = c.WinDLL("user32", use_last_error=True)
_kernel = c.WinDLL("kernel32", use_last_error=True)


def api(library, name, result, *args):
    fn = getattr(library, name)
    fn.restype, fn.argtypes = result, args
    return fn


_find = api(_user, "FindWindowExW", w.HWND, w.HWND, w.HWND, w.LPCWSTR, w.LPCWSTR)
_visible = api(_user, "IsWindowVisible", w.BOOL, w.HWND)
_enabled = api(_user, "IsWindowEnabled", w.BOOL, w.HWND)
_iconic = api(_user, "IsIconic", w.BOOL, w.HWND)
_front = api(_user, "GetForegroundWindow", w.HWND)
_activate = api(_user, "SetForegroundWindow", w.BOOL, w.HWND)
_owner = api(_user, "GetWindowThreadProcessId", w.DWORD, w.HWND, c.POINTER(w.DWORD))
_class = api(_user, "GetClassNameW", c.c_int, w.HWND, w.LPWSTR, c.c_int)
_title = api(_user, "GetWindowTextW", c.c_int, w.HWND, w.LPWSTR, c.c_int)
_post = api(_user, "PostMessageW", w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
_send = api(_user, "SendMessageTimeoutW", c.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM,
            w.UINT, w.UINT, c.POINTER(c.c_size_t))
_count = api(_user, "GetMenuItemCount", c.c_int, w.HMENU)
_state = api(_user, "GetMenuState", w.UINT, w.HMENU, w.UINT, w.UINT)
_text = api(_user, "GetMenuStringW", c.c_int, w.HMENU, w.UINT, w.LPWSTR, c.c_int, w.UINT)
_sub = api(_user, "GetSubMenu", w.HMENU, w.HMENU, c.c_int)
_open = api(_kernel, "OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
_exe = api(_kernel, "QueryFullProcessImageNameW", w.BOOL, w.HANDLE, w.DWORD, w.LPWSTR,
           c.POINTER(w.DWORD))
_close = api(_kernel, "CloseHandle", w.BOOL, w.HANDLE)

_MENU = "#32768"
_FRAME = "VMUIFrame"
_BY_POSITION = 0x400
_BUSY = "请让 VMware 显示目标来宾，关闭弹窗并释放鼠标，再点击开启。"
_CHANGED = "VMware 窗口或菜单已变化。请检查当前来宾，或取消勾选自动接线。"


def owner(hwnd):
    pid = w.DWORD()
    thread = _owner(hwnd, c.byref(pid))
    return thread, pid.value


def label(hwnd, read=_title):
    val = c.create_unicode_buffer(512)
    read(hwnd, val, len(val))
    return val.value


def process_path(pid):
    handle = _open(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        raise IsolationError(_BUSY)
    try:
        path = c.create_unicode_buffer(32768)
        size = w.DWORD(len(path))
        if not _exe(handle, 0, path, c.byref(size)):
            raise IsolationError(_BUSY)
        return Path(path.value)
    finally:
        _close(handle)


def windows(kind):
    hwnd = None
    seen = set()
    while hwnd := _find(None, hwnd, kind, None):
        if hwnd in seen or len(seen) > 64:
            raise IsolationError(_CHANGED)
        seen.add(hwnd)
        if _visible(hwnd):
            yield hwnd


def popup_handle(hwnd):
    value = c.c_size_t()
    # MN_GETHMENU, bounded even if Workstation is not responding.
    if not _send(hwnd, 0x1e1, 0, 0, 0x22, 200, c.byref(value)) or not value.value:
        raise IsolationError(_CHANGED)
    return value.value


class Workstation:
    def __init__(self, display, exe):
        self.title = display + " - VMware Workstation"
        targets = [hwnd for hwnd in windows(_FRAME) if label(hwnd) == self.title]
        if len(targets) != 1:
            raise IsolationError(_BUSY)
        self.frame = targets[0]
        self.thread = owner(self.frame)
        if not all(self.thread) or process_path(self.thread[1]) != exe:
            raise IsolationError("无法核验 VMware 主窗口的程序路径，已取消接线。")
        self.previous = None
        self.opened = []

    def focus(self):
        return (_visible(self.frame) and _enabled(self.frame) and not _iconic(self.frame)
                and owner(self.frame) == self.thread and label(self.frame, _class) == _FRAME
                and label(self.frame) == self.title and _front() == self.frame)

    def __enter__(self):
        if not _enabled(self.frame) or _iconic(self.frame) or self.popups():
            raise IsolationError(_BUSY)
        previous = _front()
        if previous != self.frame:
            if not previous or owner(previous)[1] != os.getppid() or not _activate(self.frame):
                raise IsolationError(_BUSY)
            self.previous = previous
        if not self.focus():
            raise IsolationError(_BUSY)
        return self

    def __exit__(self, *exc):
        self.dismiss()
        if (self.previous and self.focus() and owner(self.previous)[1] == os.getppid()
                and _visible(self.previous)):
            _activate(self.previous)

    def popups(self):
        return [h for h in windows(_MENU) if owner(h) == self.thread]

    def _valid(self, pair):
        h, menu = pair
        return (self.focus() and _visible(h) and owner(h) == self.thread
                and label(h, _class) == _MENU and popup_handle(h) == menu)

    def dismiss(self):
        # Escape only the verified popup chain opened by this transaction.
        while self.opened:
            h, menu = self.opened.pop()
            if not _visible(h):
                continue
            if not self._valid((h, menu)):
                self.opened.clear()
                return
            _post(h, 0x100, 27, 1)
            for _ in range(10):
                if not _visible(h):
                    break
                time.sleep(.01)

    def root(self):
        # WM_SYSKEYDOWN Alt+M goes only to VMUIFrame, never to the desktop or guest.
        if self.popups() or not self.focus() or not _post(self.frame, 0x104, ord("M"), 0x20320001):
            raise IsolationError(_BUSY)
        return self._await_popup(None)

    def _await_popup(self, expected):
        for _ in range(35):
            if not self.focus():
                raise IsolationError(_CHANGED)
            fresh = [h for h in self.popups() if all(h != prev for prev, _ in self.opened)]
            if fresh:
                if len(fresh) != 1:
                    break
                pair = fresh[0], popup_handle(fresh[0])
                if expected and pair[1] != expected:
                    break
                self.opened.append(pair)
                return pair
            time.sleep(.012)
        raise IsolationError(_CHANGED)

    def items(self, pair):
        if not self._valid(pair) or not 1 <= (size := _count(pair[1])) <= 128:
            raise IsolationError(_CHANGED)
        values = []
        for i in range(size):
            text = c.create_unicode_buffer(256)
            length = _text(pair[1], i, text, len(text), _BY_POSITION)
            state = _state(pair[1], i, _BY_POSITION)
            if length >= len(text)-1 or state == 0xffffffff:
                raise IsolationError(_CHANGED)
            values.append((text.value, _sub(pair[1], i), state & 0xff))
        return values

    def _key(self, pair, vk):
        if not self._valid(pair) or not _post(pair[0], 0x100, vk, 1):
            raise IsolationError(_CHANGED)

    def choose(self, pair, idx, item):
        # Select a named entry by its current position; re-read the highlight.
        if (not self.opened or self.opened[-1] != pair or not item[1] or item[2] & 3):
            raise IsolationError(_CHANGED)
        for _ in range(32):
            entries = self.items(pair)
            if idx >= len(entries) or entries[idx][:2] != item[:2] or entries[idx][2] & 3:
                break
            if entries[idx][2] & 128:
                self._key(pair, 39)  # VK_RIGHT opens a submenu, never executes a command.
                return self._await_popup(item[1])
            self._key(pair, 40)  # VK_DOWN
            time.sleep(.022)
        raise IsolationError(_CHANGED)

    def apply(self, pair, idx, item, mnemonic):
        if (len(self.opened) != 3 or self.opened[-1] != pair or item[1] or item[2] & 3
                or not item[2] & 128 or not mnemonic or not self._valid(pair)):
            raise IsolationError(_CHANGED)
        fresh = self.items(pair)
        if (idx >= len(fresh) or fresh[idx] != item or not self._valid(pair)
                or not _post(pair[0], 0x102, ord(mnemonic), 1)):
            raise IsolationError(_CHANGED)
        # Only the verified menu shortcut, never Enter, a click or a global key.
        for _ in range(45):
            time.sleep(.012)
            if not self.popups():
                self.opened.clear()
                return
        raise IsolationError(_CHANGED)
