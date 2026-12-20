"""One explicit, guarded live cable transaction. No credential prompts or retries."""
import re
import time

from deploy import identity
from . import offline
from .binding import IsolationError

_DEVICES = {"可移动设备", "removable devices"}
_ADAPTER = {"网络适配器", "network adapter"}
_PAUSE = {"暂停", "pause"}
_CONNECT = {"连接", "connect"}
_DISCONNECT = {"断开连接", "断开", "disconnect"}
_INVALID = "未核实 VMware 网卡菜单。请保持所选来宾在当前标签页，或取消勾选自动接线。"


def caption(text):
    text = text.split("\t")[0]
    return re.sub(r"\(&[a-z]\)|&", "", text, flags=re.I).strip().lower()


def single(entries, names):
    found = [(i, row) for i, row in enumerate(entries) if caption(row[0]) in names]
    if len(found) != 1 or found[0][1][2] & 3:
        raise IsolationError(_INVALID)
    return found[0]


def current_action(menu):
    root = menu.root()
    items = menu.items(root)
    single(items, _PAUSE)  # A powered-off tab of the same name must not qualify.
    devices = menu.choose(root, *single(items, _DEVICES))
    entries = menu.items(devices)
    if sum(caption(row[0]).startswith(tuple(_ADAPTER)) for row in entries) != 1:
        raise IsolationError(_INVALID)
    adapter = menu.choose(devices, *single(entries, _ADAPTER))
    actions = menu.items(adapter)
    idx, action = single(actions, _CONNECT | _DISCONNECT)
    mnemonic = re.findall(r"&([a-z])", action[0].lower())
    if (action[1] or len(mnemonic) != 1 or not action[2] & 128
            or sum(("&" + mnemonic[0]) in row[0].lower() for row in actions) != 1):
        raise IsolationError(_INVALID)
    return caption(action[0]) in _CONNECT, (adapter, idx, action, mnemonic[0])


def connect(target, permitted, window=None):
    """Use only the selected, running, previously auto-deployed VM's native menu."""
    if window is None:
        from .vmware_menu import Workstation as window
    card = offline.managed_card(target)

    def verify():
        if not permitted() or offline.managed_card(target) != card or not permitted():
            raise IsolationError("已撤销本次接线，请复核网关状态。")

    verify()
    with window(card[1], identity._vmrun().with_name("vmware.exe")) as menu:
        disconnected, action = current_action(menu)
        if not disconnected:
            # After a previous lock Windows may still hold a stale DHCP lease.
            # Only an explicit new start may request a single unplug/plug cycle.
            verify()
            menu.apply(*action)
            time.sleep(.35)
            verify()
            disconnected, action = current_action(menu)
            if not disconnected:
                raise IsolationError("未能确认已断开原连接。请检查来宾网卡，再重新开启。")
        verify()
        menu.apply(*action)
        verify()
