"""The host can identify relay flows, never a guest executable or a URL."""
import asyncio
import re

from traffic import Traffic


class SwitchTraffic(Traffic):
    def __init__(self):
        super().__init__()
        self.clients = {}

    def begin(self, source, host, port):
        flow = super().begin(source, host, port)
        self.clients[flow.number] = asyncio.current_task()
        return flow

    def finish(self, flow, state, *args):
        task = self.clients.pop(flow.number, None)
        super().finish(flow, "disconnected" if task is None and flow.number in self.live else state, *args)

    def clear(self):
        self.clients.clear()
        super().clear()

    def disconnect(self, session, number):
        # Runs on the relay loop, never match by host, port or visual row.
        task = self.clients.get(number)
        if self.session != session or not task or task.done() or not task.cancel():
            return False
        # A second click cannot interrupt cleanup. The relay's finally block
        # records the distinct reason only after it has handled cancellation.
        self.clients[number] = None
        return True


_STAGES = frozenset(("request", "policy", "ech", "dns", "firstHop", "secondHop", "connect", "transfer"))


def visible(view):
    """The bounded, opt-in anonymous-pipe schema excludes headers, paths and rules."""
    keys = ("id", "host", "ip", "port", "state", "connectMs", "firstByteMs", "uploaded", "downloaded")
    rows = []
    for row in view["rows"][:24]:
        item = {key: row[key] for key in keys}
        item["stage"] = row["stage"] if row["stage"] in _STAGES else None
        rows.append(item)
    return dict(session=view["session"], rows=rows)


def command(data):
    match = re.fullmatch(rb"x([0-9a-f]{24})/([1-9][0-9]{0,9})\n", data)
    if not match:
        raise ValueError("invalid connection command")
    return match[1].decode("ascii"), int(match[2])
