"""Live, per-listener proxy metadata. Never retain request lines, headers or payloads."""
import asyncio
import base64
from collections import deque
import hashlib
import hmac
import math
import re
import secrets
import threading
import time

HISTORY_LIMIT = 200
RETENTION = 300
HELLO = b"VMGATE-OBSERVER/1"
MAX_REPLY = 20000
MAX_BATCH = 64
HEARTBEAT = 4
READ_TIMEOUT = 3
# Only the local rejection reply can wait. No DNS or remote socket is opened.
OWNER_GRACE = .050
EMPTY_RETRY = .015


def elapsed(start, now):
    return max(0, round((now - start) * 1000, 1))


class Flow:
    """A single relay task owns writes. Snapshot copy and lifecycle share one lock."""
    def __init__(self, number, source, host, port, now, clock):
        self.number = number
        self.begin = now
        self.end = None
        self.source = source
        self.clock = clock
        self.sent_at = None
        self.attempts = 0
        self.owner_ready = None
        self.data = dict(id=number, sourcePort=source, host=host, port=port,
                         ip=None, app=None, pid=None, state="connecting",
                         rule=None, reason="", canSuggest=False, stage=None, attribution="offline",
                         startedAt=int(time.time() * 1000), connectMs=None, firstByteMs=None,
                         uploaded=0, downloaded=0)

    def connected(self, addr, duration, rule=None):
        self.data.update(ip=addr, connectMs=duration, rule=rule)

    def transferring(self, initial):
        self.sent_at = self.clock()
        self.data.update(state="active", uploaded=initial)

    def first_byte(self):
        if self.sent_at is not None and self.data["firstByteMs"] is None:
            self.data["firstByteMs"] = elapsed(self.sent_at, self.clock())

    def count(self, direction, size):
        self.data[direction] += size

    def snapshot(self, now):
        return dict(self.data, durationMs=elapsed(self.begin, self.end if self.end is not None else now))


def sign(key, nonce, direction, sequence, body):
    return hmac.digest(key, nonce + b"|" + direction + b"|" + str(sequence).encode() + b"|" + body,
                       hashlib.sha256).hex().encode()


def parse_owners(body, requested):
    """Untrusted guest labels are display-only. Never use them for routing."""
    if body == b"-":
        return []
    records, seen = [], set()
    for item in body.split(b","):
        port, pid, label = item.split(b":")
        if (not re.fullmatch(rb"[1-9][0-9]{0,4}", port) or int(port) not in requested
                or port in seen or not re.fullmatch(rb"[1-9][0-9]{0,9}", pid) or int(pid) > 0xffffffff
                or not 1 <= len(label) <= 256):
            raise ValueError("Invalid process reference")
        name = base64.b64decode(label, validate=True).decode("utf-8")
        if (not name.isprintable() or not name.strip() or len(name) > 96
                or any(ch in name for ch in '\\/:*?"<>|') or name != name.strip()):
            raise ValueError("Invalid process name")
        seen.add(port)
        records.append((int(port), int(pid), name))
    return records


class Traffic:
    """All async operations stay on the relay loop. HTTP readers only take a short copy."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.session = secrets.token_hex(12)
        self.lock = threading.Lock()
        self.live = {}
        self.history = deque(maxlen=HISTORY_LIMIT)
        self.rule_hits = {}
        self.denied_ech = {}
        self.samples = deque(maxlen=60)
        self.serial = 0
        self.key = None
        self.writer = None
        self.ready = False
        self.wake = asyncio.Event()
        self._expiry = None

    def begin(self, source, host, port):
        now = self.clock()
        with self.lock:
            self.serial += 1
            flow = Flow(self.serial, source, host, port, now, self.clock)
            if self.ready and source:
                flow.data["attribution"] = "pending"
            self.live[flow.number] = flow
            tick = math.floor(now)
            if not self.samples or self.samples[-1][0] != tick:
                self.samples.append([tick, 0])
            self.samples[-1][1] += 1
        self.wake.set()
        return flow

    async def identify_denial(self, flow):
        """The policy decision is final. Keep only this local socket available
        for one bounded lookup before replying. Never query a historical port."""
        if (not self.ready or not flow.source or flow.data["app"] or flow.attempts >= 3
                or self.live.get(flow.number) is not flow):
            return
        flow.owner_ready = asyncio.Event()
        self.wake.set()
        try:
            await asyncio.wait_for(flow.owner_ready.wait(), OWNER_GRACE)
        except asyncio.TimeoutError:
            pass
        finally:
            flow.owner_ready = None

    def finish(self, flow, state, reason="", suggest=False, stage=None):
        with self.lock:
            if self.live.pop(flow.number, None) is not flow:
                return
            flow.end = self.clock()
            flow.data.update(state=state, reason=reason[:200], canSuggest=bool(suggest), stage=stage)
            if flow.data["attribution"] == "pending":
                flow.data["attribution"] = "unconfirmed"
            self.history.appendleft(flow)
            self._prune(flow.end)
        self._schedule_prune()

    def _prune(self, now):
        while self.history and now - self.history[-1].end >= RETENTION:
            self.history.pop()

    def _schedule_prune(self):
        with self.lock:
            if self._expiry is not None or not self.history:
                return
            remaining = self.history[-1].end + RETENTION - self.clock()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._expiry = loop.call_later(max(.1, remaining), self._expire)

    def _expire(self):
        self._expiry = None
        with self.lock:
            self._prune(self.clock())
        self._schedule_prune()

    def rule_hit(self, rule_id):
        # One entry per enabled rule, never per rotating hostname or request.
        with self.lock:
            count = self.rule_hits.get(rule_id, {}).get("count", 0)
            self.rule_hits[rule_id] = dict(count=count + 1, lastAt=int(time.time() * 1000))

    def ech_denied(self, host):
        # Keep only recent eligible CONNECT hosts. No URLs, PIDs or payloads.
        with self.lock:
            count = self.denied_ech.pop(host, {}).get("count", 0)
            self.denied_ech[host] = dict(count=count + 1, lastAt=int(time.time() * 1000))
            if len(self.denied_ech) > 12:
                self.denied_ech.pop(next(iter(self.denied_ech)))

    def rule_snapshot(self):
        with self.lock:
            return dict(hits={key: dict(entry) for key, entry in self.rule_hits.items()},
                        denied=[dict(domain=host, **entry) for host, entry in reversed(self.denied_ech.items())])

    def clear(self):
        # A call_later handle must not retain a locked session or its labels.
        if self._expiry is not None:
            self._expiry.cancel()
            self._expiry = None
        with self.lock:
            self.history.clear()
            self.rule_hits.clear()
            self.denied_ech.clear()
            self._detach()
            self.live.clear()
            self.samples.clear()
            self.key = None
            self.ready = False

    def snapshot(self):
        now = self.clock()
        with self.lock:
            self._prune(now)
            counts = dict(self.samples)
            tick = math.floor(now)
            return dict(session=self.session, observer=self.ready, limit=HISTORY_LIMIT, retention=RETENTION,
                        samples=[counts.get(i, 0) for i in range(tick - 59, tick + 1)],
                        rows=[item.snapshot(now) for item in (*reversed(self.live.values()), *self.history)])

    def _detach(self):
        self.ready = False
        for flow in self.live.values():
            if not flow.data["app"]:
                flow.data["attribution"] = "offline"
            if flow.owner_ready is not None:
                flow.owner_ready.set()

    def authorize(self, key):
        """Changing or revoking a kit ends only its reporting channel."""
        if key == self.key:
            return
        self.key = key
        if self.writer is not None:
            self.writer.close()
        self.writer = None
        self._detach()
        self.wake.set()
        for f in self.live.values():
            f.attempts = 0

    async def _exchange(self, reader, writer, key, nonce, seq, body):
        writer.write(sign(key, nonce, b"S", seq, body) + b" " + body + b"\n")
        await writer.drain()
        reply = await reader.readline()
        if not reply.endswith(b"\n") or len(reply) > MAX_REPLY:
            raise ValueError("Invalid observer frame")
        tag, _, value = reply[:-1].partition(b" ")
        if not hmac.compare_digest(sign(key, nonce, b"C", seq, value), tag):
            raise ValueError("Invalid observer signature")
        return value

    async def observe(self, reader, writer, headers):
        """Mutual challenge and per-frame MACs, independent of guest wall-clock time.

        This link is confined to the existing isolated listener, never forwarded.
        Ask only about the current guest's live proxy ports. A fresh challenge and
        monotonically increasing frame number bind reports to this exact stream.
        """
        key = self.key
        if not key or set(headers) != {b"nonce"} or len(headers[b"nonce"]) != 1:
            return
        client = headers[b"nonce"][0]
        if not re.fullmatch(rb"[0-9a-f]{32}", client):
            return
        server = secrets.token_hex(16).encode()
        nonce = client + server
        writer.write(server + b"\n")
        async def exchange(seq, body):
            return await asyncio.wait_for(self._exchange(reader, writer, key, nonce, seq, body), READ_TIMEOUT)
        if await exchange(0, b"-") != b"-" or self.key != key or self.writer is not None:
            return
        self.writer, self.ready = writer, True
        for f in self.live.values():
            f.attempts = 0
            if f.source and not f.data["app"]:
                f.data["attribution"] = "pending"
        seq = 0
        try:
            while self.writer is writer and self.key == key:
                self.wake.clear()
                pending = {f.source: f for f in self.live.values()
                           if f.source and not f.data["app"] and f.attempts < 3}
                if not pending:
                    try:
                        await asyncio.wait_for(self.wake.wait(), HEARTBEAT)
                        continue
                    except asyncio.TimeoutError:
                        pass
                if self.writer is not writer or self.key != key:
                    break
                seq += 1
                # Newly accepted sockets take precedence over repeated misses.
                requested = dict(sorted(pending.items(), key=lambda item: item[1].attempts)[:MAX_BATCH])
                for flow in requested.values():
                    flow.attempts += 1
                ports = b",".join(str(port).encode() for port in requested) or b"-"
                result = await exchange(seq, ports)
                if self.writer is not writer or self.key != key:
                    break
                for port, pid, name in parse_owners(result, requested):
                    flow = requested[port]
                    # A source port may be reused. Never transfer a reply to another flow.
                    if self.live.get(flow.number) is flow:
                        flow.data.update(app=name, pid=pid, attribution="matched")
                retry = False
                for flow in requested.values():
                    if self.live.get(flow.number) is not flow:
                        continue
                    if not flow.data["app"] and flow.attempts < 3:
                        retry = True
                        continue
                    if not flow.data["app"]:
                        flow.data["attribution"] = "unconfirmed"
                    if flow.owner_ready is not None:
                        flow.owner_ready.set()
                if retry and not self.wake.is_set():
                    try:
                        await asyncio.wait_for(self.wake.wait(), EMPTY_RETRY)
                    except asyncio.TimeoutError:
                        pass
        finally:
            if self.writer is writer:
                self.writer = None
                self._detach()
