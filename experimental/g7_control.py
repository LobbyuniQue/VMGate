"""Authenticated, fixed-purpose G7 guest mode exchange. Runs on the relay loop only."""
from collections import OrderedDict
import hmac
import re
import secrets
import time

MODES = ("transparent", "proxy")
POLL = re.compile(rb"G7\|poll\|([a-f0-9]{32})\|(-|[a-f0-9]{32})\|(transparent|proxy|blocked)\|([a-f0-9]{64})")
LEASE = 2.25
SWITCH_TIMEOUT = 4.0
START_TIMEOUT = 8.0


def _mac(key, data):
    return hmac.digest(key, data, "sha256").hex().encode("ascii")


class ModeControl:
    """Only a round trip with a fresh challenge may acknowledge or renew a mode.

    Standalone transparent G7 still works without an assistant. After one is
    confirmed, loss of that assistant revokes this session, in either mode.
    """
    def __init__(self, key, mode, *, clock=time.monotonic):
        if mode not in MODES or (key is not None and (type(key) is not bytes or len(key) != 32)):
            raise ValueError("双模式参数无效。")
        if mode == "proxy" and key is None:
            raise ValueError("请先在来宾中运行已配对的切换助手。")
        self.key, self.mode, self.clock = key, mode, clock
        self._until = 0
        self._waiting = clock() + START_TIMEOUT if mode == "proxy" else None
        self._failed = False
        self._nonces = OrderedDict()
        self._challenges = OrderedDict()

    def failed(self):
        now = self.clock()
        if ((self._waiting is not None and now >= self._waiting)
                or (self._until and now >= self._until)):
            self._failed = True
        return self._failed

    def ready(self):
        return not self.failed() and self._waiting is None and (self.mode == "transparent" or bool(self._until))

    def active(self):
        return self.ready() and bool(self._until)

    def change(self, mode):
        if mode not in MODES or not self.active():
            raise ValueError("来宾切换助手未确认，不能切换模式。")
        if mode != self.mode:
            self.mode = mode
            self._until = 0
            self._waiting = self.clock() + SWITCH_TIMEOUT
            self._challenges.clear()

    def reply(self, frame):
        if not self.key or not isinstance(frame, bytes) or len(frame) > 180 or self.failed():
            return None
        match = POLL.fullmatch(frame)
        if not match or not hmac.compare_digest(_mac(self.key, frame[:-65]), match[4]):
            return None
        nonce, previous, actual = match.groups()[:3]
        if nonce in self._nonces:
            return None
        self._nonces[nonce] = True
        if len(self._nonces) > 64:
            self._nonces.popitem(last=False)
        now = self.clock()
        expires = self._challenges.pop(previous, 0)
        mode = self.mode.encode("ascii")
        if expires > now:
            self._challenges.clear()
            if actual == b"blocked" or (self._until and actual != mode):
                self._failed = True
                return None
            if actual == mode:
                self._until = now + LEASE
                self._waiting = None
            elif self._waiting is None:
                self._waiting = now + SWITCH_TIMEOUT
        challenge = secrets.token_hex(16).encode("ascii")
        self._challenges[challenge] = now + LEASE
        if len(self._challenges) > 8:
            self._challenges.popitem(last=False)
        message = b"|".join((b"G7", b"mode", nonce, challenge, mode))
        return message + b"|" + _mac(self.key, message)
