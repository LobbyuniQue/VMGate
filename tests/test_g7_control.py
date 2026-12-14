"""G7 mode exchange: nothing here listens, changes a system proxy or sends packets."""
import hashlib
import hmac
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from experimental.g7_control import ModeControl, LEASE, SWITCH_TIMEOUT, START_TIMEOUT


class ModeTests(unittest.TestCase):
    def setUp(self):
        self.now = 10
        self.key = bytes(range(32))
        self.counter = 0
        self.ctrl = ModeControl(self.key, "transparent", clock=lambda: self.now)

    def sign(self, text):
        return hmac.new(self.key, text.encode("ascii"), hashlib.sha256).hexdigest()

    def request(self, prev="-", state="transparent"):
        self.counter += 1
        msg = f"G7|poll|{self.counter:032x}|{prev}|{state}"
        return (msg + "|" + self.sign(msg)).encode("ascii")

    def ask(self, prev="-", state="transparent"):
        request = self.request(prev, state)
        response = self.ctrl.reply(request)
        self.assertIsNotNone(response)
        message, signature = response.decode("ascii").rsplit("|", 1)
        self.assertEqual(signature, self.sign(message))
        tag, op, nonce, challenge, target = message.split("|")
        self.assertEqual((tag, op, nonce, target), ("G7", "mode", f"{self.counter:032x}", self.ctrl.mode))
        self.assertRegex(challenge, "^[0-9a-f]{32}$")
        return challenge

    def test_old_unpaired_transparent(self):
        self.assertTrue(ModeControl(None, "transparent").ready())
        self.assertIsNone(ModeControl(None, "transparent").reply(self.request()))
        self.assertRaises(ValueError, ModeControl, None, "proxy")
        self.assertRaises(ValueError, self.ctrl.change, "proxy")
        self.assertRaises(ValueError, ModeControl, self.key, "other")

    def test_only_new_two_way_confirmation_grants_the_mode(self):
        c = self.ctrl
        proof = self.ask()
        self.assertFalse(c.active())
        proof = self.ask(proof)
        self.assertTrue(c.active())
        c.change("proxy")
        self.assertFalse(c.ready())
        first = self.ask(proof, "proxy")
        self.assertFalse(c.ready())
        current = self.ask(first, "proxy")
        self.assertTrue(c.active())
        c.change("transparent")
        self.assertFalse(c.ready())
        current = self.ask(current, "proxy")
        self.assertFalse(c.ready())
        self.ask(current)
        self.assertTrue(c.ready())

    def test_invalid_inputs_and_replay_do_not_extend_lease(self):
        first = self.ask()
        frame = self.request(first)
        for bad in (frame[:-2],frame+b"\r\n",frame.upper(),frame.replace(b"poll",b"mode"),
                    self.request(first,"automatic"),b"Z"*4096):
            self.assertIsNone(self.ctrl.reply(bad))
            self.assertFalse(self.ctrl.active())
        self.assertIsNotNone(self.ctrl.reply(frame))
        self.now += LEASE - .1
        self.assertIsNone(self.ctrl.reply(frame))
        self.ask(first)
        self.now += .2
        self.assertTrue(self.ctrl.failed())
        self.assertFalse(self.ctrl.ready())
        self.assertIsNone(self.ctrl.reply(self.request()))

    def test_deadline_and_helper_conflict(self):
        self.ctrl = ModeControl(self.key, "proxy", clock=lambda: self.now)
        self.assertFalse(self.ctrl.ready())
        self.now += START_TIMEOUT
        self.assertTrue(self.ctrl.failed())
        self.ctrl = ModeControl(self.key, "transparent", clock=lambda: self.now)
        proof = self.ask(self.ask())
        self.assertIsNone(self.ctrl.reply(self.request(proof,"blocked")))
        self.assertTrue(self.ctrl.failed())
        self.ctrl = ModeControl(self.key, "transparent", clock=lambda: self.now)
        self.ask(self.ask())
        self.ctrl.change("proxy")
        self.now += SWITCH_TIMEOUT
        self.assertTrue(self.ctrl.failed())

    def test_expired_challenge_cannot_grant_proxy(self):
        self.ctrl = ModeControl(self.key, "proxy", clock=lambda: self.now)
        proof = self.ask()
        self.now += LEASE
        self.ask(proof, "proxy")
        self.assertFalse(self.ctrl.ready())
