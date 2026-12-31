import os
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature, InvalidTag

from bb84 import run_bb84
from qcrypto import Handshake, b64, load_identity, unb64


def pair():
    a, b = Handshake(), Handshake()
    reply, cb = b.respond(a.hello())
    return a, b, a.finish(reply), cb


def flip(value):
    raw = bytearray(unb64(value))
    raw[0] ^= 1
    return b64(bytes(raw))


class SecurityTests(unittest.TestCase):
    def test_round_trip_and_safety_number(self):
        a, b, ca, cb = pair()
        self.assertEqual(cb.decrypt(ca.encrypt("hello")), "hello")
        self.assertEqual(ca.decrypt(cb.encrypt("hi")), "hi")
        self.assertEqual(a.safety_number(), b.safety_number())

    def test_tampering_rejected(self):
        _, _, ca, cb = pair()
        frame = ca.encrypt("pay 10")
        frame["ct"] = flip(frame["ct"])
        with self.assertRaises(InvalidTag):
            cb.decrypt(frame)

    def test_replay_rejected(self):
        _, _, ca, cb = pair()
        frame = ca.encrypt("once")
        cb.decrypt(frame)
        with self.assertRaises(ValueError):
            cb.decrypt(frame)

    def test_altered_handshake_rejected(self):
        a, b = Handshake(), Handshake()
        hello = a.hello()
        hello["x"] = flip(hello["x"])
        with self.assertRaises(InvalidSignature):
            b.respond(hello)

    def test_mitm_changes_safety_number(self):
        a, m1, _, _ = pair()
        m2, b, _, _ = pair()
        self.assertNotEqual(a.safety_number(), b.safety_number())

    def test_identity_persists(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "me.key")
            first = Handshake(load_identity(path)).identity
            self.assertEqual(first, Handshake(load_identity(path)).identity)

    def test_bb84(self):
        self.assertEqual(run_bb84()["qber"], 0)
        self.assertGreater(run_bb84(eavesdrop=True)["qber"], 0.18)


if __name__ == "__main__":
    unittest.main()
