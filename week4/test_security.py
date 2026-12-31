import os
import stat
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature, InvalidTag

from bb84 import run_bb84
from qcrypto import Handshake, b64, load_identity, load_pin, save_pin, unb64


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

    def test_identity_file_permissions_and_pin_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            key_path = os.path.join(d, "identity.key")
            pin_path = os.path.join(d, "peer.pin")
            load_identity(key_path)
            save_pin(pin_path, "a" * 64)
            self.assertEqual(load_pin(pin_path), "a" * 64)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(key_path).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(pin_path).st_mode), 0o600)

    @unittest.skipUnless(hasattr(os, "symlink") and hasattr(os, "O_NOFOLLOW"),
                         "symlink protection is not available")
    def test_identity_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "target.key")
            link = os.path.join(d, "link.key")
            load_identity(target)
            os.symlink(target, link)
            with self.assertRaises(OSError):
                load_identity(link)

    def test_bb84(self):
        self.assertEqual(run_bb84()["qber"], 0)
        self.assertGreater(run_bb84(eavesdrop=True)["qber"], 0.18)


if __name__ == "__main__":
    unittest.main()
