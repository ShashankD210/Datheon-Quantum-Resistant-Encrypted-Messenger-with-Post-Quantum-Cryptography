import os
import stat
import tempfile
import unittest
import sys
import types
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature, InvalidTag

from bb84 import run_bb84
from qcrypto import (Handshake, b64, load_identity, load_pin, save_pin, unb64, rotate_identity)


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

    def test_channel_rekeys_automatically_across_epochs(self):
        _, _, ca, cb = pair()
        for i in range(250):
            message = f"epoch-message-{i}"
            self.assertEqual(cb.decrypt(ca.encrypt(message)), message)
        self.assertEqual(ca.sent, 250)
        self.assertEqual(cb.received, 250)
        self.assertEqual(ca._send_key, cb._recv_key)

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
            first = Handshake(load_identity(path, "correct horse battery staple")).identity
            self.assertEqual(first, Handshake(load_identity(path, "correct horse battery staple")).identity)
            with open(path, "rb") as stream:
                self.assertNotIn(load_identity(path, "correct horse battery staple").private_bytes_raw(),
                                 stream.read())

    def test_identity_file_permissions_and_pin_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            key_path = os.path.join(d, "identity.key")
            pin_path = os.path.join(d, "peer.pin")
            load_identity(key_path, "test passphrase longer than 12")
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
            load_identity(target, "test passphrase longer than 12")
            os.symlink(target, link)
            with self.assertRaises(OSError):
                load_identity(link, "test passphrase longer than 12")

    def test_encrypted_identity_rejects_wrong_password_and_rotates(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "identity.key")
            password = "a sufficiently long test passphrase"
            first = load_identity(path, password).public_key().public_bytes_raw()
            with self.assertRaises(ValueError):
                load_identity(path, "wrong passphrase value")
            second = rotate_identity(path, password)
            self.assertNotEqual(first, second)
            self.assertEqual(load_identity(path, password).public_key().public_bytes_raw(), second)

    def test_legacy_identity_is_migrated_to_encrypted_storage(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "legacy.key")
            legacy = Handshake()._sign
            with open(path, "wb") as stream:
                stream.write(legacy.private_bytes_raw())
            loaded = load_identity(path, "migration passphrase long")
            self.assertEqual(loaded.public_key().public_bytes_raw(),
                             legacy.public_key().public_bytes_raw())
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(4), b"QSK1")

    def test_bb84(self):
        self.assertEqual(run_bb84()["qber"], 0)
        self.assertGreater(run_bb84(eavesdrop=True)["qber"], 0.18)



    def test_native_keyring_identity_round_trip_and_rotation(self):
        values = {}

        class FakeBackend:
            priority = 1

        FakeBackend.__module__ = "keyring.backends.SecretService"
        backend = FakeBackend()
        keyring_module = types.ModuleType("keyring")
        keyring_module.get_keyring = lambda: backend
        keyring_module.get_password = lambda service, account: values.get((service, account))
        keyring_module.set_password = lambda service, account, value: values.__setitem__((service, account), value)

        with patch.dict(sys.modules, {"keyring": keyring_module}):
            first = load_identity("keyring://test-user")
            second = load_identity("keyring://test-user")
            self.assertEqual(first.public_key().public_bytes_raw(),
                             second.public_key().public_bytes_raw())
            self.assertTrue(values[("datheon.qsecure.identity", "test-user")])
            old = first.public_key().public_bytes_raw()
            rotate_identity("keyring://test-user")
            current = load_identity("keyring://test-user").public_key().public_bytes_raw()
            self.assertNotEqual(old, current)

    def test_keyring_rejects_insecure_fallback_backend(self):
        class FakeBackend:
            priority = 1
        backend = FakeBackend()
        keyring_module = types.ModuleType("keyring")
        keyring_module.get_keyring = lambda: backend
        with patch.dict(sys.modules, {"keyring": keyring_module}):
            with self.assertRaisesRegex(ValueError, "no supported native OS keyring"):
                load_identity("keyring://test-user")t
import sys
import types
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature, InvalidTag

from bb84 import run_bb84
from qcrypto import (Handshake, b64, load_identity, load_pin, save_pin, unb64, rotate_identity)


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
            first = Handshake(load_identity(path, "correct horse battery staple")).identity
            self.assertEqual(first, Handshake(load_identity(path, "correct horse battery staple")).identity)
            with open(path, "rb") as stream:
                self.assertNotIn(load_identity(path, "correct horse battery staple").private_bytes_raw(),
                                 stream.read())

    def test_identity_file_permissions_and_pin_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            key_path = os.path.join(d, "identity.key")
            pin_path = os.path.join(d, "peer.pin")
            load_identity(key_path, "test passphrase longer than 12")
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
            load_identity(target, "test passphrase longer than 12")
            os.symlink(target, link)
            with self.assertRaises(OSError):
                load_identity(link, "test passphrase longer than 12")

    def test_encrypted_identity_rejects_wrong_password_and_rotates(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "identity.key")
            password = "a sufficiently long test passphrase"
            first = load_identity(path, password).public_key().public_bytes_raw()
            with self.assertRaises(ValueError):
                load_identity(path, "wrong passphrase value")
            second = rotate_identity(path, password)
            self.assertNotEqual(first, second)
            self.assertEqual(load_identity(path, password).public_key().public_bytes_raw(), second)

    def test_legacy_identity_is_migrated_to_encrypted_storage(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "legacy.key")
            legacy = Handshake()._sign
            with open(path, "wb") as stream:
                stream.write(legacy.private_bytes_raw())
            loaded = load_identity(path, "migration passphrase long")
            self.assertEqual(loaded.public_key().public_bytes_raw(),
                             legacy.public_key().public_bytes_raw())
            with open(path, "rb") as stream:
                self.assertEqual(stream.read(4), b"QSK1")

    def test_bb84(self):
        self.assertEqual(run_bb84()["qber"], 0)
        self.assertGreater(run_bb84(eavesdrop=True)["qber"], 0.18)


if __name__ == "__main__":
    unittest.main()


    def test_native_keyring_identity_round_trip_and_rotation(self):
        values = {}

        class FakeBackend:
            priority = 1

        FakeBackend.__module__ = "keyring.backends.SecretService"
        backend = FakeBackend()
        keyring_module = types.ModuleType("keyring")
        keyring_module.get_keyring = lambda: backend
        keyring_module.get_password = lambda service, account: values.get((service, account))
        keyring_module.set_password = lambda service, account, value: values.__setitem__((service, account), value)

        with patch.dict(sys.modules, {"keyring": keyring_module}):
            first = load_identity("keyring://test-user")
            second = load_identity("keyring://test-user")
            self.assertEqual(first.public_key().public_bytes_raw(),
                             second.public_key().public_bytes_raw())
            self.assertTrue(values[("datheon.qsecure.identity", "test-user")])
            old = first.public_key().public_bytes_raw()
            rotate_identity("keyring://test-user")
            current = load_identity("keyring://test-user").public_key().public_bytes_raw()
            self.assertNotEqual(old, current)

    def test_keyring_rejects_insecure_fallback_backend(self):
        class FakeBackend:
            priority = 1
        backend = FakeBackend()
        keyring_module = types.ModuleType("keyring")
        keyring_module.get_keyring = lambda: backend
        with patch.dict(sys.modules, {"keyring": keyring_module}):
            with self.assertRaisesRegex(ValueError, "no supported native OS keyring"):
                load_identity("keyring://test-user")
\n\nif __name__ == "__main__":\n    unittest.main()\n

    def test_channel_rekeys_automatically_across_epochs(self):
        _, _, ca, cb = pair()
        for i in range(250):
            message = f"epoch-message-{i}"
            self.assertEqual(cb.decrypt(ca.encrypt(message)), message)
        self.assertEqual(ca.sent, 250)
        self.assertEqual(cb.received, 250)
        self.assertEqual(ca._send_key, cb._recv_key)



if __name__ == "__main__":
    unittest.main()
