"""Hybrid post-quantum handshake and encrypted channel.

Key exchange: X25519 + ML-KEM-768. Signatures: ML-DSA-65. Messages: AES-256-GCM.
"""
import base64
import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SUITE = b"qsecure-v1|X25519+ML-KEM-768|ML-DSA-65|AES-256-GCM"


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _digest(*parts: bytes) -> bytes:
    # Length-prefix each part so that field boundaries cannot be shifted.
    h = hashlib.sha256()
    for part in (SUITE, *parts):
        h.update(len(part).to_bytes(4, "big") + part)
    return h.digest()


def fingerprint(identity: bytes) -> str:
    return _digest(b"identity", identity).hex()


def load_identity(path):
    """Load the signing key from path, creating it on first use.

    The file holds an UNENCRYPTED private seed; 0600 permissions are enforced
    cross-platform.
    """
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        with open(path, "rb") as f:
            return mldsa.MLDSA65PrivateKey.from_seed_bytes(f.read())
    key = mldsa.MLDSA65PrivateKey.generate()
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes_raw())
    os.chmod(path, 0o600)
    return key


class Channel:
    """One direction per key, with a strict sequence number against replay."""

    def __init__(self, send_key: bytes, recv_key: bytes):
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self.sent = 0
        self.received = 0

    def encrypt(self, text: str) -> dict:
        nonce = self.sent.to_bytes(12, "big")
        ct = self._send.encrypt(nonce, text.encode(), SUITE)
        frame = {"type": "msg", "seq": self.sent, "ct": b64(ct)}
        self.sent += 1
        return frame

    def decrypt(self, frame: dict) -> str:
        if frame["seq"] != self.received:
            raise ValueError("replayed, dropped or reordered message")
        nonce = self.received.to_bytes(12, "big")
        plain = self._recv.decrypt(nonce, unb64(frame["ct"]), SUITE)
        self.received += 1
        return plain.decode()


class Handshake:
    def __init__(self, sign_key=None):
        self._sign = sign_key or mldsa.MLDSA65PrivateKey.generate()
        self.identity = self._sign.public_key().public_bytes_raw()
        self._x = x25519.X25519PrivateKey.generate()
        self._kem = None
        self._hello = None
        self.peer_identity = None

    def _xpub(self) -> bytes:
        return self._x.public_key().public_bytes_raw()

    def hello(self) -> dict:
        """Initiator, step 1."""
        self._kem = mlkem.MLKEM768PrivateKey.generate()
        kem_pub = self._kem.public_key().public_bytes_raw()
        self._hello = _digest(b"hello", self.identity, self._xpub(), kem_pub)
        return {"type": "hello", "id": b64(self.identity), "x": b64(self._xpub()),
                "kem": b64(kem_pub), "sig": b64(self._sign.sign(self._hello))}

    def respond(self, msg: dict):
        """Responder, step 2. Returns (reply, channel)."""
        peer_id, peer_x, kem_pub = (unb64(msg[k]) for k in ("id", "x", "kem"))
        hello = _digest(b"hello", peer_id, peer_x, kem_pub)
        mldsa.MLDSA65PublicKey.from_public_bytes(peer_id).verify(unb64(msg["sig"]), hello)
        secret, ct = mlkem.MLKEM768PublicKey.from_public_bytes(kem_pub).encapsulate()
        transcript = _digest(b"reply", hello, self.identity, self._xpub(), ct)
        self.peer_identity = peer_id
        i2r, r2i = self._keys(secret, peer_x, transcript)
        reply = {"type": "reply", "id": b64(self.identity), "x": b64(self._xpub()),
                 "ct": b64(ct), "sig": b64(self._sign.sign(transcript))}
        return reply, Channel(r2i, i2r)

    def finish(self, msg: dict) -> Channel:
        """Initiator, step 3."""
        peer_id, peer_x, ct = (unb64(msg[k]) for k in ("id", "x", "ct"))
        transcript = _digest(b"reply", self._hello, peer_id, peer_x, ct)
        mldsa.MLDSA65PublicKey.from_public_bytes(peer_id).verify(unb64(msg["sig"]), transcript)
        self.peer_identity = peer_id
        i2r, r2i = self._keys(self._kem.decapsulate(ct), peer_x, transcript)
        return Channel(i2r, r2i)

    def _keys(self, kem_secret: bytes, peer_x: bytes, transcript: bytes):
        x_secret = self._x.exchange(x25519.X25519PublicKey.from_public_bytes(peer_x))
        okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=transcript,
                   info=SUITE).derive(kem_secret + x_secret)
        return okm[:32], okm[32:]

    def safety_number(self) -> str:
        a, b = sorted([self.identity, self.peer_identity])
        h = _digest(b"safety", a, b).hex()[:32]
        return " ".join(h[i:i + 4] for i in range(0, 32, 4))
