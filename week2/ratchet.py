"""Hybrid Double Ratchet (X25519 + ML-KEM-768) with AES-256-GCM.

Learning implementation. NOT audited, NOT Signal's Triple Ratchet/SPQR.
The caller must supply an authenticated 32-byte shared secret and the
responder's authenticated public keys. All failures on untrusted input
raise RatchetError and leave the session unchanged.
"""
from __future__ import annotations

import copy
import struct
import threading
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey, MLKEM768PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = b"\x01"
LABEL = b"hybrid-ratchet/v2/"
MAX_SKIP = 1000      # most keys skipped in one chain
MAX_STORED = 2000    # most skipped keys kept in total
DH_LEN, KEM_PUB_LEN, KEM_CT_LEN = 32, 1184, 1088
HEADER_LEN = 1 + DH_LEN + KEM_PUB_LEN + KEM_CT_LEN + 8


class RatchetError(Exception):
    """A message or key was rejected."""


@dataclass(frozen=True)
class Header:
    dh: bytes        # sender's X25519 ratchet public key
    kem_pub: bytes   # sender's ML-KEM encapsulation key
    kem_ct: bytes    # ciphertext for the receiver's ML-KEM key
    pn: int          # length of the previous sending chain
    n: int           # message number in this chain

    def encode(self) -> bytes:
        return VERSION + self.dh + self.kem_pub + self.kem_ct + struct.pack(">II", self.pn, self.n)

    @classmethod
    def decode(cls, b: bytes) -> "Header":
        if len(b) != HEADER_LEN:
            raise RatchetError("bad header length")
        if b[:1] != VERSION:
            raise RatchetError("unsupported version")
        b = b[1:]
        a, c = DH_LEN, DH_LEN + KEM_PUB_LEN
        d = c + KEM_CT_LEN
        return cls(b[:a], b[a:c], b[c:d], *struct.unpack(">II", b[d:]))


@dataclass
class KeyPair:
    dh: X25519PrivateKey
    kem: MLKEM768PrivateKey

    @classmethod
    def generate(cls) -> "KeyPair":
        return cls(X25519PrivateKey.generate(), MLKEM768PrivateKey.generate())

    @property
    def public(self) -> tuple[bytes, bytes]:
        return (self.dh.public_key().public_bytes_raw(),
                self.kem.public_key().public_bytes_raw())


def _hkdf(secret: bytes, salt: bytes | None, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt,
                info=LABEL + info).derive(secret)


def _kdf_root(root: bytes, dh_ss: bytes, kem_ss: bytes,
              transcript: bytes) -> tuple[bytes, bytes]:
    """Mix both shared secrets, bound to the public values that produced them."""
    digest = hashes.Hash(hashes.SHA256())
    digest.update(transcript)
    out = _hkdf(dh_ss + kem_ss, root, b"root" + digest.finalize(), 64)
    return out[:32], out[32:]


def _hmac(key: bytes, data: bytes) -> bytes:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def _kdf_chain(ck: bytes) -> tuple[bytes, bytes]:
    """Return (next chain key, message key)."""
    return _hmac(ck, b"\x02"), _hmac(ck, b"\x01")


def _cipher(mk: bytes) -> tuple[AESGCM, bytes]:
    """Separate AES key and nonce. Safe only because mk is used once."""
    out = _hkdf(mk, None, b"message", 44)
    return AESGCM(out[:32]), out[32:]


@dataclass
class _State:
    root: bytes
    own: KeyPair
    peer_dh: bytes | None = None
    send_ck: bytes | None = None
    recv_ck: bytes | None = None
    send_ct: bytes = b""
    ns: int = 0
    nr: int = 0
    pn: int = 0
    skipped: dict = field(default_factory=dict)  # (dh, n) -> message key

    def clone(self) -> "_State":
        # Key objects are immutable and can be shared; only the dict is copied.
        c = copy.copy(self)
        c.skipped = dict(self.skipped)
        return c


class Session:
    def __init__(self, state: _State):
        self._s = state
        self._lock = threading.Lock()  # concurrent use must never reuse a key

    def __reduce__(self):
        raise TypeError("copying a session would reuse keys and nonces")

    @classmethod
    def initiator(cls, shared_secret: bytes, peer_dh: bytes, peer_kem: bytes) -> "Session":
        _check_secret(shared_secret)
        s = _State(root=shared_secret, own=KeyPair.generate(), peer_dh=peer_dh)
        _new_send_chain(s, peer_dh, peer_kem)
        return cls(s)

    @classmethod
    def responder(cls, shared_secret: bytes, own: KeyPair) -> "Session":
        _check_secret(shared_secret)
        return cls(_State(root=shared_secret, own=own))

    def encrypt(self, plaintext: bytes, ad: bytes = b"") -> tuple[bytes, bytes]:
        with self._lock:
            s = self._s
            if s.send_ck is None:
                raise RatchetError("responder must receive a message before sending")
            header = Header(*s.own.public, s.send_ct, s.pn, s.ns).encode()
            s.send_ck, mk = _kdf_chain(s.send_ck)
            s.ns += 1
            aead, nonce = _cipher(mk)
            return header, aead.encrypt(nonce, plaintext, _aad(ad, header))

    def decrypt(self, header: bytes, ciphertext: bytes, ad: bytes = b"") -> bytes:
        h = Header.decode(header)
        with self._lock:
            s = self._s.clone()  # committed only if authentication succeeds
            try:
                mk = s.skipped.pop((h.dh, h.n), None)
                if mk is None:
                    if h.dh != s.peer_dh or s.recv_ck is None:
                        _skip(s, h.pn)
                        _ratchet(s, h)
                    if h.n < s.nr:
                        raise RatchetError("replayed or expired message")
                    _skip(s, h.n)
                    s.recv_ck, mk = _kdf_chain(s.recv_ck)
                    s.nr += 1
                aead, nonce = _cipher(mk)
                plaintext = aead.decrypt(nonce, ciphertext, _aad(ad, header))
            except (InvalidTag, ValueError) as e:
                raise RatchetError("message rejected") from e
            self._s = s
            return plaintext


def _check_secret(secret: bytes) -> None:
    if len(secret) != 32:
        raise ValueError("shared secret must be 32 bytes")


def _aad(ad: bytes, header: bytes) -> bytes:
    return struct.pack(">I", len(ad)) + ad + header


def _new_send_chain(s: _State, peer_dh: bytes, peer_kem: bytes) -> None:
    try:
        kem_ss, s.send_ct = MLKEM768PublicKey.from_public_bytes(peer_kem).encapsulate()
        dh_ss = s.own.dh.exchange(X25519PublicKey.from_public_bytes(peer_dh))
    except ValueError as e:
        raise RatchetError("invalid peer public key") from e
    own_dh, own_kem = s.own.public
    s.root, s.send_ck = _kdf_root(s.root, dh_ss, kem_ss,
                                  own_dh + own_kem + s.send_ct + peer_dh)


def _ratchet(s: _State, h: Header) -> None:
    s.pn, s.ns, s.nr, s.peer_dh = s.ns, 0, 0, h.dh
    kem_ss = s.own.kem.decapsulate(h.kem_ct)
    dh_ss = s.own.dh.exchange(X25519PublicKey.from_public_bytes(h.dh))
    s.root, s.recv_ck = _kdf_root(s.root, dh_ss, kem_ss,
                                  h.dh + h.kem_pub + h.kem_ct + s.own.public[0])
    s.own = KeyPair.generate()
    _new_send_chain(s, h.dh, h.kem_pub)


def _skip(s: _State, until: int) -> None:
    if s.recv_ck is None:
        return
    if until - s.nr > MAX_SKIP:
        raise RatchetError("too many skipped messages")
    while s.nr < until:
        s.recv_ck, mk = _kdf_chain(s.recv_ck)
        s.skipped[(s.peer_dh, s.nr)] = mk
        s.nr += 1
    while len(s.skipped) > MAX_STORED:
        del s.skipped[next(iter(s.skipped))]  # drop oldest
