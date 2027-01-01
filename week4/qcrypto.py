"""Hybrid post-quantum handshake and encrypted channel.

Key exchange: X25519 + ML-KEM-768. Signatures: ML-DSA-65. Messages: AES-256-GCM.
"""
import base64
import hashlib
import os
import pathlib
import secrets
import stat
import tempfile
import re

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SUITE = b"qsecure-v1|X25519+ML-KEM-768|ML-DSA-65|AES-256-GCM"
_PRIVATE_MODE = 0o600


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


def _open_private_file(path, flags, mode=_PRIVATE_MODE):
    """Open a private file without following symlinks where supported."""
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.fspath(path), flags, mode)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("identity and pin paths must be regular files")
        if info.st_nlink != 1:
            raise ValueError("identity and pin paths must not be hard-linked")
        if os.name == "posix":
            os.fchmod(fd, _PRIVATE_MODE)
            if stat.S_IMODE(os.fstat(fd).st_mode) != _PRIVATE_MODE:
                raise ValueError("could not enforce 0600 file permissions")
        return fd
    except Exception:
        os.close(fd)
        raise


_IDENTITY_MAGIC = b"QSK1"
_IDENTITY_SALT_BYTES = 16
_IDENTITY_NONCE_BYTES = 12
_KEYRING_SERVICE = "datheon.qsecure.identity"
_KEYRING_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_.@+-]{1,128}$")
CHANNEL_REKEY_INTERVAL = 100
_OS_KEYRING_MODULES = {
    "keyring.backends.SecretService",
    "keyring.backends.Windows",
    "keyring.backends.macOS",
}


def _native_keyring():
    """Return an explicitly supported OS keyring; reject plaintext fallback backends."""
    try:
        import keyring
        backend = keyring.get_keyring()
        module = backend.__class__.__module__
        if module not in _OS_KEYRING_MODULES or getattr(backend, "priority", 0) <= 0:
            raise ValueError(
                "no supported native OS keyring is available; configure Secret Service, "
                "Windows Credential Locker, or macOS Keychain, or use an encrypted file")
        return keyring
    except ImportError as exc:
        raise ValueError("install the pinned 'keyring' package to use keyring:// identities") from exc


def _keyring_account(identity_ref: str) -> str:
    prefix = "keyring://"
    if not isinstance(identity_ref, str) or not identity_ref.startswith(prefix):
        raise ValueError("invalid keyring identity reference")
    account = identity_ref[len(prefix):]
    if not _KEYRING_ACCOUNT_RE.fullmatch(account):
        raise ValueError("keyring identity account must be 1-128 safe characters")
    return account


def _load_keyring_identity(identity_ref: str):
    account = _keyring_account(identity_ref)
    backend = _native_keyring()
    stored = backend.get_password(_KEYRING_SERVICE, account)
    if stored is None:
        key = mldsa.MLDSA65PrivateKey.generate()
        backend.set_password(_KEYRING_SERVICE, account, b64(key.private_bytes_raw()))
        return key
    try:
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(unb64(stored))
    except Exception as exc:
        raise ValueError("native keyring identity is malformed; refusing to replace it") from exc


def _identity_key(password: str, salt: bytes) -> bytes:
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("identity password must contain at least 12 characters")
    return Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(
        password.encode("utf-8"))


def _write_identity(path, seed: bytes, password: str):
    target = pathlib.Path(path)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if target.is_symlink() or (target.exists() and not stat.S_ISREG(target.lstat().st_mode)):
        raise ValueError("identity path must be a regular file, not a symlink")
    salt, nonce = secrets.token_bytes(_IDENTITY_SALT_BYTES), secrets.token_bytes(_IDENTITY_NONCE_BYTES)
    key = _identity_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, seed, _IDENTITY_MAGIC)
    payload = _IDENTITY_MAGIC + salt + nonce + ciphertext
    fd, temp_path = tempfile.mkstemp(prefix=".qsecure-key-", dir=str(target.parent))
    try:
        if os.name == "posix":
            os.fchmod(fd, _PRIVATE_MODE)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, target)
        if os.name == "posix":
            os.chmod(target, _PRIVATE_MODE)
        try:
            dir_fd = os.open(str(target.parent), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(temp_path)
        except FileNotFoundError:
            pass
        raise


def load_identity(path, password=None):
    """Load/create an ML-DSA identity in an authenticated encrypted file.

    Existing legacy raw seeds are migrated in place after successful decoding.
    The passphrase is supplied by the caller (normally an environment variable),
    never stored beside the encrypted identity.
    """
    if not path:
        raise ValueError("identity path must not be empty")
    if isinstance(path, str) and path.startswith("keyring://"):
        return _load_keyring_identity(path)
    if not isinstance(password, str) or len(password) < 12:
        raise ValueError("set QSECURE_IDENTITY_PASSWORD to a passphrase of at least 12 characters")
    try:
        fd = _open_private_file(path, os.O_RDONLY)
    except FileNotFoundError:
        key = mldsa.MLDSA65PrivateKey.generate()
        _write_identity(path, key.private_bytes_raw(), password)
        return key
    with os.fdopen(fd, "rb") as stream:
        payload = stream.read()
    if payload.startswith(_IDENTITY_MAGIC):
        offset = len(_IDENTITY_MAGIC)
        salt = payload[offset:offset + _IDENTITY_SALT_BYTES]
        offset += _IDENTITY_SALT_BYTES
        nonce = payload[offset:offset + _IDENTITY_NONCE_BYTES]
        ciphertext = payload[offset + _IDENTITY_NONCE_BYTES:]
        if len(salt) != _IDENTITY_SALT_BYTES or len(nonce) != _IDENTITY_NONCE_BYTES:
            raise ValueError("encrypted identity file is truncated")
        try:
            seed = AESGCM(_identity_key(password, salt)).decrypt(
                nonce, ciphertext, _IDENTITY_MAGIC)
        except Exception as exc:
            raise ValueError("identity password is incorrect or file is damaged") from exc
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed)
    # One-time, explicit migration from the previous plaintext seed format.
    try:
        key = mldsa.MLDSA65PrivateKey.from_seed_bytes(payload)
    except Exception as exc:
        raise ValueError("identity file format is unknown or damaged") from exc
    _write_identity(path, key.private_bytes_raw(), password)
    return key


def rotate_identity(path, password=None):
    """Replace an identity; native keyring references need no file passphrase."""
    key = mldsa.MLDSA65PrivateKey.generate()
    if isinstance(path, str) and path.startswith("keyring://"):
        account = _keyring_account(path)
        backend = _native_keyring()
        _load_keyring_identity(path)  # Validate an existing value before replacement.
        backend.set_password(_KEYRING_SERVICE, account, b64(key.private_bytes_raw()))
    else:
        if os.path.lexists(path):
            load_identity(path, password)  # Verify current passphrase before replacement.
        _write_identity(path, key.private_bytes_raw(), password)
    return key.public_key().public_bytes_raw()


def load_pin(path):
    """Read a peer fingerprint without following symlinks."""
    if not path:
        return None
    try:
        fd = _open_private_file(path, os.O_RDONLY)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "r", encoding="ascii") as f:
        value = f.read().strip()
    if not value:
        raise ValueError("pin file is empty; remove it only after verifying the peer")
    return value


def save_pin(path, value: str):
    """Persist a verified peer fingerprint using private file permissions."""
    if not path:
        raise ValueError("pin path must not be empty")
    fd = _open_private_file(path, os.O_WRONLY | os.O_CREAT)
    os.ftruncate(fd, 0)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())


class Channel:
    """Directional AES-GCM channels with periodic one-way symmetric key evolution."""

    def __init__(self, send_key: bytes, recv_key: bytes):
        self._send_key = send_key
        self._recv_key = recv_key
        self._send = AESGCM(send_key)
        self._recv = AESGCM(recv_key)
        self.sent = 0
        self.received = 0

    @staticmethod
    def _next_key(current: bytes, sequence: int) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32,
                    salt=sequence.to_bytes(8, "big"),
                    info=SUITE + b"|symmetric-rekey-v1").derive(current)

    def encrypt(self, text: str) -> dict:
        nonce = self.sent.to_bytes(12, "big")
        ct = self._send.encrypt(nonce, text.encode(), SUITE)
        frame = {"type": "msg", "seq": self.sent, "ct": b64(ct)}
        self.sent += 1
        if self.sent % CHANNEL_REKEY_INTERVAL == 0:
            self._send_key = self._next_key(self._send_key, self.sent)
            self._send = AESGCM(self._send_key)
        return frame

    def decrypt(self, frame: dict) -> str:
        if frame["seq"] != self.received:
            raise ValueError("replayed, dropped or reordered message")
        nonce = self.received.to_bytes(12, "big")
        plain = self._recv.decrypt(nonce, unb64(frame["ct"]), SUITE)
        self.received += 1
        if self.received % CHANNEL_REKEY_INTERVAL == 0:
            self._recv_key = self._next_key(self._recv_key, self.received)
            self._recv = AESGCM(self._recv_key)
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
