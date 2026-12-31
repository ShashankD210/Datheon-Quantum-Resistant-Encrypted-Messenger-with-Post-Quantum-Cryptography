"""Network session shared by the terminal and web clients."""
import json
import os
import pathlib
import socket
import threading
import time

from qcrypto import Handshake, fingerprint, load_identity, load_pin, save_pin

MAX_CHARS = 2000
MAX_EVENTS = 500
MAX_FRAME_BYTES = 64 * 1024
IDLE_TIMEOUT = 300


def add_arguments(ap):
    ap.add_argument("--host", default="127.0.0.1", help="relay host")
    ap.add_argument("--port", type=int, default=8765, help="relay port")
    ap.add_argument("--identity", help="encrypted identity file (requires password environment variable)")
    ap.add_argument("--identity-password-env", default="QSECURE_IDENTITY_PASSWORD",
                    help="environment variable holding the identity passphrase")
    ap.add_argument("--pin", help="file that remembers the verified peer")


def connect(args):
    try:
        password = os.environ.get(args.identity_password_env) if args.identity else None
        return Session(args.host, args.port, args.identity, args.pin, password)
    except ValueError as exc:
        raise SystemExit(f"Cannot load identity/configuration: {exc}")
    except OSError as exc:
        raise SystemExit(f"Cannot connect to relay: {exc}. Is relay.py running?")


class Session:
    def __init__(self, host="127.0.0.1", port=8765, identity=None, pin=None, identity_password=None):
        self.events = []
        self.channel = None
        self.status = "waiting for peer"
        self.safety = ""
        self.verified = False
        self._lock = threading.RLock()
        self._closed = False
        self._hs = Handshake(load_identity(identity, identity_password) if identity else None)
        self._pin = pathlib.Path(pin) if pin else None
        self._sock = socket.create_connection((host, port))
        self._idle_timer = None
        self._start_idle_timer()
        threading.Thread(target=self._read, daemon=True).start()

    def _start_idle_timer(self):
        if self._closed:
            return
        if self._idle_timer is not None:
            self._idle_timer.cancel()
        self._idle_timer = threading.Timer(IDLE_TIMEOUT, self._idle_close)
        self._idle_timer.daemon = True
        self._idle_timer.start()

    def _idle_close(self):
        self._close("IDLE_TIMEOUT", "Session closed due to inactivity.")

    def _reset_idle_timer(self):
        self._start_idle_timer()

    def log(self, kind, text, wire=""):
        self.events.append({"t": time.strftime("%H:%M:%S"), "kind": kind,
                            "text": text, "wire": wire})
        if len(self.events) > MAX_EVENTS:
            del self.events[:len(self.events) - MAX_EVENTS]

    def _write(self, obj):
        self._sock.sendall((json.dumps(obj) + "\n").encode())

    def _ready(self, channel):
        pinned = load_pin(self._pin) if self._pin else None
        if pinned:
            if pinned != fingerprint(self._hs.peer_identity):
                raise ValueError("peer identity differs from the pinned one")
        self.channel = channel
        self.safety = self._hs.safety_number()
        if pinned:
            self.verified = True
            self.status = "encrypted, identity matches pinned peer"
            self.log("system", "Handshake complete. Peer matches the pinned identity.")
        else:
            self.status = "encrypted, identity NOT verified"
            self.log("system", "Handshake complete. Compare the safety number by phone "
                               f"or in person: {self.safety}")

    def _read(self):
        try:
            stream = self._sock.makefile("r", encoding="utf-8")
            while True:
                line = stream.readline(MAX_FRAME_BYTES + 1)
                if not line:
                    break
                if len(line.encode("utf-8")) > MAX_FRAME_BYTES or not line.endswith("\n"):
                    raise ValueError("frame exceeds maximum size")
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise ValueError("frame must be a JSON object")
                kind = msg["type"]
                with self._lock:
                    if self._closed:
                        return
                    self._reset_idle_timer()
                    if kind == "role" and msg["role"] == "initiator":
                        self._write(self._hs.hello())
                    elif kind == "hello" and not self.channel:
                        reply, channel = self._hs.respond(msg)
                        self._write(reply)
                        self._ready(channel)
                    elif kind == "reply" and not self.channel:
                        self._ready(self._hs.finish(msg))
                    elif kind == "msg" and self.channel:
                        self.log("peer", self.channel.decrypt(msg), msg["ct"])
                    else:
                        raise ValueError(f"unexpected frame: {kind}")
            self._close("peer disconnected", "Connection closed.")
        except Exception as exc:
            self._close("COMPROMISED", "Security check failed "
                        f"({type(exc).__name__}). Session closed.")

    def _close(self, status, text):
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._idle_timer is not None:
                self._idle_timer.cancel()
                self._idle_timer = None
            self.channel = None
            self.verified = False
            self.status = status
            self.log("alert", text)
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def send(self, text):
        with self._lock:
            if not self.channel or self._closed:
                self.log("alert", "No secure channel. Message not sent.")
                return
            if len(text) > MAX_CHARS:
                self.log("alert", f"Message over {MAX_CHARS} characters. Not sent.")
                return
            try:
                frame = self.channel.encrypt(text)
                self._write(frame)
            except (OSError, UnicodeError):
                self._close("CONNECTION_ERROR", "Message could not be sent; session closed.")
                return
            self.log("me", text, frame["ct"])
            self._reset_idle_timer()

    def confirm(self):
        with self._lock:
            if self.channel and not self._closed:
                self.verified = True
                self.status = "encrypted, identity verified by user"
                if self._pin:
                    try:
                        save_pin(self._pin, fingerprint(self._hs.peer_identity))
                    except (OSError, ValueError):
                        self.status = "encrypted, identity verified for this session; pin save failed"
                        self.log("alert", "Peer verified for this session, but the pin could not be saved securely.")
