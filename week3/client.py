"""End-to-end encrypted chat client: python client.py ROOM [URL]"""
import asyncio
import json
import os
import sys
import threading

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed, InvalidURI

MAX_TEXT = 60_000   # bytes; leaves room for nonce and tag


class Session:
    """Keys and counters for one conversation."""

    def __init__(self, private, my_pub, peer_pub):
        shared = private.exchange(X25519PublicKey.from_public_bytes(peer_pub))
        low, high = sorted([my_pub, peer_pub])
        okm = HKDF(hashes.SHA256(), 64, salt=low + high,
                   info=b"relay-v1").derive(shared)
        k1, k2 = okm[:32], okm[32:]
        send, recv = (k1, k2) if my_pub == low else (k2, k1)
        self.tx, self.rx = AESGCM(send), AESGCM(recv)
        self.sent = self.received = 0
        digest = hashes.Hash(hashes.SHA256())
        digest.update(low + high)
        self.safety_code = digest.finalize()[:16].hex(" ", 2)

    def seal(self, text):
        nonce = self.sent.to_bytes(12, "big")   # never reused with this key
        self.sent += 1
        return nonce + self.tx.encrypt(nonce, text.encode(), None)

    def open(self, frame):
        nonce, body = frame[:12], frame[12:]
        if int.from_bytes(nonce, "big") != self.received:
            raise ValueError("replayed, dropped or reordered message")
        text = self.rx.decrypt(nonce, body, None).decode()
        self.received += 1
        return text


async def handshake(ws, room, action, username, credential, invitee=""):
    if action not in ("create", "join"):
        raise ValueError("room action must be create or join")
    if not username or not isinstance(credential, str) or len(credential) < 32:
        raise ValueError("set DATHEON_RELAY_USERNAME and a 32+ character DATHEON_RELAY_CREDENTIAL")
    request = {"action": action, "room": room, "username": username,
               "credential": credential}
    if action == "create":
        if not invitee:
            raise ValueError("set DATHEON_ROOM_INVITEE to the other registered username")
        request["invitee"] = invitee
    await ws.send(json.dumps(request))
    while True:
        msg = await ws.recv()
        if isinstance(msg, str):
            kind = json.loads(msg).get("type")
            if kind == "created":
                print("Room created; waiting for invited user...", flush=True)
            elif kind == "ready":
                break
    private = X25519PrivateKey.generate()
    my_pub = private.public_key().public_bytes_raw()
    await ws.send(my_pub)
    peer_pub = await ws.recv()
    if not isinstance(peer_pub, bytes):
        raise ConnectionError("peer left during key exchange")
    return Session(private, my_pub, peer_pub)


def read_stdin(loop, queue):
    for line in sys.stdin:
        loop.call_soon_threadsafe(queue.put_nowait, line.rstrip("\n"))
    loop.call_soon_threadsafe(queue.put_nowait, None)


async def main(room, url, action, username, credential, invitee=""):
    async with connect(url) as ws:
        print("Waiting for the other person...")
        session = await handshake(ws, room, action, username, credential, invitee)
        lines = asyncio.Queue()
        threading.Thread(target=read_stdin, daemon=True,
                         args=(asyncio.get_running_loop(), lines)).start()
        print("Safety code:", session.safety_code)
        print("Compare it by phone or in person. Do they match? (y/n)")
        if (await lines.get() or "").lower() != "y":
            print("Not confirmed, closing.")
            return
        print("Secure. Type a message.")

        async def receive():
            async for msg in ws:
                if isinstance(msg, str):
                    print("The other person left.")
                    return
                text = session.open(msg)
                print("peer>", "".join(c if c.isprintable() else "?" for c in text))
            print("Disconnected from the server.")

        async def send():
            while (line := await lines.get()) is not None:
                if len(line.encode()) > MAX_TEXT:
                    print("Message too long, not sent.")
                    continue
                await ws.send(session.seal(line))
                await asyncio.sleep(0.11)   # server allows 10 per second

        done, pending = await asyncio.wait(
            [asyncio.create_task(receive()), asyncio.create_task(send())],
            return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in done:
            task.result()


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: set DATHEON_RELAY_USERNAME and DATHEON_RELAY_CREDENTIAL; "
                 "python client.py create|join ROOM [URL]")
    action, room = sys.argv[1], sys.argv[2]
    try:
        asyncio.run(main(room,
                         sys.argv[3] if len(sys.argv) > 3 else "ws://127.0.0.1:8765",
                         action,
                         os.environ.get("DATHEON_RELAY_USERNAME", ""),
                         os.environ.get("DATHEON_RELAY_CREDENTIAL", ""),
                         os.environ.get("DATHEON_ROOM_INVITEE", "")))
    except KeyboardInterrupt:
        pass
    except ConnectionClosed as e:
        sys.exit(f"Connection closed: {e.rcvd.reason if e.rcvd else 'lost'}")
    except (OSError, InvalidURI) as e:
        sys.exit(f"Cannot connect: {e}")
    except InvalidTag:
        sys.exit("Stopped: a message failed authentication.")
    except ValueError as e:
        sys.exit(f"Stopped: {e}")
