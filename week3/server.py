"""User-authenticated room relay; payloads remain opaque to the relay."""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import ssl
import time

from websockets.asyncio.server import broadcast, serve
from websockets.exceptions import ConnectionClosed

MAX_SIZE = 64 * 1024
RATE, BURST = 10, 20
MAX_ROOMS = 1000
MAX_CONNECTIONS = 500
MAX_CONNECTIONS_PER_IP = 4
JOIN_TIMEOUT = SEND_TIMEOUT = 10
MIN_CREDENTIAL_LENGTH = 32
rooms: dict[str, dict] = {}
ip_connections: dict[str, int] = {}
active_connections = 0
USER_CREDENTIALS: dict[str, str] = {}
log = logging.getLogger("relay")


def credential_digest(credential: str) -> str:
    return hashlib.sha256(credential.encode("utf-8")).hexdigest()


def load_user_credentials(raw: str) -> dict[str, str]:
    """Load username -> SHA-256 digest of a high-entropy per-user credential."""
    try:
        users = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError("DATHEON_RELAY_USERS must be a JSON username-to-digest object") from exc
    if not isinstance(users, dict) or not users:
        raise ValueError("at least one relay user credential must be configured")
    for username, digest in users.items():
        if (not isinstance(username, str) or not 1 <= len(username) <= 64 or
                not username.replace("_", "").replace("-", "").isalnum() or
                not isinstance(digest, str) or len(digest) != 64 or
                any(ch not in "0123456789abcdef" for ch in digest)):
            raise ValueError("relay user registry contains an invalid username or SHA-256 digest")
    return users


def audit_event(event: str, ip: str = "unknown", username: str | None = None,
                reason: str | None = None) -> None:
    """Emit JSON audit events without credentials, room names, or payloads."""
    record = {"event": event, "source_ip": ip, "timestamp": int(time.time())}
    if username:
        record["username"] = username
    if reason:
        record["reason"] = reason
    log.info(json.dumps(record, sort_keys=True, separators=(",", ":")))


def _authenticated_user(username, credential) -> bool:
    if (not isinstance(username, str) or not isinstance(credential, str) or
            len(credential) < MIN_CREDENTIAL_LENGTH):
        return False
    expected = USER_CREDENTIALS.get(username)
    supplied = credential_digest(credential)
    return expected is not None and hmac.compare_digest(expected, supplied)


async def control(ws, kind):
    try:
        await ws.send(json.dumps({"type": kind}))
    except ConnectionClosed:
        pass


async def handler(ws):
    global active_connections
    remote = getattr(ws, "remote_address", None)
    ip = str(remote[0]) if isinstance(remote, tuple) and remote else "unknown"
    if active_connections >= MAX_CONNECTIONS or ip_connections.get(ip, 0) >= MAX_CONNECTIONS_PER_IP:
        audit_event("connection_rejected", ip, reason="connection_limit")
        await ws.close(1013, "connection limit")
        return
    active_connections += 1
    ip_connections[ip] = ip_connections.get(ip, 0) + 1
    room = None
    peers = None
    joined = False
    username = None
    try:
        try:
            hello = json.loads(await asyncio.wait_for(ws.recv(), JOIN_TIMEOUT))
            if not isinstance(hello, dict):
                raise ValueError
            action, room = hello["action"], hello["room"]
            username, credential = hello["username"], hello["credential"]
            invitee = hello.get("invitee", "")
            if (action not in ("create", "join") or not isinstance(room, str) or
                    not 1 <= len(room) <= 64 or not _authenticated_user(username, credential)):
                raise ValueError
            if action == "create" and (not isinstance(invitee, str) or
                                       invitee not in USER_CREDENTIALS or invitee == username):
                raise ValueError
        except (asyncio.TimeoutError, ValueError, KeyError, TypeError):
            audit_event("authentication_rejected", ip, reason="invalid_request_or_credentials")
            await ws.close(1008, "authentication or room request failed")
            return
        except ConnectionClosed:
            return

        audit_event("authentication_succeeded", ip, username)
        state = rooms.get(room)
        if action == "create":
            if state is not None:
                audit_event("room_admission_rejected", ip, username, "room_exists")
                await ws.close(1008, "room already exists")
                return
            if len(rooms) >= MAX_ROOMS:
                audit_event("room_admission_rejected", ip, username, "room_capacity")
                await ws.close(1013, "server full")
                return
            state = {"owner": username, "members": {username, invitee}, "peers": set()}
            rooms[room] = state
            await control(ws, "created")
        elif state is None:
            audit_event("room_admission_rejected", ip, username, "room_missing")
            await ws.close(1008, "room does not exist; create it explicitly first")
            return
        elif username not in state["members"]:
            audit_event("room_admission_rejected", ip, username, "not_invited")
            await ws.close(1008, "user is not invited to this room")
            return

        peers = state["peers"]
        if len(peers) >= 2:
            audit_event("room_admission_rejected", ip, username, "room_full")
            await ws.close(1008, "room full")
            return
        peers.add(ws)
        joined = True
        audit_event("room_joined", ip, username)
        tokens, last = BURST, time.monotonic()
        if len(peers) == 2:
            broadcast(peers, json.dumps({"type": "ready"}))
        async for data in ws:
            now = time.monotonic()
            tokens, last = min(BURST, tokens + (now - last) * RATE), now
            if tokens < 1:
                await ws.close(1008, "rate limit")
                break
            tokens -= 1
            if not isinstance(data, bytes):
                await ws.close(1003, "binary only")
                break
            log.info("relaying %d opaque bytes", len(data))
            for peer in list(peers - {ws}):
                try:
                    await asyncio.wait_for(peer.send(data), SEND_TIMEOUT)
                except asyncio.TimeoutError:
                    peer.transport.abort()
                except ConnectionClosed:
                    pass
    except ConnectionClosed:
        pass
    finally:
        if joined and peers is not None:
            peers.discard(ws)
            for peer in list(peers):
                await control(peer, "peer_left")
            if not peers and room is not None:
                state = rooms.get(room)
                if state is not None and state["peers"] is peers:
                    del rooms[room]
        if username:
            audit_event("disconnected", ip, username)
        active_connections -= 1
        remaining = ip_connections.get(ip, 1) - 1
        if remaining:
            ip_connections[ip] = remaining
        else:
            ip_connections.pop(ip, None)


async def main():
    global USER_CREDENTIALS
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    USER_CREDENTIALS = load_user_credentials(os.environ.get("DATHEON_RELAY_USERS", ""))
    host = os.environ.get("DATHEON_RELAY_HOST", "127.0.0.1")
    cert, key = os.environ.get("DATHEON_TLS_CERT"), os.environ.get("DATHEON_TLS_KEY")
    tls = None
    if host not in ("127.0.0.1", "::1", "localhost"):
        if not cert or not key:
            raise SystemExit("TLS certificate and key are required when relay binds beyond loopback")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cert, key)
    elif bool(cert) != bool(key):
        raise SystemExit("configure both DATHEON_TLS_CERT and DATHEON_TLS_KEY")
    async with serve(handler, host, 8765, max_size=MAX_SIZE, ssl=tls):
        scheme = "wss" if tls else "ws"
        log.info("listening on %s://%s:8765", scheme, host)
        await asyncio.get_running_loop().create_future()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
