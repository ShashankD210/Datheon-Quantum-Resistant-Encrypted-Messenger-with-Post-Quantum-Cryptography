"""Authenticated room relay; payloads remain opaque to the relay."""
import asyncio
import hashlib
import hmac
import json
import logging
import time

from websockets.asyncio.server import broadcast, serve
from websockets.exceptions import ConnectionClosed

MAX_SIZE = 64 * 1024
RATE, BURST = 10, 20
MAX_ROOMS = 1000
MAX_CONNECTIONS = 500
MAX_CONNECTIONS_PER_IP = 4
JOIN_TIMEOUT = SEND_TIMEOUT = 10
MIN_ROOM_TOKEN_LENGTH = 32
rooms: dict[str, dict] = {}
ip_connections: dict[str, int] = {}
active_connections = 0
log = logging.getLogger("relay")


async def control(ws, kind):
    try:
        await ws.send(json.dumps({"type": kind}))
    except ConnectionClosed:
        pass


def _room_token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


async def handler(ws):
    global active_connections
    remote = getattr(ws, "remote_address", None)
    ip = str(remote[0]) if isinstance(remote, tuple) and remote else "unknown"
    if active_connections >= MAX_CONNECTIONS or ip_connections.get(ip, 0) >= MAX_CONNECTIONS_PER_IP:
        await ws.close(1013, "connection limit")
        return
    active_connections += 1
    ip_connections[ip] = ip_connections.get(ip, 0) + 1
    room = None
    peers = None
    joined = False
    try:
        try:
            hello = json.loads(await asyncio.wait_for(ws.recv(), JOIN_TIMEOUT))
            if not isinstance(hello, dict):
                raise ValueError
            room, token = hello["room"], hello["token"]
            if (not isinstance(room, str) or not 1 <= len(room) <= 64 or
                    not isinstance(token, str) or len(token) < MIN_ROOM_TOKEN_LENGTH):
                raise ValueError
        except (asyncio.TimeoutError, ValueError, KeyError, TypeError):
            await ws.close(1008, "bad join")
            return
        except ConnectionClosed:
            return

        digest = _room_token_digest(token)
        state = rooms.get(room)
        if state is None:
            if len(rooms) >= MAX_ROOMS:
                await ws.close(1013, "server full")
                return
            state = {"token_digest": digest, "peers": set()}
            rooms[room] = state
        elif not hmac.compare_digest(state["token_digest"], digest):
            await ws.close(1008, "room authentication failed")
            return

        peers = state["peers"]
        if len(peers) >= 2:
            await ws.close(1008, "room full")
            return
        peers.add(ws)
        joined = True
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
        active_connections -= 1
        remaining = ip_connections.get(ip, 1) - 1
        if remaining:
            ip_connections[ip] = remaining
        else:
            ip_connections.pop(ip, None)


async def main():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    async with serve(handler, "127.0.0.1", 8765, max_size=MAX_SIZE):
        log.info("listening on ws://127.0.0.1:8765")
        await asyncio.get_running_loop().create_future()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
