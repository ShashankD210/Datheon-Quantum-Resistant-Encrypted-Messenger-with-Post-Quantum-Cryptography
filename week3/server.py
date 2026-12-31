"""Zero-knowledge relay: forwards opaque bytes between two clients in a room."""
import asyncio
import json
import logging
import time

from websockets.asyncio.server import broadcast, serve
from websockets.exceptions import ConnectionClosed

MAX_SIZE = 64 * 1024      # largest frame accepted
RATE, BURST = 10, 20      # messages per second, per client
MAX_ROOMS = 1000
JOIN_TIMEOUT = SEND_TIMEOUT = 10
rooms: dict[str, set] = {}
log = logging.getLogger("relay")


async def control(ws, kind):
    try:
        await ws.send(json.dumps({"type": kind}))
    except ConnectionClosed:
        pass


async def handler(ws):
    try:
        hello = json.loads(await asyncio.wait_for(ws.recv(), JOIN_TIMEOUT))
        room = hello["room"]
        if not isinstance(room, str) or not 1 <= len(room) <= 64:
            raise ValueError
    except (asyncio.TimeoutError, ValueError, KeyError, TypeError):
        return await ws.close(1008, "bad join")
    except ConnectionClosed:
        return

    if room not in rooms and len(rooms) >= MAX_ROOMS:
        return await ws.close(1013, "server full")
    peers = rooms.setdefault(room, set())
    if len(peers) >= 2:
        return await ws.close(1008, "room full")
    peers.add(ws)
    tokens, last = BURST, time.monotonic()
    try:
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
            for p in list(peers - {ws}):
                try:
                    await asyncio.wait_for(p.send(data), SEND_TIMEOUT)
                except asyncio.TimeoutError:
                    p.transport.abort()   # drop a stalled receiver
                except ConnectionClosed:
                    pass
    except ConnectionClosed:
        pass
    finally:
        peers.discard(ws)
        for p in list(peers):
            await control(p, "peer_left")
        if not peers and rooms.get(room) is peers:
            del rooms[room]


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
