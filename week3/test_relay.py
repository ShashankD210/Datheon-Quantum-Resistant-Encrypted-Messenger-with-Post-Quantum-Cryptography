"""Run: python test_relay.py"""
import asyncio

from cryptography.exceptions import InvalidTag
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve

import server
from client import handshake


async def main():
    async with serve(server.handler, "127.0.0.1", 0) as s:
        url = f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}"
        async with connect(url) as a, connect(url) as b:
            sa, sb = await asyncio.gather(handshake(a, "t"), handshake(b, "t"))
            assert sa.safety_code == sb.safety_code
            secret = "meet at noon"
            await a.send(sa.seal(secret))
            frame = await b.recv()
            assert secret.encode() not in frame
            tampered = frame[:-1] + bytes([frame[-1] ^ 1])
            try:
                sb.open(tampered)
                raise AssertionError("tampering accepted")
            except InvalidTag:
                pass
            assert sb.open(frame) == secret
            try:
                sb.open(frame)
                raise AssertionError("replay accepted")
            except ValueError:
                pass
            await b.send(sb.seal("ok"))
            assert sa.open(await a.recv()) == "ok"
    print("All tests passed")


asyncio.run(main())
