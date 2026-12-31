"""Run: python test_relay.py"""
import asyncio
import json

from cryptography.exceptions import InvalidTag
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

import server
from client import handshake


async def main():
    async with serve(server.handler, "127.0.0.1", 0) as s:
        url = f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}"
        async with connect(url) as a, connect(url) as b:
            sa, sb = await asyncio.gather(handshake(a, "t", "test-room-token-with-at-least-32-chars"), handshake(b, "t", "test-room-token-with-at-least-32-chars"))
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
    async with serve(server.handler, "127.0.0.1", 0) as s:
        url = f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}"
        async with connect(url) as owner:
            await owner.send(json.dumps({"room": "auth", "token": "correct-room-token-with-at-least-32-chars"}))
            async with connect(url) as impostor:
                await impostor.send(json.dumps({"room": "auth", "token": "wrong-room-token-with-at-least-32-chars"}))
                try:
                    await impostor.recv()
                    raise AssertionError("wrong room token was accepted")
                except ConnectionClosed as exc:
                    assert exc.rcvd and exc.rcvd.code == 1008

    old_limit = server.MAX_CONNECTIONS_PER_IP
    server.MAX_CONNECTIONS_PER_IP = 1
    try:
        async with serve(server.handler, "127.0.0.1", 0) as s:
            url = f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}"
            async with connect(url) as first:
                await first.send(json.dumps({"room": "ip-limit", "token": "same-room-token-with-at-least-32-chars"}))
                async with connect(url) as second:
                    try:
                        await second.recv()
                        raise AssertionError("per-IP limit was not enforced")
                    except ConnectionClosed as exc:
                        assert exc.rcvd and exc.rcvd.code == 1013
    finally:
        server.MAX_CONNECTIONS_PER_IP = old_limit

    print("All tests passed")


asyncio.run(main())
