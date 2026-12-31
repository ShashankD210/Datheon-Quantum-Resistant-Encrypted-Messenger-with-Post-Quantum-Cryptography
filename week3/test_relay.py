"""Run: python test_relay.py"""
import asyncio
import json
import io
import logging

from cryptography.exceptions import InvalidTag
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

import server
from client import handshake

ALICE = "alice-credential-test-000000000000000000000000"
BOB = "bob-credential-test-00000000000000000000000000"
MALLORY = "mallory-credential-test-00000000000000000000"


def configure_users():
    server.USER_CREDENTIALS = {
        "alice": server.credential_digest(ALICE),
        "bob": server.credential_digest(BOB),
        "mallory": server.credential_digest(MALLORY),
    }


def test_audit_events_never_log_credentials():
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    logger = logging.getLogger("relay")
    previous_level = logger.level
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        server.audit_event("authentication_rejected", "127.0.0.1", reason="invalid_auth")
        server.audit_event("authentication_succeeded", "127.0.0.1", "alice")
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)
    output = stream.getvalue()
    assert ALICE not in output and BOB not in output and MALLORY not in output
    records = [json.loads(line) for line in output.splitlines()]
    assert records[0]["event"] == "authentication_rejected"
    assert records[1]["username"] == "alice"
    assert '"credential"' not in output.lower()


async def main():
    configure_users()
    test_audit_events_never_log_credentials()
    server.rooms.clear()
    async with serve(server.handler, "127.0.0.1", 0) as s:
        url = f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}"
        async with connect(url) as a, connect(url) as b:
            sa, sb = await asyncio.gather(
                handshake(a, "t", "create", "alice", ALICE, "bob"),
                handshake(b, "t", "join", "bob", BOB))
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

    server.rooms.clear()
    async with serve(server.handler, "127.0.0.1", 0) as s:
        url = f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}"
        async with connect(url) as owner:
            await owner.send(json.dumps({
                "action": "create", "room": "auth", "username": "alice",
                "credential": ALICE, "invitee": "bob"}))
            async with connect(url) as impostor:
                await impostor.send(json.dumps({
                    "action": "join", "room": "auth", "username": "bob",
                    "credential": "wrong-bob-credential-00000000000000000000"}))
                try:
                    await impostor.recv()
                    raise AssertionError("wrong user credential was accepted")
                except ConnectionClosed as exc:
                    assert exc.rcvd and exc.rcvd.code == 1008
            async with connect(url) as uninvited:
                await uninvited.send(json.dumps({
                    "action": "join", "room": "auth", "username": "mallory",
                    "credential": MALLORY}))
                try:
                    await uninvited.recv()
                    raise AssertionError("uninvited account was accepted")
                except ConnectionClosed as exc:
                    assert exc.rcvd and exc.rcvd.code == 1008
            async with connect(url) as squatter:
                await squatter.send(json.dumps({
                    "action": "create", "room": "auth", "username": "bob",
                    "credential": BOB, "invitee": "alice"}))
                try:
                    await squatter.recv()
                    raise AssertionError("duplicate room creation was accepted")
                except ConnectionClosed as exc:
                    assert exc.rcvd and exc.rcvd.code == 1008

    old_limit = server.MAX_CONNECTIONS_PER_IP
    server.MAX_CONNECTIONS_PER_IP = 1
    server.rooms.clear()
    try:
        async with serve(server.handler, "127.0.0.1", 0) as s:
            url = f"ws://127.0.0.1:{s.sockets[0].getsockname()[1]}"
            async with connect(url) as first:
                await first.send(json.dumps({
                    "action": "create", "room": "ip-limit", "username": "alice",
                    "credential": ALICE, "invitee": "bob"}))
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
