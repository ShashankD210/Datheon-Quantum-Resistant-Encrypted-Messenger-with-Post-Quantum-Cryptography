"""Week 3 relay tests."""
import asyncio,json,io,logging,time,os,tempfile
from cryptography.exceptions import InvalidTag
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed
import server
from client import handshake
ALICE="alice-credential-test-000000000000000000000000"
BOB="bob-credential-test-00000000000000000000000000"
MALLORY="mallory-credential-test-000000000000000000000000"
def configure_users():
    server.USER_CREDENTIALS={u:server.credential_digest(s) for u,s in (("alice",ALICE),("bob",BOB),("mallory",MALLORY))}
def test_expiry():
    now=int(time.time())
    server.USER_CREDENTIALS=server.load_user_credentials(json.dumps({
        "alice":{"sha256":server.credential_digest(ALICE),"expires_at":now+60},
        "bob":{"sha256":server.credential_digest(BOB),"expires_at":now-1}}))
    assert server.credential_is_active("alice",now)
    assert not server.credential_is_active("bob",now)
    assert server._authenticated_user("alice",ALICE)
    assert not server._authenticated_user("bob",BOB)
    configure_users()
def test_audit():
    stream=io.StringIO()
    handler=logging.StreamHandler(stream)
    logger=logging.getLogger("relay")
    old=logger.level
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        server.audit_event("authentication_rejected","127.0.0.1",reason="invalid_auth")
        server.audit_event("authentication_succeeded","127.0.0.1","alice")
    finally:
        logger.removeHandler(handler)
        logger.setLevel(old)
    output=stream.getvalue()
    assert all(secret not in output for secret in (ALICE,BOB,MALLORY))
    events=[json.loads(line) for line in output.splitlines()]
    assert events[0]["event"]=="authentication_rejected" and events[1]["username"]=="alice"
    assert '"credential"' not in output.lower()
async def main():
    configure_users()
    test_expiry()
    test_audit()

    # Verify registry reload immediately closes an already authenticated session.
    configure_users()
    async with serve(server.handler,"127.0.0.1",0) as listener:
        url=f"ws://127.0.0.1:{listener.sockets[0].getsockname()[1]}"
        async with connect(url) as owner:
            await owner.send(json.dumps({"action":"create","room":"revoke-test","username":"alice","credential":ALICE,"invitee":"bob"}))
            assert json.loads(await owner.recv())["type"]=="created"
            with tempfile.NamedTemporaryFile("w",delete=False,encoding="utf-8") as registry:
                json.dump({"bob":server.credential_digest(BOB)},registry)
                registry_path=registry.name
            if os.name=="posix": os.chmod(registry_path,0o600)
            try: await server.reload_user_credentials(registry_path)
            finally: os.unlink(registry_path)
            try: await owner.recv()
            except ConnectionClosed as exc: assert exc.rcvd and exc.rcvd.code==1008
            else: raise AssertionError("revoked session remained connected")
    configure_users()
    server.rooms.clear()
    async with serve(server.handler,"127.0.0.1",0) as listener:
        url=f"ws://127.0.0.1:{listener.sockets[0].getsockname()[1]}"
        async with connect(url) as a,connect(url) as b:
            sa,sb=await asyncio.gather(handshake(a,"t","create","alice",ALICE,"bob"),handshake(b,"t","join","bob",BOB))
            assert sa.safety_code==sb.safety_code
            secret="meet at noon"
            await a.send(sa.seal(secret))
            frame=await b.recv()
            assert secret.encode() not in frame
            try: sb.open(frame[:-1]+bytes([frame[-1]^1]))
            except InvalidTag: pass
            else: raise AssertionError("tampering accepted")
            assert sb.open(frame)==secret
            try: sb.open(frame)
            except ValueError: pass
            else: raise AssertionError("replay accepted")
            await b.send(sb.seal("ok"))
            assert sa.open(await a.recv())=="ok"
    server.rooms.clear()
    async with serve(server.handler,"127.0.0.1",0) as listener:
        url=f"ws://127.0.0.1:{listener.sockets[0].getsockname()[1]}"
        async with connect(url) as owner:
            await owner.send(json.dumps({"action":"create","room":"auth","username":"alice","credential":ALICE,"invitee":"bob"}))
            for username,credential,action,invitee in [
                ("bob","wrong-bob-credential-00000000000000000000","join",None),
                ("mallory",MALLORY,"join",None),("bob",BOB,"create","alice")]:
                async with connect(url) as client:
                    req={"action":action,"room":"auth","username":username,"credential":credential}
                    if invitee: req["invitee"]=invitee
                    await client.send(json.dumps(req))
                    try: await client.recv()
                    except ConnectionClosed as exc: assert exc.rcvd and exc.rcvd.code==1008
                    else: raise AssertionError("unauthorized room request accepted")
    print("All tests passed")
asyncio.run(main())
