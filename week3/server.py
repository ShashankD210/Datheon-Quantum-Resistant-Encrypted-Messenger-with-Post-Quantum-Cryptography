"""User-authenticated room relay with expiring and revocable credentials."""
import asyncio, hashlib, hmac, json, logging, os, signal, ssl, stat, time
from websockets.asyncio.server import broadcast, serve
from websockets.exceptions import ConnectionClosed

MAX_SIZE=64*1024
RATE,BURST=10,20
MAX_ROOMS,MAX_CONNECTIONS,MAX_CONNECTIONS_PER_IP=1000,500,4
JOIN_TIMEOUT=SEND_TIMEOUT=10
MIN_CREDENTIAL_LENGTH=32
rooms={}
ip_connections={}
active_connections=0
USER_CREDENTIALS={}
ACTIVE_SESSIONS={}
log=logging.getLogger("relay")

def credential_digest(credential):
    return hashlib.sha256(credential.encode("utf-8")).hexdigest()

def load_user_credentials(raw):
    """Accept legacy digest strings or records with sha256 and optional expires_at."""
    try:
        users=json.loads(raw)
    except (TypeError,json.JSONDecodeError) as exc:
        raise ValueError("relay user registry must be valid JSON") from exc
    if not isinstance(users,dict) or not users:
        raise ValueError("at least one relay user credential must be configured")
    normalized={}
    for username,value in users.items():
        if (not isinstance(username,str) or not 1<=len(username)<=64 or
            not username.replace("_","").replace("-","").isalnum()):
            raise ValueError("invalid relay username")
        if isinstance(value,str):
            digest,expires_at=value,None
        elif isinstance(value,dict):
            digest,expires_at=value.get("sha256"),value.get("expires_at")
            if expires_at is not None and (isinstance(expires_at,bool) or
                not isinstance(expires_at,int) or expires_at<=0):
                raise ValueError("expires_at must be a positive Unix timestamp")
        else:
            raise ValueError("invalid relay credential record")
        if (not isinstance(digest,str) or len(digest)!=64 or
            any(ch not in "0123456789abcdef" for ch in digest)):
            raise ValueError("invalid SHA-256 digest")
        normalized[username]={"sha256":digest,"expires_at":expires_at}
    return normalized

def credential_is_active(username,now=None):
    record=USER_CREDENTIALS.get(username)
    if isinstance(record,str):
        return True
    if not isinstance(record,dict):
        return False
    expires=record.get("expires_at")
    return expires is None or expires>(int(time.time()) if now is None else now)

def _authenticated_user(username,credential):
    if (not isinstance(username,str) or not isinstance(credential,str) or
        len(credential)<MIN_CREDENTIAL_LENGTH or not credential_is_active(username)):
        return False
    record=USER_CREDENTIALS.get(username)
    expected=record if isinstance(record,str) else record.get("sha256") if record else None
    return expected is not None and hmac.compare_digest(expected,credential_digest(credential))

def audit_event(event,ip="unknown",username=None,reason=None):
    record={"event":event,"source_ip":ip,"timestamp":int(time.time())}
    if username: record["username"]=username
    if reason: record["reason"]=reason
    log.info(json.dumps(record,sort_keys=True,separators=(",",":")))

def read_registry_file(path):
    flags=os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_CLOEXEC",0)
    fd=os.open(path,flags)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("credential registry must be a regular file")
        if os.name=="posix" and stat.S_IMODE(info.st_mode)&0o077:
            raise ValueError("credential registry permissions must be 0600 or stricter")
        with os.fdopen(fd,"r",encoding="utf-8") as stream:
            fd=-1
            return load_user_credentials(stream.read())
    finally:
        if fd>=0:
            os.close(fd)

async def reload_user_credentials(path):
    global USER_CREDENTIALS
    updated=read_registry_file(path)
    previous=USER_CREDENTIALS
    USER_CREDENTIALS=updated
    for username,sessions in list(ACTIVE_SESSIONS.items()):
        old=previous.get(username)
        new=updated.get(username)
        old_digest=old if isinstance(old,str) else old.get("sha256") if old else None
        new_digest=new.get("sha256") if new else None
        if new_digest!=old_digest or not credential_is_active(username):
            audit_event("credential_revoked",username=username,reason="registry_reload")
            for ws in list(sessions):
                await ws.close(1008,"credential revoked or expired")

async def expire_sessions():
    while True:
        await asyncio.sleep(5)
        now=int(time.time())
        for username,sessions in list(ACTIVE_SESSIONS.items()):
            if not credential_is_active(username,now):
                audit_event("credential_expired",username=username,reason="expiry")
                for ws in list(sessions):
                    await ws.close(1008,"credential expired")

async def control(ws,kind):
    try:
        await ws.send(json.dumps({"type":kind}))
    except ConnectionClosed:
        pass

async def handler(ws):
    global active_connections
    remote=getattr(ws,"remote_address",None)
    ip=str(remote[0]) if isinstance(remote,tuple) and remote else "unknown"
    if active_connections>=MAX_CONNECTIONS or ip_connections.get(ip,0)>=MAX_CONNECTIONS_PER_IP:
        audit_event("connection_rejected",ip,reason="connection_limit")
        await ws.close(1013,"connection limit")
        return
    active_connections+=1
    ip_connections[ip]=ip_connections.get(ip,0)+1
    room=peers=username=None
    joined=False
    try:
        try:
            hello=json.loads(await asyncio.wait_for(ws.recv(),JOIN_TIMEOUT))
            if not isinstance(hello,dict): raise ValueError
            action,room=hello["action"],hello["room"]
            username,credential=hello["username"],hello["credential"]
            invitee=hello.get("invitee","")
            if (action not in ("create","join") or not isinstance(room,str) or
                not 1<=len(room)<=64 or not _authenticated_user(username,credential)):
                raise ValueError
            if action=="create" and (not isinstance(invitee,str) or
                invitee not in USER_CREDENTIALS or invitee==username or
                not credential_is_active(invitee)):
                raise ValueError
        except (asyncio.TimeoutError,ValueError,KeyError,TypeError):
            audit_event("authentication_rejected",ip,reason="invalid_request_or_credentials")
            await ws.close(1008,"authentication or room request failed")
            return
        except ConnectionClosed:
            return
        ACTIVE_SESSIONS.setdefault(username,set()).add(ws)
        audit_event("authentication_succeeded",ip,username)
        state=rooms.get(room)
        if action=="create":
            if state is not None:
                audit_event("room_admission_rejected",ip,username,"room_exists")
                await ws.close(1008,"room already exists")
                return
            if len(rooms)>=MAX_ROOMS:
                audit_event("room_admission_rejected",ip,username,"room_capacity")
                await ws.close(1013,"server full")
                return
            state={"owner":username,"members":{username,invitee},"peers":set()}
            rooms[room]=state
            await control(ws,"created")
        elif state is None:
            audit_event("room_admission_rejected",ip,username,"room_missing")
            await ws.close(1008,"room does not exist; create it explicitly first")
            return
        elif username not in state["members"]:
            audit_event("room_admission_rejected",ip,username,"not_invited")
            await ws.close(1008,"user is not invited to this room")
            return
        peers=state["peers"]
        if len(peers)>=2:
            audit_event("room_admission_rejected",ip,username,"room_full")
            await ws.close(1008,"room full")
            return
        peers.add(ws)
        joined=True
        audit_event("room_joined",ip,username)
        tokens,last=BURST,time.monotonic()
        if len(peers)==2: broadcast(peers,json.dumps({"type":"ready"}))
        async for data in ws:
            if not credential_is_active(username):
                await ws.close(1008,"credential expired or revoked")
                break
            now=time.monotonic()
            tokens,last=min(BURST,tokens+(now-last)*RATE),now
            if tokens<1:
                await ws.close(1008,"rate limit")
                break
            tokens-=1
            if not isinstance(data,bytes):
                await ws.close(1003,"binary only")
                break
            log.info("relaying %d opaque bytes",len(data))
            for peer in list(peers-{ws}):
                try: await asyncio.wait_for(peer.send(data),SEND_TIMEOUT)
                except asyncio.TimeoutError: peer.transport.abort()
                except ConnectionClosed: pass
    except ConnectionClosed:
        pass
    finally:
        if joined and peers is not None:
            peers.discard(ws)
            for peer in list(peers): await control(peer,"peer_left")
            if not peers and room is not None:
                state=rooms.get(room)
                if state is not None and state["peers"] is peers: del rooms[room]
        if username:
            sessions=ACTIVE_SESSIONS.get(username)
            if sessions:
                sessions.discard(ws)
                if not sessions: ACTIVE_SESSIONS.pop(username,None)
            audit_event("disconnected",ip,username)
        active_connections-=1
        remaining=ip_connections.get(ip,1)-1
        if remaining: ip_connections[ip]=remaining
        else: ip_connections.pop(ip,None)

async def main():
    global USER_CREDENTIALS
    logging.basicConfig(level=logging.INFO,format="%(message)s")
    registry_path=os.environ.get("DATHEON_RELAY_USERS_FILE")
    USER_CREDENTIALS=(read_registry_file(registry_path) if registry_path else
        load_user_credentials(os.environ.get("DATHEON_RELAY_USERS","")))
    host=os.environ.get("DATHEON_RELAY_HOST","127.0.0.1")
    cert,key=os.environ.get("DATHEON_TLS_CERT"),os.environ.get("DATHEON_TLS_KEY")
    tls=None
    if host not in ("127.0.0.1","::1","localhost"):
        if not cert or not key:
            raise SystemExit("TLS certificate and key are required when relay binds beyond loopback")
        tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version=ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(cert,key)
    elif bool(cert)!=bool(key):
        raise SystemExit("configure both DATHEON_TLS_CERT and DATHEON_TLS_KEY")
    loop=asyncio.get_running_loop()
    if registry_path and hasattr(signal,"SIGHUP"):
        loop.add_signal_handler(signal.SIGHUP,
            lambda: asyncio.create_task(reload_user_credentials(registry_path)))
    expiry_task=asyncio.create_task(expire_sessions())
    try:
        async with serve(handler,host,8765,max_size=MAX_SIZE,ssl=tls):
            log.info("listening on %s://%s:8765","wss" if tls else "ws",host)
            await loop.create_future()
    finally:
        expiry_task.cancel()

if __name__=="__main__":
    try: asyncio.run(main())
    except KeyboardInterrupt: pass
