"""Bounded local admission-capacity and resource-exhaustion smoke test."""
import asyncio
from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
import server

async def main():
    server.MAX_CONNECTIONS_PER_IP=4
    server.MAX_CONNECTIONS=32
    async with serve(server.handler,"127.0.0.1",0,open_timeout=2) as listener:
        uri=f"ws://127.0.0.1:{listener.sockets[0].getsockname()[1]}"
        clients=await asyncio.gather(*(connect(uri,open_timeout=2) for _ in range(24)),
                                     return_exceptions=True)
        await asyncio.sleep(0.2)
        accepted=[c for c in clients if not isinstance(c,Exception) and c.close_code is None]
        rejected=[c for c in clients if not isinstance(c,Exception) and c.close_code==1013]
        assert len(accepted)<=4,f"per-IP cap exceeded: {len(accepted)}"
        assert len(rejected)>=20,f"excess connections not rejected: {len(rejected)}"
        await asyncio.gather(*(c.close() for c in accepted),return_exceptions=True)
        print(f"load smoke test passed: accepted={len(accepted)} rejected={len(rejected)}")
if __name__=="__main__": asyncio.run(main())
