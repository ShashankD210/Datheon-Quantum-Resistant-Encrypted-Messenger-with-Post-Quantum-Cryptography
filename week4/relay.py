"""Untrusted relay: pairs two clients and forwards frames. It never holds a key.

--tamper changes one byte of each chat message to demonstrate detection.
"""
import argparse
import asyncio
import base64
import json

LIMIT = 64 * 1024


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--tamper", action="store_true")
    args = ap.parse_args()
    waiting = []

    async def pipe(reader, writer):
        try:
            while line := await reader.readline():
                msg = json.loads(line)
                if msg.get("type") == "msg":
                    print(f"relay sees ciphertext only: {msg['ct'][:48]}...")
                    if args.tamper:
                        raw = bytearray(base64.b64decode(msg["ct"]))
                        raw[0] ^= 1
                        msg["ct"] = base64.b64encode(raw).decode()
                writer.write((json.dumps(msg) + "\n").encode())
                await writer.drain()
        except (ConnectionError, ValueError, KeyError, TypeError, AttributeError):
            pass
        finally:
            writer.close()

    async def handle(reader, writer):
        while waiting:
            first_r, first_w = waiting.pop()
            # A client that left while waiting has already reached end of stream.
            if not (first_r.at_eof() or first_w.is_closing()):
                break
            first_w.close()
        else:
            waiting.append((reader, writer))
            return
        first_w.write(b'{"type":"role","role":"initiator"}\n')
        await asyncio.gather(pipe(first_r, writer), pipe(reader, first_w))

    server = await asyncio.start_server(handle, args.host, args.port, limit=LIMIT)
    print(f"relay on {args.host}:{args.port} tamper={args.tamper}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
