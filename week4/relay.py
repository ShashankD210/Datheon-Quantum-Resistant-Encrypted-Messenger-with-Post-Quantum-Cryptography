"""Untrusted relay: pairs two clients and forwards frames. It never holds a key.

--tamper changes one byte of each chat message to demonstrate detection.
"""
import argparse
import asyncio
import base64
import json
import time

LIMIT = 64 * 1024
RATE, BURST = 10, 20      # messages per second, per client
MAX_CONNECTIONS = 100
IDLE_TIMEOUT = 300        # seconds


class RateLimiter:
    """Simple token bucket rate limiter per connection."""

    def __init__(self, rate: float, burst: int):
        self.rate = rate
        self.burst = burst
        self.tokens = float(burst)
        self.last = time.monotonic()

    def allow(self) -> bool:
        now = time.monotonic()
        self.tokens = min(self.burst, self.tokens + (now - self.last) * self.rate)
        self.last = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--tamper", action="store_true")
    ap.add_argument("--idle-timeout", type=float, default=IDLE_TIMEOUT)
    ap.add_argument("--max-connections", type=int, default=MAX_CONNECTIONS)
    args = ap.parse_args()
    if args.idle_timeout <= 0 or args.max_connections < 1:
        ap.error("--idle-timeout must be positive and --max-connections must be at least 1")

    waiting = []
    active = 0

    async def expire_waiter(reader, writer):
        nonlocal active
        try:
            await asyncio.sleep(args.idle_timeout)
            for entry in waiting:
                if entry[0] is reader and entry[1] is writer:
                    waiting.remove(entry)
                    active -= 1
                    writer.close()
                    await writer.wait_closed()
                    break
        except asyncio.CancelledError:
            pass

    async def pipe(reader, writer, limiter):
        try:
            while line := await asyncio.wait_for(reader.readline(), args.idle_timeout):
                if not limiter.allow():
                    writer.close()
                    return
                msg = json.loads(line)
                if not isinstance(msg, dict):
                    raise ValueError("frame must be a JSON object")
                if msg.get("type") == "msg":
                    ciphertext = msg.get("ct")
                    if not isinstance(ciphertext, str):
                        raise ValueError("ciphertext must be a string")
                    print(f"relay sees ciphertext only: {ciphertext[:48]}...")
                    if args.tamper:
                        raw = bytearray(base64.b64decode(ciphertext, validate=True))
                        if not raw:
                            raise ValueError("empty ciphertext")
                        raw[0] ^= 1
                        msg["ct"] = base64.b64encode(raw).decode()
                writer.write((json.dumps(msg) + "\n").encode())
                await writer.drain()
        except (ConnectionError, ValueError, KeyError, TypeError, AttributeError,
                asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    async def handle(reader, writer):
        nonlocal active
        if active >= args.max_connections:
            writer.close()
            await writer.wait_closed()
            return
        active += 1
        limiter = RateLimiter(RATE, BURST)

        while waiting:
            first_r, first_w, expiry, first_limiter = waiting.pop()
            expiry.cancel()
            if not (first_r.at_eof() or first_w.is_closing()):
                break
            active -= 1
            first_w.close()
        else:
            expiry = asyncio.create_task(expire_waiter(reader, writer))
            waiting.append((reader, writer, expiry, limiter))
            return

        first_w.write(b'{"type":"role","role":"initiator"}\n')
        try:
            await asyncio.gather(
                pipe(first_r, writer, first_limiter),
                pipe(reader, first_w, limiter),
            )
        finally:
            active -= 2

    server = await asyncio.start_server(handle, args.host, args.port, limit=LIMIT)
    print(f"relay on {args.host}:{args.port} tamper={args.tamper}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
