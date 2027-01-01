"""Local demonstration relay; remote binding is disabled until TLS and auth exist."""
import argparse
import asyncio
import base64
import ipaddress
import json
import time

LIMIT = 64 * 1024
RATE, BURST = 10, 20
MAX_CONNECTIONS = 100
IDLE_TIMEOUT = 300
AUDIT_FIELDS = {"reason", "active_connections", "limit"}
AUDIT_EVENTS = {
    "connection_accepted", "connection_limit_rejected", "waiting_client_expired",
    "rate_limit_rejected", "protocol_or_connection_error", "pair_established",
    "pair_closed",
}


def audit_event(event, **fields):
    """Emit a minimal JSON event; never accept message, key, token or peer data."""
    record = {
        "component": "week4-relay",
        "event": event if isinstance(event, str) and event in AUDIT_EVENTS else "invalid_audit_event",
        "timestamp": round(time.time(), 3),
    }
    for key in AUDIT_FIELDS:
        value = fields.get(key)
        if key == "reason" and isinstance(value, str):
            record[key] = value[:48]
        elif key in {"active_connections", "limit"} and type(value) is int:
            record[key] = value
    print(json.dumps(record, separators=(",", ":"), sort_keys=True), flush=True)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value):
    raise ValueError("non-standard JSON constant")


def decode_frame(line):
    """Decode one bounded UTF-8 JSON frame and validate the message envelope."""
    if not isinstance(line, bytes) or len(line) > LIMIT:
        raise ValueError("frame exceeds limit")
    try:
        msg = json.loads(
            line.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("invalid JSON frame") from exc
    if not isinstance(msg, dict):
        raise ValueError("frame must be a JSON object")
    if msg.get("type") == "msg" and not isinstance(msg.get("ct"), str):
        raise ValueError("ciphertext must be a string")
    return msg


class RateLimiter:
    def __init__(self, rate, burst):
        self.rate, self.burst = rate, burst
        self.tokens = float(burst)
        self.last = time.monotonic()

    def allow(self):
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
        ap.error("idle timeout must be positive and max connections at least 1")
    try:
        loopback = args.host == "localhost" or ipaddress.ip_address(args.host).is_loopback
    except ValueError:
        loopback = False
    if not loopback:
        ap.error("Week 4 relay is unauthenticated and has no TLS; remote binding is disabled")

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
                    audit_event("waiting_client_expired", active_connections=active)
                    writer.close()
                    await writer.wait_closed()
                    break
        except asyncio.CancelledError:
            pass

    async def pipe(reader, writer, limiter):
        try:
            while True:
                line = await asyncio.wait_for(reader.readline(), args.idle_timeout)
                if not line:
                    break
                if not limiter.allow():
                    audit_event("rate_limit_rejected")
                    break
                msg = decode_frame(line)
                if args.tamper and msg.get("type") == "msg":
                    raw = bytearray(base64.b64decode(msg["ct"], validate=True))
                    if not raw:
                        raise ValueError("empty ciphertext")
                    raw[0] ^= 1
                    msg["ct"] = base64.b64encode(raw).decode("ascii")
                writer.write((json.dumps(msg) + "\n").encode("utf-8"))
                await writer.drain()
        except (ConnectionError, ValueError, KeyError, TypeError,
                AttributeError, asyncio.TimeoutError):
            audit_event("protocol_or_connection_error")
        finally:
            writer.close()

    async def handle(reader, writer):
        nonlocal active
        if active >= args.max_connections:
            audit_event("connection_limit_rejected",
                        active_connections=active, limit=args.max_connections)
            writer.close()
            await writer.wait_closed()
            return
        active += 1
        audit_event("connection_accepted", active_connections=active)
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

        audit_event("pair_established", active_connections=active)
        first_w.write(b'{"type":"role","role":"initiator"}\n')
        tasks = [
            asyncio.create_task(pipe(first_r, writer, first_limiter)),
            asyncio.create_task(pipe(reader, first_w, limiter)),
        ]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            active -= 2
            audit_event("pair_closed", active_connections=active)

    server = await asyncio.start_server(handle, args.host, args.port, limit=LIMIT)
    print(f"relay on {args.host}:{args.port} tamper={args.tamper}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
