"""Runs the real server and two real clients. Run: python test_e2e.py"""
import asyncio
import hashlib
import json
import os
import sys

ALICE = "alice-e2e-credential-000000000000000000000000"
BOB = "bob-e2e-credential-000000000000000000000000000"
MALLORY = "mallory-e2e-credential-000000000000000000000000"
users = {
    name: hashlib.sha256(secret.encode()).hexdigest()
    for name, secret in (("alice", ALICE), ("bob", BOB), ("mallory", MALLORY))
}
BASE_ENV = os.environ.copy()
BASE_ENV["DATHEON_RELAY_USERS"] = json.dumps(users)
PIPE = asyncio.subprocess.PIPE


async def start(*args, user=None, invitee=None):
    env = BASE_ENV.copy()
    if user:
        env["DATHEON_RELAY_USERNAME"], env["DATHEON_RELAY_CREDENTIAL"] = user
    if invitee:
        env["DATHEON_ROOM_INVITEE"] = invitee
    return await asyncio.create_subprocess_exec(
        sys.executable, "-u", *args, stdin=PIPE, stdout=PIPE,
        stderr=asyncio.subprocess.STDOUT, env=env)


async def expect(proc, text):
    seen = ""
    while text not in seen:
        line = await asyncio.wait_for(proc.stdout.readline(), 10)
        assert line, f"ended without {text!r}:\n{seen}"
        seen += line.decode()
    return seen


def type_(proc, line):
    proc.stdin.write((line + "\n").encode())


async def main():
    procs = [await start("server.py")]
    try:
        await expect(procs[0], "listening")
        a = await start("client.py", "create", "r", user=("alice", ALICE), invitee="bob")
        procs.append(a)
        await expect(a, "Room created")
        b = await start("client.py", "join", "r", user=("bob", BOB))
        procs.append(b)
        await expect(a, "match?")
        await expect(b, "match?")
        type_(a, "y")
        type_(b, "y")
        await expect(a, "Secure")
        await expect(b, "Secure")

        third = await start("client.py", "join", "r", user=("mallory", MALLORY))
        procs.append(third)
        out = (await asyncio.wait_for(third.communicate(), 10))[0].decode()
        assert "not invited" in out and "Traceback" not in out, out

        type_(a, "x" * 70000)
        await expect(a, "too long")
        for i in range(40):
            type_(a, f"line {i}")
        await expect(b, "line 39")

        a.stdin.close()
        await expect(b, "left")
        print("End-to-end test passed")
    finally:
        for p in procs:
            if p.returncode is None:
                p.kill()
                await p.wait()


asyncio.run(main())
