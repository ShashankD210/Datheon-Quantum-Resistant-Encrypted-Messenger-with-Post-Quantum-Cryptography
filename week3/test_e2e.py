"""Runs the real server and two real clients. Run: python test_e2e.py"""
import asyncio
import os
import sys

os.environ["DATHEON_ROOM_TOKEN"] = "e2e-test-room-token-with-at-least-32-characters"
PIPE = asyncio.subprocess.PIPE


async def start(*args):
    return await asyncio.create_subprocess_exec(
        sys.executable, "-u", *args, stdin=PIPE, stdout=PIPE,
        stderr=asyncio.subprocess.STDOUT)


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
        a, b = await start("client.py", "r"), await start("client.py", "r")
        procs += [a, b]
        await expect(a, "match?")
        await expect(b, "match?")
        type_(a, "y")
        type_(b, "y")
        await expect(a, "Secure")
        await expect(b, "Secure")

        third = await start("client.py", "r")
        procs.append(third)
        out = (await asyncio.wait_for(third.communicate(), 10))[0].decode()
        assert "room full" in out and "Traceback" not in out, out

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
