"""End-to-end checks with a real relay on a local port."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

from session import Session

HERE = os.path.dirname(os.path.abspath(__file__))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(condition, seconds=5):
    end = time.time() + seconds
    while time.time() < end:
        if condition():
            return True
        time.sleep(0.05)
    return False


class NetworkTests(unittest.TestCase):
    def start(self, script, *args):
        p = subprocess.Popen([sys.executable, "-u", os.path.join(HERE, script), *args],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.addCleanup(p.communicate)
        self.addCleanup(p.kill)
        return p, p.stdout.readline()

    def relay(self, *extra):
        port = free_port()
        self.start("relay.py", "--port", str(port), *extra)
        return port

    def pair(self, port, a=None, b=None):
        a, b = dict(a or {}), dict(b or {})
        for options in (a, b):
            if options.get("identity"):
                options.setdefault("identity_password", "network test passphrase")
        a = Session(port=port, **a)
        time.sleep(0.2)
        b = Session(port=port, **b)
        self.addCleanup(a._sock.close)
        self.addCleanup(b._sock.close)
        return a, b

    def test_week4_relay_refuses_remote_bind(self):
        result = subprocess.run(
            [sys.executable, os.path.join(HERE, "relay.py"), "--host", "0.0.0.0"],
            capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("remote binding is disabled", result.stderr)

    def test_idle_timeout_closes_without_deadlock(self):
        a, b = self.pair(self.relay())
        self.assertTrue(wait(lambda: a.channel and b.channel))
        a._idle_close()
        self.assertEqual(a.status, "IDLE_TIMEOUT")
        self.assertIsNone(a.channel)
        self.assertFalse(a.verified)

    def test_delivery_limit_and_close(self):
        a, b = self.pair(self.relay())
        self.assertTrue(wait(lambda: a.channel and b.channel))
        a.send("x" * 70000)
        a.send("hello")
        self.assertTrue(wait(lambda: b.events[-1]["text"] == "hello"))
        b.confirm()
        a._sock.shutdown(socket.SHUT_RDWR)
        self.assertTrue(wait(lambda: b.channel is None))
        self.assertFalse(b.verified)

    def test_abandoned_waiting_client(self):
        port = self.relay()
        socket.create_connection(("127.0.0.1", port)).close()
        time.sleep(0.3)
        a, b = self.pair(port)
        self.assertTrue(wait(lambda: a.channel and b.channel))

    def test_waiting_relay_client_expires(self):
        port = free_port()
        self.start("relay.py", "--port", str(port), "--idle-timeout", "0.2")
        client = socket.create_connection(("127.0.0.1", port))
        client.settimeout(2)
        self.assertEqual(client.recv(1), b"")
        client.close()

    def test_relay_connection_limit_includes_waiting_clients(self):
        port = free_port()
        self.start("relay.py", "--port", str(port), "--max-connections", "1")
        first = socket.create_connection(("127.0.0.1", port))
        second = socket.create_connection(("127.0.0.1", port))
        second.settimeout(2)
        self.assertEqual(second.recv(1), b"")
        first.close()
        second.close()

    def test_tamper_detected(self):
        a, b = self.pair(self.relay("--tamper"))
        self.assertTrue(wait(lambda: a.channel and b.channel))
        a.send("pay 10")
        self.assertTrue(wait(lambda: b.status == "COMPROMISED"))

    def test_pinning(self):
        with tempfile.TemporaryDirectory() as d:
            f = lambda n: os.path.join(d, n)
            alice = {"identity": f("a.key"), "pin": f("a.pin")}
            bob = {"identity": f("b.key")}
            a, b = self.pair(self.relay(), alice, bob)
            self.assertTrue(wait(lambda: a.channel and b.channel))
            a.confirm()
            a, b = self.pair(self.relay(), alice, bob)
            self.assertTrue(wait(lambda: a.verified))
            a, b = self.pair(self.relay(), alice, {"identity": f("mallory.key")})
            self.assertTrue(wait(lambda: a.status == "COMPROMISED"))

    def test_web_rejects_bad_requests(self):
        port, web_port = self.relay(), free_port()
        _, line = self.start("web.py", "--port", str(port), "--web-port", str(web_port))
        token = line.split("#")[1].strip()

        def status(path, body=None, tok=token):
            req = urllib.request.Request(f"http://127.0.0.1:{web_port}{path}", data=body,
                                         headers={"X-Token": tok})
            try:
                with urllib.request.urlopen(req, timeout=3) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                e.close()
                return e.code

        self.assertEqual(status("/state"), 200)
        req = urllib.request.Request(f"http://127.0.0.1:{web_port}/state", headers={"X-Token": token})
        with urllib.request.urlopen(req, timeout=3) as response:
            self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(response.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
            self.assertIn("camera=()", response.headers.get("Permissions-Policy", ""))
        self.assertEqual(status("/state", tok="wrong"), 403)
        self.assertEqual(status("/send", b"not json"), 400)
        self.assertEqual(status("/send", b"[1]"), 400)
        self.assertEqual(status("/nope", b"{}"), 404)


    def test_malformed_frame_closes_both_paired_connections(self):
        port = self.relay()
        first = socket.create_connection(("127.0.0.1", port))
        second = socket.create_connection(("127.0.0.1", port))
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        first.settimeout(2)
        second.settimeout(2)
        time.sleep(0.1)
        # The first connection receives a role banner when the pair is formed.
        # Consume that valid protocol frame before asserting both sockets close.
        greeting = bytearray()
        while not greeting.endswith(b"\n"):
            chunk = first.recv(1)
            self.assertTrue(chunk, "relay closed before sending the role banner")
            greeting.extend(chunk)
        self.assertIn(b'"role":"initiator"', greeting)
        first.sendall(b"{not-json}\n")
        self.assertEqual(second.recv(1), b"")
        self.assertEqual(first.recv(1), b"")

    def test_relay_rejects_malformed_and_oversized_frames(self):
        payloads = [
            b"{not-json}\n",
            b"[]\n",
            b'{"type":"msg","ct":7}\n',
            b"x" * (64 * 1024 + 1) + b"\n",
        ]
        for payload in payloads:
            with self.subTest(payload_length=len(payload)):
                port = self.relay()
                first = socket.create_connection(("127.0.0.1", port))
                second = socket.create_connection(("127.0.0.1", port))
                self.addCleanup(first.close)
                self.addCleanup(second.close)
                second.settimeout(2)
                time.sleep(0.1)
                first.sendall(payload)
                self.assertEqual(second.recv(1), b"")


if __name__ == "__main__":
    unittest.main()
