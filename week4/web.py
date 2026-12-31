"""Local web client. Keys stay in this process; the browser is only the screen."""
import argparse
import json
import pathlib
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from bb84 import run_bb84
from session import add_arguments, connect

PAGE = pathlib.Path(__file__).with_name("index.html").read_bytes()


def make_handler(session, token, port):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _reply(self, code, body, ctype="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; script-src 'unsafe-inline'; "
                             "style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _allowed(self):
            # Host check blocks DNS rebinding; the token blocks other local pages.
            return (self.headers.get("Host") == f"127.0.0.1:{port}" and
                    secrets.compare_digest(self.headers.get("X-Token", "").encode(), token.encode()))

        def do_GET(self):
            if self.path == "/":
                return self._reply(200, PAGE, "text/html; charset=utf-8")
            if self.path != "/state" or not self._allowed():
                return self._reply(403, b"{}")
            state = {"status": session.status, "safety": session.safety,
                     "verified": session.verified, "events": session.events}
            self._reply(200, json.dumps(state).encode())

        def do_POST(self):
            if not self._allowed():
                return self._reply(403, b"{}")
            try:
                size = int(self.headers.get("Content-Length", 0))
                if not 0 <= size <= 32768:
                    return self._reply(413, b"{}")
                data = json.loads(self.rfile.read(size) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except ValueError:
                return self._reply(400, b"{}")
            result = {}
            if self.path == "/send" and data.get("text"):
                session.send(str(data["text"]))
                result = {"status": "sent", "channel": bool(session.channel),
                          "verified": session.verified}
            elif self.path == "/verify":
                session.confirm()
                result = {"status": "verified", "verified": session.verified,
                          "safety": session.safety}
            elif self.path == "/bb84":
                result = run_bb84(eavesdrop=bool(data.get("eavesdrop")))
            elif self.path not in ("/send",):
                return self._reply(404, b"{}")
            self._reply(200, json.dumps(result).encode())

    return Handler


def main():
    ap = argparse.ArgumentParser()
    add_arguments(ap)
    ap.add_argument("--web-port", type=int, default=8001)
    args = ap.parse_args()
    token = secrets.token_urlsafe(24)
    session = connect(args)
    server = ThreadingHTTPServer(("127.0.0.1", args.web_port),
                                 make_handler(session, token, args.web_port))
    print(f"Open http://127.0.0.1:{args.web_port}/#{token}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
