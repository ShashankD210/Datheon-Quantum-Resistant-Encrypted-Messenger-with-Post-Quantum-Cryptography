"""Real-browser checks for the Week 4 local web UI security boundary."""
import os
import socket
import threading
import unittest
from http.server import ThreadingHTTPServer

from playwright.sync_api import sync_playwright

import web


class FakeSession:
    def __init__(self):
        self.status = "waiting for peer"
        self.safety = "TEST-SAFETY-NUMBER"
        self.verified = False
        self.events = [{
            "t": "00:00:00",
            "kind": "peer",
            "text": "<img src=x onerror=alert(1)>",
            "wire": "",
        }]
        self.sent = []
        self.sent_event = threading.Event()
        self.verified_event = threading.Event()

    def send(self, value):
        self.sent.append(value)
        self.sent_event.set()

    def confirm(self):
        self.verified = True
        self.status = "verified"
        self.verified_event.set()


class BrowserSecurityTests(unittest.TestCase):
    def test_browser_ui_headers_token_and_dom_safety(self):
        session = FakeSession()
        token = "browser-test-token"
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        server = ThreadingHTTPServer(
            ("127.0.0.1", port), web.make_handler(session, token, port)
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with sync_playwright() as playwright:
                browser_name = os.environ.get("DATHEON_BROWSER", "chromium").lower()
                browser_type = getattr(playwright, browser_name, None)
                self.assertIsNotNone(browser_type, f"unsupported browser: {browser_name}")
                browser = browser_type.launch(headless=True)
                try:
                    page = browser.new_page()
                    response = page.goto(f"http://127.0.0.1:{port}/#{token}")
                    self.assertIsNotNone(response)
                    self.assertEqual(response.status, 200)
                    headers = response.headers
                    self.assertEqual(headers.get("x-frame-options"), "DENY")
                    self.assertEqual(headers.get("x-content-type-options"), "nosniff")
                    self.assertEqual(headers.get("referrer-policy"), "no-referrer")
                    self.assertIn("frame-ancestors 'none'",
                                  headers.get("content-security-policy", ""))

                    page.wait_for_function(
                        "() => document.querySelector('#status').textContent === 'waiting for peer'"
                    )
                    page.wait_for_function(
                        "() => document.querySelector('#log').textContent.includes('<img src=x onerror=alert(1)>')"
                    )
                    self.assertEqual(page.locator("#log img").count(), 0)

                    page.locator("#text").fill("browser smoke test")
                    page.locator("#form button").click()
                    self.assertTrue(session.sent_event.wait(3))
                    self.assertEqual(session.sent, ["browser smoke test"])

                    page.locator("#verify").click()
                    self.assertTrue(session.verified_event.wait(3))
                    self.assertTrue(session.verified)

                    page.locator("#clean").click()
                    page.wait_for_function(
                        "() => document.querySelector('#bb').textContent.includes('Error rate')",
                        timeout=10000,
                    )

                    bad_token_status = page.evaluate("""async () => {
                        const response = await fetch('/state', {
                            headers: {'X-Token': 'incorrect-token'}
                        });
                        return response.status;
                    }""")
                    self.assertEqual(bad_token_status, 403)
                finally:
                    browser.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
