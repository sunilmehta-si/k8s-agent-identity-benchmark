import ssl
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from agent_identity_bench import web


class Cookies(BaseHTTPRequestHandler):
    """Answers with the cookie it was sent, and gives one out."""

    def do_GET(self):
        body = (self.headers.get("Cookie") or "none").encode()
        self.send_response(200)
        self.send_header("Set-Cookie", "session=1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class BrowserTests(unittest.TestCase):
    def setUp(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Cookies)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.url = f"http://127.0.0.1:{server.server_address[1]}/"

    def test_each_keeps_its_own_cookies(self):
        first, second = web.Browser(), web.Browser()
        self.assertEqual([first.request("GET", self.url).text for _ in range(2)], ["none", "session=1"])
        self.assertEqual(second.request("GET", self.url).text, "none")

    def test_the_certificate_authorities_are_read_once(self):
        web._trusted.cache_clear()
        self.addCleanup(web._trusted.cache_clear)
        with mock.patch.object(ssl, "create_default_context", wraps=ssl.create_default_context) as made:
            for _ in range(5):
                web.request("GET", self.url)
        self.assertEqual(made.call_count, 1)

    def test_a_certificate_and_the_name_in_it_are_checked(self):
        context = web._trusted(None)
        self.assertEqual((context.verify_mode, context.check_hostname), (ssl.CERT_REQUIRED, True))


if __name__ == "__main__":
    unittest.main()
