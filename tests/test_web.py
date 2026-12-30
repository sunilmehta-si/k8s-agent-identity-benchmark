import json
import ssl
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from agent_identity_bench import certificate, web
from agent_identity_bench.system import SystemFailure
from tests.certificates import ROOT, TlsServer, issue, name, root
from tests.keys import key
from tests.test_server import serve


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


class Asking(BaseHTTPRequestHandler):
    """Answers with the names in the certificate it was shown."""

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        shown = self.connection.getpeercert(binary_form=True)
        body = json.dumps({"subject": shown and certificate.read(certificate.pem("CERTIFICATE", shown)).subject}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class CertificateTests(unittest.TestCase):
    """A server that asks for a certificate, takes a request without one, and ends the handshake over a wrong one."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.authority, now = Path(folder.name) / "authority", time.time()
        self.authority.write_text(root(now - 10, now + 3600))
        self.now = now
        server = TlsServer(Asking, self.authority)
        serve(self, server)
        self.url = f"{server.url}/x"

    def identity(self, begin=-10, end=300):
        leaf = issue(name(("O", "SPIRE"), ("CN", "planner")), certificate.public_key(key("leaf")), ROOT, key("root"), self.now + begin, self.now + end)
        return leaf + certificate.private_key(key("leaf"))

    def ask(self, identity):
        return web.Browser(authority=self.authority, identity=identity).request("POST", self.url, form={"a": "b"}).json()["subject"]

    def test_the_server_sees_who_presents_it_and_nobody_where_nothing_is(self):
        self.assertEqual(self.ask(self.identity()), "CN=planner,O=SPIRE")
        self.assertIsNone(self.ask(None))

    def test_a_certificate_the_server_does_not_take_is_a_refusal_with_its_reason(self):
        real, own = self.identity(), certificate.private_key(key("other"))
        for wrong, why in ((certificate.forged(real, key("other")) + own, "unknown ca|decrypt error|bad certificate"),
                           (self.identity(-20, -10), "certificate expired"), (certificate.claimed_key(real) + certificate.shown(real), "decrypt error")):
            with self.subTest(why), self.assertRaisesRegex(web.TlsRefused, f"the server ended the handshake: .*({why})"):
                self.ask(wrong)

    def test_whoever_comes_without_a_certificate_can_know_the_authority_by_its_text(self):
        said = web.Browser(authority=self.authority.read_text()).request("POST", self.url, form={"a": "b"}).json()
        self.assertIsNone(said["subject"])
        with self.assertRaisesRegex(SystemFailure, "the authority to check the server by cannot be read"):
            web.Browser(authority="no certificate")

    def test_a_server_that_is_not_there_or_not_known_refused_nothing(self):
        for url in ("https://localhost:1/x", self.url):
            with self.assertRaises(SystemFailure) as caught:
                web.Browser(identity=self.identity()).request("POST", url, form={})     # which trusts the system's authorities alone
            self.assertNotIsInstance(caught.exception, web.TlsRefused)

    def test_what_cannot_be_presented_is_said_without_showing_it(self):
        for wrong in ("s3cret", certificate.shown(self.identity())):
            with self.assertRaisesRegex(SystemFailure, "the certificate cannot be presented") as caught:
                self.ask(wrong)
            self.assertNotIn(wrong, str(caught.exception))

    def test_the_file_with_the_key_does_not_stay(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tempfile, "tempdir", folder):
            self.ask(self.identity())
            self.assertEqual(list(Path(folder).iterdir()), [])


class Staying(Asking):
    """Keeps the connection, and says which one a request came over. After `/last` it is closed, after `/gone` without a word,
    and `/old` is answered as a server of HTTP/1.0 would."""
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        shown = self.connection.getpeercert(binary_form=True) if isinstance(self.connection, ssl.SSLSocket) else None
        body = json.dumps({"from": f"{self.client_address[0]}:{self.client_address[1]}",
                           "subject": shown and certificate.read(certificate.pem("CERTIFICATE", shown)).subject}).encode()
        self.protocol_version = "HTTP/1.0" if self.path == "/old" else "HTTP/1.1"
        self.close_connection |= self.path == "/gone"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        if self.path == "/last":
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class ConnectionTests(CertificateTests):
    def setUp(self):
        super().setUp()
        self.trusted = self.authority.read_text()
        self.plain = serve(self, ThreadingHTTPServer(("127.0.0.1", 0), Staying))
        server = TlsServer(Staying, self.authority)
        serve(self, server)
        self.tls = server.url

    def ask(self, identity):
        with web.Connection(self.tls, self.trusted, identity) as connection:
            return connection.request("GET", f"{self.tls}/x").json()["subject"]

    def test_every_request_goes_over_the_one_connection(self):
        for url in (self.plain, self.tls):
            with self.subTest(url), web.Connection(url, self.trusted) as connection:
                came = {connection.request("GET", f"{url}/x").json()["from"] for _ in range(3)}
                self.assertEqual(came, {connection.address})

    def test_one_that_was_closed_is_not_opened_again_and_says_who_ended_it(self):
        for url in (self.plain, self.tls):
            for last, why in (("last", "the last answer said it was the last"), ("old", "the last answer was one of HTTP/1.0"), ("gone", "the server closed the connection")):
                with self.subTest(url=url, last=last), web.Connection(url, self.trusted) as connection:
                    connection.request("GET", f"{url}/{last}")
                    for _ in range(2):
                        with self.assertRaisesRegex(web.Ended, f"/x: {why}"):
                            connection.request("GET", f"{url}/x")

    def test_the_server_is_checked_and_its_certificate_can_be_read(self):
        with web.Connection(self.tls, self.trusted) as connection:
            self.assertEqual(certificate.read(connection.server).dns_names, ("localhost",))
        with web.Connection(self.plain) as connection:
            self.assertIsNone(connection.server)
        with self.assertRaisesRegex(SystemFailure, "certificate verify failed") as caught:
            web.Connection(self.tls.replace("localhost", "127.0.0.1"), self.trusted)
        self.assertNotIsInstance(caught.exception, web.TlsRefused)

    def test_it_is_for_one_server_and_http(self):
        with web.Connection(self.plain) as connection, self.assertRaisesRegex(SystemFailure, "not to where this is for"):
            connection.request("GET", "http://elsewhere.invalid/x")
        with self.assertRaisesRegex(SystemFailure, "not http"):
            web.Connection("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()
