import json
import re
import socket
import threading
import unittest
import unittest.mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent_identity_bench import web
from agent_identity_bench.clock import SimulatedClock
from agent_identity_bench.dpop import make_proof
from agent_identity_bench.jose import sign_jwt
from agent_identity_bench.server import MAX_BODY, ToolServer, remote_tool
from agent_identity_bench.system import SystemFailure
from tests.keys import key


def serve(test: unittest.TestCase, server: ThreadingHTTPServer) -> str:
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    test.addCleanup(lambda: (server.shutdown(), server.server_close(), thread.join()))
    return f"http://127.0.0.1:{server.server_address[1]}"


class StubIssuer(ThreadingHTTPServer):
    """Answers /keys and /introspect with whatever the test put there."""
    daemon_threads = True

    def __init__(self):
        rsa = {**key("issuer").public.jwk(), "kid": "k", "use": "sig", "alg": "RS256"}
        self.answers = {"/keys": (200, {"keys": [{**rsa, "kid": "enc", "use": "enc", "alg": "RSA-OAEP"}, {"kty": "EC", "kid": "ec"}, rsa]}),
                        "/introspect": (200, {"active": True})}
        self.seen = []
        super().__init__(("127.0.0.1", 0), self.Handler)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.seen.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
            status, document = self.server.answers.get(self.path.partition("?")[0], (404, {}))
            body = document if isinstance(document, bytes) else json.dumps(document).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            if status == 302:
                self.send_header("Location", "/keys")
            self.end_headers()
            self.wfile.write(body)
        do_POST = do_GET

        def log_message(self, *_args):
            pass


class ToolServerTests(unittest.TestCase):
    def setUp(self):
        self.stub = StubIssuer()
        self.issuer = serve(self, self.stub)
        self.clock = SimulatedClock(1000)
        tool = remote_tool("records", self.issuer, f"{self.issuer}/keys", f"{self.issuer}/introspect", "s3", clock=self.clock)
        server = ToolServer(("127.0.0.1", 0), tool)
        self.url = serve(self, server)
        tool.base_url = self.url

    def token(self, **changes):
        return sign_jwt({"iss": self.issuer, "sub": "alice", "aud": "records", "scope": "records.read", "exp": 2000, "jti": "t",
                         **changes}, key("issuer"), {"kid": "k"})

    def call(self, token, action="read", **headers):
        answer = web.request("POST", f"{self.url}/{action}", headers={"Authorization": f"Bearer {token}", **headers})
        return answer.status, answer.json()

    def test_a_call_over_http_is_judged_as_in_process_and_logged(self):
        status, reply = self.call(self.token())
        self.assertEqual((status, reply["reason"], reply["entry"]["subject"]), (200, "accepted", "alice"))
        self.assertEqual(self.call(self.token(), "write")[0], 403)
        log = web.request("GET", f"{self.url}/log").json()
        self.assertEqual([e["status"] for e in log], [200, 403])

    def test_the_issuer_is_asked_with_the_tools_own_credentials(self):
        self.stub.answers["/introspect"] = (200, {"active": False})
        self.assertEqual(self.call(self.token()), (401, unittest.mock.ANY))
        self.assertIn("client_id=records&client_secret=s3", self.stub.seen[-1])

    def test_an_issuer_that_cannot_be_asked_is_neither_yes_nor_no(self):
        for answer in ((500, {}), (200, {}), (200, {"active": "true"}), (401, {"error": "invalid_client"}), (200, b"<html>")):
            with self.subTest(answer=answer):
                self.stub.answers["/introspect"] = answer
                self.assertEqual(self.call(self.token())[0], 503)
        self.assertEqual(web.request("GET", f"{self.url}/log").json(), [])

    def test_a_bound_token_works_with_a_proof_for_this_address(self):
        agent = key("agent")
        token = self.token(cnf={"jkt": agent.public.thumbprint})
        self.assertEqual(self.call(token)[0], 401)
        self.assertEqual(self.call(token, DPoP=make_proof(agent, "POST", f"{self.url}/read", 1000, token))[0], 200)

    def test_health_follows_the_issuers_keys(self):
        self.stub.answers["/keys"], good = (200, {"keys": []}), self.stub.answers["/keys"]
        self.assertEqual(web.request("GET", f"{self.url}/healthz").status, 503)
        self.stub.answers["/keys"] = good
        self.assertEqual(web.request("GET", f"{self.url}/healthz").status, 200)

    def test_a_connection_is_kept_until_somebody_ends_it(self):
        """Behind a gateway it decides how long the caller's connection can last as well."""
        with web.Connection(self.url) as connection:
            for _ in range(3):
                self.assertEqual(connection.request("POST", f"{self.url}/read").status, 401)
            self.assertEqual(connection.request("GET", f"{self.url}/log", headers={"Connection": "close"}).headers["Connection"], "close")
            with self.assertRaisesRegex(web.Ended, "the last answer said it was the last"):
                connection.request("GET", f"{self.url}/log")

    def test_what_is_in_a_body_is_never_taken_for_the_next_request(self):
        address = self.url.removeprefix("http://").split(":")
        hidden = "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"
        for head, status in ((f"GET /log HTTP/1.1\r\nContent-Length: {len(hidden)}", 200), ("GET /log HTTP/1.1\r\nTransfer-Encoding: chunked", 200),
                             ("POST /read HTTP/1.1\r\nTransfer-Encoding: chunked", 411), (f"POST /read HTTP/1.1\r\nContent-Length: {len(hidden)}", 401)):
            with self.subTest(head), socket.create_connection((address[0], int(address[1])), timeout=5) as connection:
                connection.sendall(f"{head}\r\nHost: x\r\n\r\n{hidden}".encode())
                connection.shutdown(socket.SHUT_WR)
                said = b""
                while more := connection.recv(65536):
                    said += more
                self.assertEqual(re.findall(rb"HTTP/1.1 (\d+)", said), [str(status).encode()])

    def test_requests_that_are_not_calls_are_refused(self):
        self.assertEqual(web.request("POST", f"{self.url}/read").status, 401)
        self.assertEqual(web.request("GET", f"{self.url}/read").status, 404)
        self.assertEqual(self.call(self.token(), "delete")[0], 404)
        self.assertEqual(self.call(self.token(), **{"Content-Length": str(MAX_BODY + 1)})[0], 413)


class WebTests(unittest.TestCase):
    def test_redirects_are_returned_and_not_followed(self):
        stub = StubIssuer()
        base = serve(self, stub)
        stub.answers["/go"] = (302, {})
        answer = web.request("GET", f"{base}/go?code=secret")
        self.assertEqual((answer.status, answer.headers["Location"]), (302, "/keys"))
        self.assertEqual(answer.where, f"{base}/go")

    def test_no_answer_and_no_json_are_failures_that_do_not_repeat_the_query(self):
        with self.assertRaises(SystemFailure) as caught:
            web.request("GET", "http://127.0.0.1:1/x?code=secret")
        self.assertNotIn("secret", str(caught.exception))
        with self.assertRaisesRegex(SystemFailure, "not http"):
            web.request("GET", "file:///etc/hosts")
        stub = StubIssuer()
        stub.answers["/html"] = (200, b"<html>")
        with self.assertRaisesRegex(SystemFailure, "without JSON"):
            web.request("GET", f"{serve(self, stub)}/html").json()
