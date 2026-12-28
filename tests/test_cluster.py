import json
import shutil
import ssl
import subprocess
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agent_identity_bench.clock import SimulatedClock
from agent_identity_bench.cluster import Cluster, Step
from agent_identity_bench.system import SystemFailure
from tests.test_server import serve


class ApiServer(ThreadingHTTPServer):
    """The requests cluster.py makes. A deleted pod is listed for a while longer, as one is while it shuts down, and whoever
    takes the steps answers with `answer` when it was looked for three times."""
    daemon_threads = True

    def __init__(self, lingers=3, stands=True, status=200, answer=None, bundle=None):
        self.lingers, self.stands, self.status, self.deleted, self.seen = lingers, stands, status, False, []
        self.steps, self.answer, self.looked = {"answered": "earlier"}, answer, 0
        self.bundle = bundle
        super().__init__(("127.0.0.1", 0), self.Handler)

    class Handler(BaseHTTPRequestHandler):
        def handle_any(self):
            server, body = self.server, json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or "null")
            server.seen.append((self.command, self.path, self.headers.get("Authorization"), body))
            answer = {"kind": "Status", "message": "forbidden: no"} if server.status != 200 else {}
            if server.status == 200 and self.path.endswith("tokenreviews"):
                answer = {"status": {"authenticated": True} if server.stands else {"error": "the pod is gone"}}
            elif server.status == 200 and self.path.endswith("/configmaps/key-change"):
                if self.command == "PATCH":
                    assert self.headers["Content-Type"] == "application/merge-patch+json"
                    server.steps |= body["data"]
                server.looked += self.command == "GET"
                if server.answer and server.looked == 3:
                    server.steps |= {"answered": server.steps["asked"], **server.answer}
                answer = {"data": server.steps}
            elif self.path.endswith("/configmaps/spire-bundle"):
                answer = {"data": server.bundle} if server.bundle else {}
            elif self.command == "DELETE":
                server.deleted = True
            elif "/pods?" in self.path:
                server.lingers -= server.deleted
                answer = answer or {"items": [{}] if server.lingers > 0 else []}
            content = json.dumps(answer).encode()
            self.send_response(server.status)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        do_GET = do_POST = do_DELETE = do_PATCH = handle_any

        def log_message(self, *_args):
            pass


class ClusterTests(unittest.TestCase):
    def cluster(self, **options):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        (Path(folder.name) / "token").write_text("sa-token\n")
        self.api = ApiServer(**options)
        self.clock = SimulatedClock()
        return Cluster("aib", "http://issuer.invalid", serve(self, self.api), Path(folder.name), self.clock)

    def test_a_deployment_is_deleted_and_its_pod_waited_for(self):
        cluster, start = self.cluster(lingers=4), self.clock.now()
        cluster.remove("planner")
        self.assertEqual(self.clock.now() - start, 3)
        self.assertEqual([call[:2] for call in self.api.seen[:2]], [("GET", "/api/v1/namespaces/aib/pods?labelSelector=app%3Dplanner"),
                                                                    ("DELETE", "/apis/apps/v1/namespaces/aib/deployments/planner")])
        self.assertEqual({call[2] for call in self.api.seen}, {"Bearer sa-token"})

    def test_a_pod_that_was_never_there_or_does_not_go_is_a_failure(self):
        with self.assertRaisesRegex(SystemFailure, "no pod of planner to take away"):
            self.cluster(lingers=0).remove("planner")
        self.assertNotIn("DELETE", [call[0] for call in self.api.seen])
        with self.assertRaisesRegex(SystemFailure, "still there 120 s after"):
            self.cluster(lingers=1000).remove("planner")

    def test_a_step_is_asked_for_and_waited_for(self):
        cluster, start = self.cluster(answer={"said": "3f2a", "at": "1767225601.5"}), self.clock.now()
        self.assertEqual(cluster.take("prepare"), Step("prepare", 1767225601.5, "3f2a"))
        self.assertEqual((self.api.steps["asked"], self.clock.now() - start), ("prepare", 2))

    def test_a_step_nobody_takes_or_that_fails_is_no_answer(self):
        for answer, said in ((None, "nobody took the step activate within 420 s"), ({"failed": "no such authority"}, "activate failed: no such authority"),
                             ({"said": "3f2a"}, "answered without a time"), ({"at": "soon"}, "answered without a time")):
            with self.subTest(said), self.assertRaisesRegex(SystemFailure, said):
                self.cluster(answer=answer).take("activate")

    def test_spires_authorities_are_read_where_its_server_writes_them(self):
        self.assertEqual(self.cluster(bundle={"bundle.crt": "pem"}).bundle(), "pem")
        self.assertEqual(self.api.seen[0][:2], ("GET", "/api/v1/namespaces/spire/configmaps/spire-bundle"))
        with self.assertRaisesRegex(SystemFailure, "written down no authorities"):
            self.cluster().bundle()

    def test_a_token_review_names_the_audience_and_is_believed_either_way(self):
        self.assertIs(self.cluster().vouches("t"), True)
        self.assertEqual(self.api.seen[0][3]["spec"], {"token": "t", "audiences": ["http://issuer.invalid"]})
        self.assertIs(self.cluster(stands=False).vouches("t"), False)

    @unittest.skipUnless(shutil.which("openssl"), "makes a certificate with openssl")
    def test_the_api_server_is_known_by_the_clusters_own_authority(self):
        cluster = self.cluster()
        account = cluster._token_file.parent
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", account / "key", "-out", account / "ca.crt"], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(account / "ca.crt", account / "key")
        self.api = ApiServer()
        self.api.socket = context.wrap_socket(self.api.socket, server_side=True)
        base = serve(self, self.api).replace("http://", "https://")
        self.assertIs(Cluster("aib", "a", base, account).vouches("t"), True)
        (account / "ca.crt").unlink()
        with self.assertRaisesRegex(SystemFailure, "CERTIFICATE_VERIFY_FAILED"):
            Cluster("aib", "a", base, account).vouches("t")

    def test_not_being_allowed_to_ask_is_no_answer(self):
        cluster = self.cluster(status=403)
        for ask in (lambda: cluster.vouches("t"), lambda: cluster.remove("planner")):
            with self.assertRaisesRegex(SystemFailure, "answered 403: forbidden: no"):
                ask()
        with self.assertRaisesRegex(SystemFailure, "no service account token to use the Kubernetes API with"):
            Cluster("aib", "a", "http://127.0.0.1:1", Path("/nowhere")).vouches("t")


if __name__ == "__main__":
    unittest.main()
