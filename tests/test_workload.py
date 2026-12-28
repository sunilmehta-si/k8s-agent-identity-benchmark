import base64
import json
import stat
import subprocess
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from agent_identity_bench import certificate, web, workload
from agent_identity_bench.credentials import ELSEWHERE, KEYCLOAK, KUBERNETES, NAMED, SECRET, SPIFFE
from agent_identity_bench.system import SystemFailure
from tests.certificates import authority, authority_name, root
from tests.test_server import serve

AUDIENCES = {KEYCLOAK: "http://issuer.invalid", ELSEWHERE: "http://elsewhere.invalid"}


class WorkloadTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        (self.tmp / KEYCLOAK).write_text("token-1\n")
        (self.tmp / ELSEWHERE).write_text("token-for-another\n")

    def spire(self, output, code=0):
        """A stand-in for spire-agent that writes down how it was called."""
        path = self.tmp / "spire-agent"
        (self.tmp / "answer").write_text(output)
        path.write_text(f'#!/bin/sh\necho "$@" > {self.tmp}/called\ncat {self.tmp}/answer\necho "no identity issued" >&2\nexit {code}\n')
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return workload.from_spire(Path("/s/agent.sock"), AUDIENCES, str(path))

    def pods(self, way, key="k", fetch=None):
        sources = {**workload.sources("s3cret", self.tmp, Path("/s"), AUDIENCES), **({SPIFFE: fetch} if fetch else {})}
        self.url = serve(self, workload.AgentServer(("127.0.0.1", 0), "planner", "k", sources))
        return workload.Pods(way, {"planner": self.url}, key, mock.Mock())

    def test_each_way_hands_over_what_the_platform_gave(self):
        self.assertEqual(self.pods(SECRET).credential("planner"), "s3cret")
        pods = self.pods(KUBERNETES)
        self.assertEqual((pods.credential("planner"), pods.credential("planner", ELSEWHERE)), ("token-1", "token-for-another"))
        (self.tmp / KEYCLOAK).write_text("token-2")
        self.assertEqual(pods.credential("planner"), "token-2", "the kubelet replaces the file, and the old one must not stay")
        answer = json.dumps([{"svids": [{"spiffe_id": "x", "svid": "jwt"}]}, {"bundles": {}}])
        self.assertEqual(self.pods(SPIFFE, fetch=self.spire(answer)).credential("planner", ELSEWHERE), "jwt")
        self.assertEqual((self.tmp / "called").read_text().split(),
                         "api fetch jwt -audience http://elsewhere.invalid -socketPath /s/agent.sock -timeout 30s -output json".split())

    def test_nobody_without_the_key_is_given_anything(self):
        with self.assertRaisesRegex(SystemFailure, "planner has nothing to sign in with: 401: not the handover key"):
            self.pods(SECRET, key="guess").credential("planner")
        answer = web.request("GET", f"{self.url}/credential?way=secret&for=keycloak")
        self.assertEqual(answer.status, 401)
        self.assertNotIn("s3cret", answer.text)

    def test_a_question_that_makes_no_sense_is_refused(self):
        self.pods(SECRET)
        for query in ("way=typo&for=keycloak", "way=secret&for=typo", ""):
            self.assertEqual(web.request("GET", f"{self.url}/credential?{query}", headers={"Authorization": "Bearer k"}).status, 400, query)
        self.assertEqual(web.request("GET", f"{self.url}/other").status, 404)
        self.assertEqual(web.request("GET", f"{self.url}/healthz").json(), {"agent": "planner"})

    def test_a_platform_that_gives_nothing_is_a_failure_with_its_reason(self):
        (self.tmp / KEYCLOAK).unlink()
        with self.assertRaisesRegex(SystemFailure, "503: no service account token for keycloak: No such file"):
            self.pods(KUBERNETES).credential("planner")
        with self.assertRaisesRegex(SystemFailure, "the SPIRE agent gave nothing: no identity issued"):
            self.spire("", 1)(KEYCLOAK)
        for output, why in (("not json", "not understood"), ('[{"svids": []}]', "gave 0 identities"), ('[{"svids": [{"svid": "a"}, {"svid": "b"}]}]', "gave 2"),
                            ('{"svids": 1}', "not understood")):
            with self.subTest(output), self.assertRaisesRegex(SystemFailure, why):
                self.spire(output)(KEYCLOAK)
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("x", 1)), self.assertRaisesRegex(SystemFailure, "TimeoutExpired"):
            self.spire("")(KEYCLOAK)
        with self.assertRaisesRegex(SystemFailure, "FileNotFoundError"):
            workload.from_spire(Path("/s"), AUDIENCES, str(self.tmp / "nothing"))(KEYCLOAK)

    def test_a_certificate_comes_with_its_chain_and_its_key(self):
        leaf, authority = (base64.b64encode(certificate.blocks(root(at, at + 9))[0][1]).decode() for at in (0, 100))
        both = base64.b64encode(base64.b64decode(leaf) + base64.b64decode(authority)).decode()
        self.spire(json.dumps({"svids": [{"spiffe_id": "x", "x509_svid": both, "x509_svid_key": "AAEC", "bundle": authority}]}))
        fetch = workload.certificate_from_spire(Path("/s/agent.sock"), str(self.tmp / "spire-agent"))
        self.assertEqual(certificate.blocks(fetch(KEYCLOAK)), [("CERTIFICATE", base64.b64decode(leaf)), ("CERTIFICATE", base64.b64decode(authority)),
                                                               ("PRIVATE KEY", b"\x00\x01\x02")])
        self.assertEqual((self.tmp / "called").read_text().split(), "api fetch x509 -socketPath /s/agent.sock -timeout 30s -output json".split())
        for wrong in ({}, {"x509_svid": both}, {"x509_svid": both, "x509_svid_key": "%"}, {"x509_svid": "MAU=", "x509_svid_key": "AAEC"}):
            self.spire(json.dumps({"svids": [wrong]}))
            with self.assertRaisesRegex(SystemFailure, "not understood"):
                fetch(KEYCLOAK)

    def test_the_published_keys_are_read_where_whoever_checks_reads_them(self):
        two = [authority(authority_name(n), its, 0, 9) for n, its in ((1, "root"), (2, "next"))]
        pods = workload.Pods(NAMED, {}, "k", mock.Mock(**{"bundle.return_value": "".join(two)}))
        self.assertEqual(pods.published(), {certificate.read(one).key_id for one in two})
        self.assertEqual(len(pods.published()), 2)

        def spire(document, status=200):
            class Keys(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(status)
                    self.end_headers()
                    self.wfile.write(json.dumps(document).encode())

                def log_message(self, *_args):
                    pass
            return workload.Pods(SPIFFE, {}, "k", keys=serve(self, ThreadingHTTPServer(("127.0.0.1", 0), Keys)))
        self.assertEqual(spire({"keys": [{"kid": "a"}, {"kid": "b"}]}).published(), {"a", "b"})
        for wrong in (({"keys": []}, 500), ([], 200), ({}, 200)):
            with self.assertRaisesRegex(SystemFailure, "without keys"):
                spire(*wrong).published()

    def test_only_kubernetes_can_be_asked_about_a_token(self):
        for way, asked in ((SECRET, 0), (SPIFFE, 0), (KUBERNETES, 1)):
            pods = self.pods(way)
            pods.cluster.vouches.return_value = False
            self.assertEqual(pods.vouches("t"), False if asked else None)
            self.assertEqual(pods.cluster.vouches.call_count, asked)


if __name__ == "__main__":
    unittest.main()
