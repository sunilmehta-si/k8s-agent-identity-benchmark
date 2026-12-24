import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from agent_identity_bench import mcp, results, web
from agent_identity_bench.clock import RealClock
from agent_identity_bench.keycloak import EXCHANGE_GRANT
from agent_identity_bench.system import SystemFailure
from tests.fake_keycloak import FakeKeycloak
from tests.test_cli import aib
from tests.test_server import serve

ROOT = Path(__file__).resolve().parents[1]


class KeycloakCommandTests(unittest.TestCase):
    """The commands the cluster workflow runs, in its order, against the stand-in and with the tools as processes."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.fake = FakeKeycloak(clock=RealClock())
        self.url = serve(self, self.fake)
        patch = mock.patch.dict(os.environ, {"AIB_ADMIN_PASSWORD": "pw"})
        patch.start()
        self.addCleanup(patch.stop)
        self.secrets = self.tmp / "secrets.json"
        self.secrets.write_text(aib("keycloak", "secrets")[1])

    def start_tool(self, name, *options):
        env = {**os.environ, "AIB_TOOL_SECRET": json.loads(self.secrets.read_text())[name], "PYTHONPATH": str(ROOT)}
        process = subprocess.Popen([sys.executable, "-m", "agent_identity_bench", "tool", name, "--url", self.url, "--base-url",
                                    f"http://{name}.invalid", "--port", "0", *options], stdout=subprocess.PIPE, text=True, env=env)
        self.addCleanup(process.stdout.close)
        self.addCleanup(lambda: self.assertEqual(process.wait(20), 0))      # SIGTERM ends it, as Kubernetes needs
        self.addCleanup(process.terminate)
        return "http://" + process.stdout.readline().split("listens on ")[1].split(",")[0]

    def test_secrets_setup_tools_and_run_end_in_a_result(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 2)[0], 0)
        records, billing = self.start_tool("records"), self.start_tool("billing")
        out = self.tmp / "r.json"
        code, text, err = aib("keycloak", "run", "--url", self.url, "--secrets", self.secrets, "--lifetime", 2, "--records", records,
                              "--billing", billing, "--hops", 1, "--validation", "introspection", "--bearer", "--every", 0.2,
                              "--component", "keycloak=stand-in", "--run-url", "http://ci.invalid/1", "-o", out)
        self.assertEqual((code, err), (0, ""), text)
        result = results.load(out)
        self.assertEqual((result["evidence"], result["run_url"], result["components"]["keycloak"]),
                         ("measured", "http://ci.invalid/1", "stand-in"))
        self.assertEqual(result["tokens"], "bearer")
        self.assertEqual(result["checks"]["chain-complete"]["outcome"], "pass")
        for secret in json.loads(self.secrets.read_text()).values():
            self.assertNotIn(secret, out.read_text() + text)

    def test_every_tool_speaks_mcp_and_one_that_trusts_its_gateway_needs_no_token(self):
        for options, status in (((), 401), (("--validation", "none"), 200)):
            records, message = self.start_tool("records", *options), mcp.request("tools/call", {"name": "read", "arguments": {}})
            self.assertEqual(web.request("POST", f"{records}/mcp", body=message, headers=mcp.headers(message)).status, status)
            self.assertEqual(web.request("POST", f"{records}/read").status, 401)

    def test_a_run_says_by_itself_that_the_realm_was_downscoped(self):
        for option, realm in (((), None), (("--downscope",), "downscoped")):
            with self.subTest(option=option):
                self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, *option)[0], 0)
                records, out = self.start_tool("records"), self.tmp / "realm.json"
                aib("keycloak", "withdraw", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, "--records", records, "--billing", records,
                    "--hops", 1, "--validation", "introspection", "--component", "keycloak=stand-in", "--bearer", "--way", "sign-out", "-o", out)
                self.assertEqual(results.load(out).get("realm"), realm)

    def test_withdrawals_are_timed_one_way_or_all_and_end_in_a_result(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3)[0], 0)
        records = self.start_tool("records")
        out = self.tmp / "w.json"
        command = ("keycloak", "withdraw", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, "--records", records, "--billing", records,
                   "--hops", 1, "--validation", "introspection", "--every", 0.2, "--component", "keycloak=stand-in", "--bearer")
        code, text, err = aib(*command, "--way", "nothing", "--way", "disable-user", "-o", out)
        self.assertEqual((code, err), (0, ""), text)
        ways = results.load(out)["ways"]
        self.assertEqual({way: ways[way]["call"]["ended_by"] for way in ways}, {"nothing": "expiry", "disable-user": "withdrawal"})
        self.assertIn("| `disable-user`: an administrator disables the user | stopped (", text)
        code, text, _ = aib(*command, "--way", "disable-agent", "-o", "-")
        self.assertEqual((code, list(json.loads(text)["ways"])), (0, ["disable-agent"]))
        self.assertEqual(aib(*[*command[:8], "--records", "http://127.0.0.1:1", *command[10:]], "--way", "nothing")[0], 1)

    def test_a_run_with_an_unusable_answer_exits_1(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets)[0], 0)
        nowhere = "http://127.0.0.1:1"
        code, text, _ = aib("keycloak", "run", "--url", self.url, "--secrets", self.secrets, "--records", nowhere, "--billing", nowhere,
                            "--hops", 1, "--validation", "offline", "--component", "keycloak=stand-in")
        self.assertEqual(code, 1)
        self.assertIn("  error       user-kept:", text)

    def through_a_gateway(self, exchanged_as):
        """A gateway as deploy/gateway.yaml sets it up: user's token and agent's token in, the exchanged one out."""
        secrets, records = json.loads(self.secrets.read_text()), self.start_tool("records")
        seen = {}

        class Gateway(BaseHTTPRequestHandler):
            def do_POST(self):
                form = {"grant_type": EXCHANGE_GRANT, "client_id": "planner", "client_secret": secrets["planner"], "audience": "records",
                        "subject_token": self.headers["Authorization"].removeprefix("Bearer "), "scope": "records.read",
                        **({"actor_token": self.headers["X-Actor-Token"]} if exchanged_as == "delegation" else {})}
                seen["path"] = self.path
                token = web.request("POST", f"{server.kc}/realms/aib/protocol/openid-connect/token", form=form).json().get("access_token", "x")
                answer = web.request("POST", records + self.path, headers={"Authorization": f"Bearer {token}"})
                self.send_response(answer.status)
                self.send_header("Content-Length", str(len(answer.body)))
                self.end_headers()
                self.wfile.write(answer.body)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        server.kc = self.url
        out = self.tmp / "gateway.json"
        done = aib("keycloak", "gateway", "--url", self.url, "--secrets", self.secrets, "--gateway", serve(self, server), "--records", records,
                   "--cache", "off", "--validation", "introspection", "--lifetime", 3, "--every", 0.2, "--component", "keycloak=stand-in", "-o", out)
        return done, seen, results.load(out)

    def test_a_gateway_is_asked_and_its_answers_kept(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3)[0], 0)
        (code, out, err), seen, result = self.through_a_gateway("delegation")
        self.assertEqual((code, err, seen["path"]), (0, "", "/read"), out)
        self.assertEqual((result["kind"], result["cache"], result["tokens"]), ("gateway", "off", "bearer"))
        self.assertIn("  pass        names-kept: the tool saw alice via planner\n", out)

    def test_a_gateway_nothing_gets_through_has_no_answers(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3)[0], 0)
        _, _, result = self.through_a_gateway("exchange")
        self.assertEqual({f["outcome"] for f in result["checks"].values()}, {"unsupported"})

    def test_an_mcp_endpoint_is_asked_and_its_answers_kept(self):
        """With no gateway in between the agent's token is the one the server gets, which is what `same` means."""
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3)[0], 0)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        records, out = self.start_tool("records", "--port", str(port), "--base-url", f"http://127.0.0.1:{port}"), self.tmp / "mcp.json"
        code, text, err = aib("keycloak", "mcp", "--url", self.url, "--secrets", self.secrets, "--endpoint", f"{records}/mcp", "--records", records,
                              "--hands-on", "same", "--validation", "introspection", "--lifetime", 3, "--every", 0.2,
                              "--component", "keycloak=stand-in", "-o", out)
        self.assertEqual((code, err), (0, ""), text)
        result = results.load(out)
        self.assertEqual((result["kind"], result["hands_on"], result["tokens"]), ("mcp", "same", "bearer"))
        self.assertEqual({name for name, f in result["checks"].items() if f["outcome"] != "pass"}, {"stolen-token", "token-kept-back"}, text)

    def test_what_is_missing_is_named_before_anything_is_sent(self):
        with mock.patch.dict(os.environ, {"AIB_ADMIN_PASSWORD": ""}):
            self.assertIn("AIB_ADMIN_PASSWORD is not set", aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets)[2])
        self.secrets.write_text("{}")
        self.assertIn("not a file written by", aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets)[2])
        self.assertIn("AIB_TOOL_SECRET is not set", aib("tool", "records", "--url", self.url, "--base-url", "http://x")[2])
        self.assertEqual(self.fake.created, [])

    def test_a_keycloak_that_is_not_there_is_one_line_on_stderr(self):
        code, _, err = aib("keycloak", "setup", "--url", "http://127.0.0.1:1", "--secrets", self.secrets)
        self.assertEqual((code, err.count("\n")), (2, 1), err)
        with self.assertRaises(SystemFailure):
            web.request("GET", "http://127.0.0.1:1/")
