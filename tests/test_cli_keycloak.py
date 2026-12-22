import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_identity_bench import results, web
from agent_identity_bench.clock import RealClock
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

    def test_a_run_with_an_unusable_answer_exits_1(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets)[0], 0)
        nowhere = "http://127.0.0.1:1"
        code, text, _ = aib("keycloak", "run", "--url", self.url, "--secrets", self.secrets, "--records", nowhere, "--billing", nowhere,
                            "--hops", 1, "--validation", "offline", "--component", "keycloak=stand-in")
        self.assertEqual(code, 1)
        self.assertIn("  error       user-kept:", text)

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
