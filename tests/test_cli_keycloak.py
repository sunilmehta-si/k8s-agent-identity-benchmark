import contextlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from agent_identity_bench import callers, cli, keychange, keycloak, mcp, mcp_callers, results, signin, web
from agent_identity_bench.clock import RealClock
from agent_identity_bench.cluster import Cluster
from agent_identity_bench.keycloak import EXCHANGE_GRANT
from agent_identity_bench.reference import ReferenceSystem
from agent_identity_bench.system import SystemFailure
from tests import fake_mcp_gateway, fake_platform
from tests.certificates import ROOT_NAME, TlsServer, root
from tests.fake_keycloak import FakeKeycloak, Handler
from tests.fake_gateway import guarded
from tests.fake_platform import FakePlatform
from tests.keys import key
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
        return self.start({"AIB_TOOL_SECRET": json.loads(self.secrets.read_text())[name]}, "tool", name, "--url", self.url, "--base-url",
                          f"http://{name}.invalid", *options)

    def start(self, settings, *command):
        process = subprocess.Popen([sys.executable, "-m", "agent_identity_bench", *command[:2], "--port", "0", *command[2:]], stdout=subprocess.PIPE,
                                   text=True, env={**os.environ, **settings, "PYTHONPATH": str(ROOT)})
        self.addCleanup(process.stdout.close)
        self.addCleanup(lambda: self.assertEqual(process.wait(20), 0))      # SIGTERM ends it, as Kubernetes needs
        self.addCleanup(process.terminate)
        return "http://" + process.stdout.readline().split("listens on ")[1].split(",")[0].strip()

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

    def start_agents(self, way):
        """The three agents as processes, and what `--agents` has to say to find them."""
        secrets, tokens = json.loads(self.secrets.read_text()), self.tmp / "tokens"
        platform = self.fake.platform = FakePlatform(way, self.fake.clock, secrets, self.fake.issuer.url)
        addresses = {}
        for name in ("planner", "researcher", "outsider"):
            for purpose in ("keycloak", "elsewhere"):
                (tokens / name).mkdir(parents=True, exist_ok=True)
                (tokens / name / purpose).write_text(platform.credential(name, purpose))
            addresses[name] = self.start({"AIB_AGENT_SECRET": secrets[name], "AIB_HANDOVER_KEY": secrets["handover"]}, "agent", name,
                                         "--audience", self.fake.issuer.url, "--tokens", str(tokens / name))
        real = cli.workload.Pods
        patch = mock.patch.object(cli.workload, "Pods", lambda way, _names, key, cluster: real(way, addresses, key, cluster))
        patch.start()
        self.addCleanup(patch.stop)

    def signin(self, way, *options):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, "--sign-in", way)[0], 0)
        self.start_agents(way)
        records, out = self.start_tool("records"), self.tmp / "s.json"
        cluster = mock.Mock(**{"vouches.return_value": True})
        with mock.patch.object(cli, "Cluster", return_value=cluster), mock.patch.object(signin, "FOREVER", 1), mock.patch.object(signin, "AGE", 1):
            done = aib("keycloak", "signin", "--url", self.url, "--secrets", self.secrets, "--records", records, "--validation", "introspection",
                       "--lifetime", 3, "--every", 0.2, "--sign-in", way, "--component", "keycloak=stand-in", "-o", out, *options)
        return done, cluster, results.load(out) if out.exists() else None

    def test_agents_with_a_secret_are_asked_how_they_sign_in(self):
        (code, text, err), cluster, result = self.signin("secret", "--agents", "http://NAME.invalid")
        self.assertEqual((code, err), (0, ""), text)
        cluster.remove.assert_called_once_with("planner")
        self.assertEqual((result["kind"], result["sign_in"], result["tokens"]), ("signin", "secret", "bound"))
        self.assertIn("\nCan someone else sign in as the agent?\n  pass        other-workload:", text)
        self.assertEqual({name for name, f in result["checks"].items() if f["outcome"] == "skipped"}, {"other-audience", "whole-life"})

    def test_the_checks_run_with_agents_that_sign_in_with_a_platforms_token(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, "--sign-in", "kubernetes")[0], 0)
        self.start_agents("kubernetes")
        records, billing, out = self.start_tool("records"), self.start_tool("billing"), self.tmp / "k.json"
        command = ("keycloak", "run", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, "--records", records, "--billing", billing, "--hops", 1,
                   "--validation", "introspection", "--every", 0.2, "--component", "keycloak=stand-in", "--sign-in", "kubernetes")
        code, text, err = aib(*command, "--agents", "http://NAME.invalid", "-o", out)
        self.assertEqual((code, err), (0, ""), text)
        self.assertEqual(results.load(out)["sign_in"], "kubernetes")
        self.assertEqual({e["details"]["client_auth_method"] for e in self.fake.sign_ins}, {"federated-jwt"})
        self.assertIn("--sign-in kubernetes needs --agents", aib(*command)[2])

    def test_a_certificate_goes_to_its_own_address_and_the_rest_to_the_usual_one(self):
        now, authority = time.time(), self.tmp / "authority"
        authority.write_text(root(now - 10, now + 3600))
        setup = ("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, "--sign-in", "x509-named")
        self.assertIn("has to be told whose", aib(*setup)[2])
        self.assertEqual(aib(*setup, "--workload-authority", authority)[0], 0)
        self.assertEqual(self.fake.clients["planner"]["attributes"]["x509.casubjectdn"], ROOT_NAME)
        tls = TlsServer(Handler, authority, self.fake)
        serve(self, tls)
        records, out = self.start_tool("records"), self.tmp / "c.json"
        pods = self.fake.platform = FakePlatform("x509-named", self.fake.clock, {}, self.fake.issuer.url)
        command = ("keycloak", "signin", "--url", self.url, "--secrets", self.secrets, "--records", records, "--validation", "introspection", "--lifetime", 3,
                   "--every", 0.2, "--sign-in", "x509-named", "--agents", "http://NAME.invalid", "--component", "keycloak=stand-in", "-o", out)
        life = {**fake_platform.LIFE, "x509-named": {"planner": 3, "researcher": 30, "outsider": 3}}
        with mock.patch.object(cli.workload, "Pods", return_value=pods), mock.patch.object(signin, "AGE", 1), mock.patch.object(fake_platform, "LIFE", life):
            self.assertIn("--sign-in x509-named needs --tls-url and --tls-authority", aib(*command)[2])
            code, text, err = aib(*command, "--tls-url", f"{tls.url}/", "--tls-authority", authority)
        self.assertEqual((code, err), (0, ""), text)
        outcomes = {name: finding["outcome"] for name, finding in results.load(out)["checks"].items()}
        self.assertEqual({name for name in ("other-workload", "seen-credential", "whole-life") if outcomes[name] != "pass"}, set(), text)
        self.assertEqual({e["details"]["client_auth_method"] for e in self.fake.sign_ins}, {"client-x509"})

    def test_a_key_change_is_watched_and_its_answers_kept(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 3, "--sign-in", "spiffe")[0], 0)
        records, out = self.start_tool("records"), self.tmp / "change.json"
        self.fake.keys_wait = 0                     # the change is over sooner here than Keycloak would look again
        pods = self.fake.platform = FakePlatform("spiffe", self.fake.clock, {}, self.fake.issuer.url, publishes_after=0)
        command = ("keycloak", "keychange", "--url", self.url, "--secrets", self.secrets, "--records", records, "--validation", "introspection", "--lifetime", 3,
                   "--every", 0.2, "--sign-in", "spiffe", "--agents", "http://NAME.invalid", "--component", "keycloak=stand-in", "-o", out)
        life = {**fake_platform.LIFE, "spiffe": dict.fromkeys(("planner", "researcher", "outsider"), 6)}
        with mock.patch.object(cli.workload, "Pods", return_value=pods), mock.patch.object(keychange, "AFTERWARDS", 1), mock.patch.object(fake_platform, "LIFE", life):
            code, text, err = aib(*command)
            self.assertIn("--authority-above is about certificates", aib(*command, "--authority-above")[2])
        self.assertEqual((code, err, pods.steps), (0, "", ["prepare", "activate"]), text)
        result = results.load(out)
        self.assertEqual((result["kind"], result["sign_in"], result.get("authority")), ("keychange", "spiffe", None))
        self.assertIn("\nDo the agents go on signing in while the key changes?\n  pass        first-new:", text)
        code, _, err = aib(*command, "--sign-in", "secret")
        self.assertEqual((code, "invalid choice: 'secret'" in err), (2, True), err)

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

    def test_a_gateway_that_asks_who_calls_is_asked_and_its_answers_kept(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 20)[0], 0)
        records, out, secrets = self.start_tool("records"), self.tmp / "callers.json", json.loads(self.secrets.read_text())
        behind = keycloak.KeycloakSystem(self.url, {"records": records}, secrets, keycloak.Admin(self.url, "admin", "pw", RealClock()),
                                         mode="delegation", lifetime=20, sender_constrained=False)
        soon = {name: mock.patch.object(callers, name, seconds) for name, seconds in
                {"BEFORE_THE_END": 1, "WATCHED": 1, "SETTLED": 0, "AFTERWARDS": 0.5, "TOKENS_LEFT": 5}.items()}
        address, pods, _ = guarded(self, behind, "strict")
        command = ("keycloak", "callers", "--url", self.url, "--secrets", self.secrets, "--records", records, "--gateway", address, "--door", "strict",
                   "--agents", "http://NAME.invalid", "--validation", "introspection", "--lifetime", 20, "--every", 0.2, "--component", "keycloak=stand-in", "-o", out)
        life = {**fake_platform.LIFE, "x509": dict.fromkeys(("planner", "researcher", "outsider"), 4)}
        pods.publishes_after = 0
        with mock.patch.object(cli.workload, "Pods", return_value=pods) as made, mock.patch.object(fake_platform, "LIFE", life), contextlib.ExitStack() as patches:
            for patch in soon.values():
                patches.enter_context(patch)
            code, text, err = aib(*command)
        self.assertEqual((code, err, made.call_args.args[0]), (0, "", "x509"), text)
        result = results.load(out)
        self.assertEqual((result["kind"], result["door"], result["tokens"], result.get("sign_in")), ("callers", "strict", "bearer", None))
        self.assertIn("\nCan somebody else use what the agent sends?\n  pass        stolen-pair:", text)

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

    def test_a_gateway_that_asks_who_calls_an_mcp_server_is_asked_and_its_answers_kept(self):
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 20)[0], 0)
        system, out = ReferenceSystem("delegation", lifetime=20, keys=key, sender_constrained=False), self.tmp / "mcp-callers.json"
        address, pods, _ = fake_mcp_gateway.guarded(self, system, "route")
        with mock.patch.object(cli.workload, "Pods", return_value=pods) as made, mock.patch.object(cli, "_behind_a_gateway", return_value=system) as behind, \
                mock.patch.multiple(mcp_callers, BEFORE_THE_END=1, WATCHED=1):
            system.downscoped, system.sign_in = False, "secret"
            code, text, err = aib("keycloak", "mcp-callers", "--url", self.url, "--secrets", self.secrets, "--records", "http://records.invalid", "--endpoint", address,
                                  "--door", "route", "--agents", "http://NAME.invalid", "--validation", "none", "--lifetime", 20, "--component", "keycloak=stand-in", "-o", out)
        self.assertEqual((code, err, made.call_args.args[0], behind.call_count), (0, "", "x509", 1), text)
        self.assertIsInstance(made.call_args.args[3], Cluster)      # which knows whose certificates the gateway's may be from
        result = results.load(out)
        self.assertEqual((result["kind"], result["door"], result["validation"], result["tokens"]), ("mcp-callers", "route", "none", "bearer"))
        self.assertIn("\nCan another workload use the agent's token?\n  pass        stolen-call:", text)

    def test_a_gateway_with_rules_is_asked_what_they_reach_and_its_answers_kept(self):
        """Without a gateway in between, with the token in the server's hands: what is left is what the server sees to itself."""
        self.assertEqual(aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets, "--lifetime", 20)[0], 0)
        records, out = self.start_tool("records"), self.tmp / "mcp-rules.json"
        code, text, err = aib("keycloak", "mcp-rules", "--url", self.url, "--secrets", self.secrets, "--records", records, "--endpoint", f"{records}/mcp",
                              "--rules", "owner", "--validation", "introspection", "--lifetime", 20, "--component", "keycloak=stand-in", "-o", out)
        self.assertEqual((code, err), (0, ""), text)
        result = results.load(out)
        self.assertEqual((result["kind"], result["rules"], result["validation"], result["tokens"]), ("mcp-rules", "owner", "introspection", "bearer"))
        self.assertEqual({name for name, f in result["checks"].items() if f["outcome"] != "pass"}, {"lists-fit"}, text)
        self.assertIn("\nWhose is a task?\n  pass        task-kept: bob, with the same agent,", text)

    def test_what_is_missing_is_named_before_anything_is_sent(self):
        with mock.patch.dict(os.environ, {"AIB_ADMIN_PASSWORD": ""}):
            self.assertIn("AIB_ADMIN_PASSWORD is not set", aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets)[2])
        self.secrets.write_text("{}")
        self.assertIn("not a file written by", aib("keycloak", "setup", "--url", self.url, "--secrets", self.secrets)[2])
        self.assertIn("AIB_TOOL_SECRET is not set", aib("tool", "records", "--url", self.url, "--base-url", "http://x")[2])
        self.assertIn("AIB_AGENT_SECRET and AIB_HANDOVER_KEY have to be set", aib("agent", "planner", "--audience", "http://x")[2])
        self.assertEqual(self.fake.created, [])

    def test_a_keycloak_that_is_not_there_is_one_line_on_stderr(self):
        code, _, err = aib("keycloak", "setup", "--url", "http://127.0.0.1:1", "--secrets", self.secrets)
        self.assertEqual((code, err.count("\n")), (2, 1), err)
        with self.assertRaises(SystemFailure):
            web.request("GET", "http://127.0.0.1:1/")
