import base64
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

from agent_identity_bench import keycloak, mcp, mcp_checks, results, withdrawal
from agent_identity_bench.checks import Context
from agent_identity_bench.cli import parser
from agent_identity_bench.reference import ReferenceSystem
from agent_identity_bench.versions import read_pins

ROOT = Path(__file__).resolve().parents[1]
DEPLOY, SCRIPTS = ROOT / "deploy", ROOT / "scripts"
MANIFESTS = sorted(DEPLOY.glob("*.yaml"))
PINS = read_pins()
FILLED = {**PINS, "VALIDATION": "introspection", "GATEWAY_CACHE_ENTRIES": "8192", "JOB": "checks", "ARGS": '["versions"]'}
IMAGES = {PINS[f"{name}_IMAGE"] for name in ("KEYCLOAK", "AGENTGATEWAY", "SPIRE_SERVER", "SPIRE_AGENT")} | {"aib:dev"}


def documents(path):
    text = re.sub(r"\$\{(\w+)\}", lambda found: FILLED[found[1]], path.read_text())
    return [document for document in yaml.safe_load_all(text) if document]


def pods():
    for path in MANIFESTS:
        for document in documents(path):
            if document["kind"] in ("Deployment", "Job", "DaemonSet"):
                yield f"{path.name}/{document['metadata']['name']}", document["spec"]["template"]["spec"]


def one(path, kind, name):
    return next(d for d in documents(DEPLOY / path) if d["kind"] == kind and d["metadata"]["name"] == name)


class PinTests(unittest.TestCase):
    def test_every_image_is_pinned_by_digest_or_built_here(self):
        for name, value in PINS.items():
            if name.endswith("_IMAGE"):
                self.assertRegex(value, r":v?\d[\w.-]*@sha256:[0-9a-f]{64}$", name)
        for where, pod in pods():
            for container in pod["containers"]:
                self.assertIn(container["image"], IMAGES, where)
                if container["image"] == "aib:dev":
                    self.assertEqual(container["imagePullPolicy"], "Never", where)

    def test_the_dockerfile_falls_back_to_the_pinned_base(self):
        self.assertIn(f"ARG PYTHON_IMAGE={PINS['PYTHON_IMAGE']}\n", (ROOT / "Dockerfile").read_text())

    def test_the_image_installs_nothing_but_locked_setuptools(self):
        lines = [line for line in (ROOT / "requirements-client.txt").read_text().splitlines() if not line.startswith("#")]
        self.assertEqual([line.split()[0] for line in lines if "==" in line], ["setuptools==84.2.1"])
        self.assertEqual(sum("--hash=sha256:" in line for line in lines), 2)
        self.assertIn("--require-hashes", (ROOT / "Dockerfile").read_text())


class ManifestTests(unittest.TestCase):
    def test_only_the_spire_agent_has_privileges_or_an_api_token(self):
        seen = set()
        for where, pod in pods():
            seen.add(where)
            if where == "spire-agent.yaml/spire-agent":
                continue
            self.assertTrue(pod["securityContext"]["runAsNonRoot"], where)
            self.assertGreater(pod["securityContext"]["runAsUser"], 0, where)
            self.assertNotIn("hostNetwork", pod, where)
            if where != "spire-server.yaml/spire-server":
                self.assertIs(pod["automountServiceAccountToken"], False, where)
            for container in pod["containers"]:
                self.assertEqual(container["securityContext"]["capabilities"], {"drop": ["ALL"]}, where)
                self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], False, where)
                self.assertIn("memory", container["resources"]["limits"], where)
        self.assertEqual(len(seen), 9, seen)

    def test_no_secret_is_written_in_a_manifest(self):
        for path in MANIFESTS:
            for document in documents(path):
                self.assertNotEqual(document["kind"], "Secret", path.name)
        for where, pod in pods():
            for variable in (v for c in pod["containers"] for v in c.get("env", []) if re.search("PASSWORD|SECRET", v["name"])):
                self.assertIn("secretKeyRef", variable["valueFrom"], where)

    def test_keycloak_runs_with_what_delegation_needs(self):
        container = one("keycloak.yaml", "Deployment", "keycloak")["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--features=token-exchange-delegation,parameterized-scopes", container["args"])
        env = {v["name"]: v.get("value") for v in container["env"]}
        self.assertEqual(env["KC_HOSTNAME"], "http://keycloak.aib.svc:8080")     # the issuer in every token

    def test_the_tools_are_started_with_options_the_command_has(self):
        for name in keycloak.TOOLS:
            container = one("tools.yaml", "Deployment", name)["spec"]["template"]["spec"]["containers"][0]
            args = parser().parse_args(container["args"])
            self.assertEqual((args.name, args.base_url, args.validation, args.listen), (name, f"http://{name}.aib.svc:8080", "introspection", "0.0.0.0"))
            self.assertEqual(container["env"][0]["valueFrom"]["secretKeyRef"], {"name": "aib", "key": name})

    def test_every_service_selects_the_pods_it_is_named_after(self):
        labels = {d["metadata"]["name"]: d["spec"]["template"]["metadata"]["labels"]
                  for path in MANIFESTS for d in documents(path) if d["kind"] == "Deployment"}
        services = [d for path in MANIFESTS for d in documents(path) if d["kind"] == "Service"]
        self.assertEqual({s["metadata"]["name"] for s in services}, set(labels))
        for service in services:
            self.assertLessEqual(service["spec"]["selector"].items(), labels[service["metadata"]["name"]].items())


class GatewayTests(unittest.TestCase):
    def test_it_exchanges_as_the_planner_for_the_records_tool(self):
        config = yaml.safe_load(one("gateway.yaml", "ConfigMap", "gateway")["data"]["config.yaml"])
        backend = config["binds"][0]["listeners"][0]["routes"][0]["backends"][0]
        exchange = backend["policies"]["backendAuth"]["oauthTokenExchange"]
        self.assertEqual(backend["host"], "records.aib.svc:8080")
        self.assertEqual(exchange["path"], f"/realms/{keycloak.REALM}/protocol/openid-connect/token")
        self.assertEqual((exchange["clientAuth"]["clientId"], exchange["audiences"], exchange["scopes"]), ("planner", ["records"], ["records.read"]))
        self.assertEqual(exchange["actorToken"]["tokenType"], keycloak.ACCESS_TYPE)
        self.assertNotIn("enforceMayAct", exchange["actorToken"])

    def test_the_cache_is_a_setting_of_the_run(self):
        config = yaml.safe_load(one("gateway.yaml", "ConfigMap", "gateway")["data"]["config.yaml"])
        backend = config["binds"][0]["listeners"][0]["routes"][0]["backends"][0]
        self.assertEqual(backend["policies"]["backendAuth"]["oauthTokenExchange"]["cache"], {"maxEntries": 8192})

    def test_the_secret_it_reads_is_mounted_there(self):
        config = yaml.safe_load(one("gateway.yaml", "ConfigMap", "gateway")["data"]["config.yaml"])
        secret = config["binds"][0]["listeners"][0]["routes"][0]["backends"][0]["policies"]["backendAuth"]["oauthTokenExchange"]["clientAuth"]
        pod = one("gateway.yaml", "Deployment", "gateway")["spec"]["template"]["spec"]
        mounts = {m["name"]: m["mountPath"] for m in pod["containers"][0]["volumeMounts"]}
        self.assertEqual(secret["clientSecret"]["file"], f"{mounts['secrets']}/planner")


class McpGatewayTests(unittest.TestCase):
    CONFIG = yaml.safe_load(one("mcp-gateway.yaml", "ConfigMap", "mcp-gateway")["data"]["config.yaml"])
    ROUTES = {route["name"]: route for route in CONFIG["binds"][0]["listeners"][0]["routes"]}

    def onward(self, name):
        return self.ROUTES[name]["backends"][0]["mcp"]["targets"][0].get("policies", {}).get("backendAuth", {})

    def test_there_is_a_route_for_each_thing_a_gateway_can_hand_on(self):
        self.assertEqual(set(self.ROUTES), set(mcp_checks.HANDS_ON))
        self.assertEqual({name: list(self.onward(name)) for name in self.ROUTES},
                         {"nothing": [], "same": ["passthrough"], "exchanged": ["oauthTokenExchange"]})

    def test_every_route_checks_the_token_and_says_where_to_get_one(self):
        for name, route in self.ROUTES.items():
            endpoint = f"http://mcp-gateway.aib.svc:3000/{name}/mcp"
            checked = route["policies"]["mcpAuthentication"]
            self.assertEqual((checked["mode"], checked["issuer"]), ("strict", f"http://keycloak.aib.svc:8080/realms/{keycloak.REALM}"))
            self.assertEqual(checked["resourceMetadata"]["resource"], endpoint)
            self.assertEqual(checked["audiences"], ["planner" if name == "exchanged" else "records"])
            self.assertEqual([match["path"]["exact"] for match in route["matches"]],
                             [f"/{name}/mcp", mcp.metadata_url(endpoint).removeprefix("http://mcp-gateway.aib.svc:3000")])
            self.assertEqual(route["backends"][0]["mcp"]["targets"][0]["mcp"], {"host": "http://records.aib.svc:8080/mcp"})

    def test_the_exchange_is_the_one_the_other_gateway_makes(self):
        """Apart from the cache, which stays as it comes here, and from where the user's token is read."""
        config = yaml.safe_load(one("gateway.yaml", "ConfigMap", "gateway")["data"]["config.yaml"])
        other = config["binds"][0]["listeners"][0]["routes"][0]["backends"][0]["policies"]["backendAuth"]["oauthTokenExchange"]
        here = self.onward("exchanged")["oauthTokenExchange"]
        self.assertEqual({k: v for k, v in other.items() if k != "cache"}, {k: v for k, v in here.items() if k != "subjectToken"})

    def test_only_where_the_server_sees_no_token_does_the_gateway_look_at_the_scope(self):
        self.assertEqual({name for name, route in self.ROUTES.items() if "mcpAuthorization" in route["policies"]}, {"nothing"})


class SpireTests(unittest.TestCase):
    def test_server_agent_and_registration_agree(self):
        server = one("spire-server.yaml", "ConfigMap", "spire-server")["data"]["server.conf"]
        agent = one("spire-agent.yaml", "ConfigMap", "spire-agent")["data"]["agent.conf"]
        script = (SCRIPTS / "spire.sh").read_text()
        for conf in (server, agent):
            self.assertIn('trust_domain = "aib.local"', conf)
        self.assertIn('"aib" = { service_account_allow_list = ["spire:spire-agent"] }', server)
        self.assertIn('cluster = "aib"', agent)
        self.assertIn("-selector k8s_psat:cluster:aib", script)
        self.assertIn("spiffe://aib.local/ns/aib/sa/planner", script)
        job = one("svid.yaml", "Job", "svid")["spec"]["template"]["spec"]
        self.assertEqual(job["serviceAccountName"], "planner")
        socket = re.search(r'socket_path = "(.*)"', agent)[1]
        self.assertIn(socket, job["containers"][0]["command"])


class ScriptTests(unittest.TestCase):
    """The scripts with stand-ins for kubectl, kind and docker, which write down how they were called."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        (self.tmp / "bin").mkdir()
        for name in ("kubectl", "kind", "docker"):
            self.command(name, "exit 97")

    def command(self, name, body):
        path = self.tmp / "bin" / name
        path.write_text(f'#!/bin/bash\necho "{name} $*" >> "$CALLS"\n{body}\n')
        path.chmod(0o755)

    def run_script(self, name, *args, **env):
        calls = self.tmp / "calls"
        calls.write_text("")
        done = subprocess.run(["bash", str(SCRIPTS / name), *map(str, args)], capture_output=True, text=True, timeout=60, env={
            **os.environ, "PATH": f"{self.tmp / 'bin'}:{os.environ['PATH']}", "CALLS": str(calls), "KUBECONFIG": "/dev/null",
            "GITHUB_RUN_ID": "", **env})
        return done, calls.read_text().splitlines()

    def test_every_script_is_valid_and_stops_at_the_first_error(self):
        for path in SCRIPTS.glob("*.sh"):
            self.assertEqual(subprocess.run(["bash", "-n", str(path)]).returncode, 0, path.name)
            if path.name != "lib.sh":
                self.assertIn("\nset -euo pipefail\n. \"$(dirname \"$0\")/lib.sh\"\n", path.read_text(), path.name)
                self.assertTrue(os.access(path, os.X_OK), path.name)

    def test_no_script_acts_on_another_cluster(self):
        self.command("kubectl", 'if [ "$1 $2" = "config current-context" ]; then echo production; else exit 97; fi')
        for name in ("keycloak-up.sh", "tools-up.sh", "run.sh", "withdraw.sh", "gateway.sh", "mcp.sh", "spire.sh", "diagnose.sh"):
            with self.subTest(script=name):
                done, calls = self.run_script(name, "delegation", 1, "introspection", self.tmp)
                self.assertEqual((done.returncode, calls), (1, ["kubectl config current-context"]), done.stderr)
                self.assertIn("refusing to run: kubectl context is 'production'", done.stderr)

    def test_a_kind_with_another_checksum_is_deleted_and_not_installed(self):
        self.command("curl", 'echo "not kind" > "$3"')
        done, calls = self.run_script("install-kind.sh", self.tmp)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(f"https://kind.sigs.k8s.io/dl/{PINS['KIND_VERSION']}/kind-linux-amd64", calls[0])
        self.assertFalse((self.tmp / "kind").exists())

    def test_diagnostics_go_on_after_an_error_and_leave_the_token_out(self):
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  *"get pods -o name") echo pod/svid-x; echo pod/keycloak-x ;;
  *) exit 1 ;;
esac""")
        done, calls = self.run_script("diagnose.sh")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(any("logs pod/keycloak-x" in call for call in calls))
        self.assertFalse(any("logs pod/svid-x" in call for call in calls))

    def test_the_secrets_go_into_the_cluster_and_are_gone_from_here(self):
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  *"create secret generic aib"*) all="$*"; folder="${all#*--from-file=}"; folder="${folder%% *}"
    echo "folder $folder" >> "$CALLS"; for f in "$folder"/*; do echo "key ${f##*/}" >> "$CALLS"; [ -s "$f" ] || exit 1; done ;;
  "apply -f -") cat >> "$APPLIED" ;;
  *"get job"*) echo Complete ;;
esac""")
        done, calls = self.run_script("keycloak-up.sh", 60, APPLIED=self.tmp / "applied")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual({call[4:] for call in calls if call.startswith("key ")}, {"secrets.json", "admin-password", "records", "billing", "planner"})
        self.assertFalse(Path(next(call[7:] for call in calls if call.startswith("folder "))).exists())
        self.assertNotIn("--downscope", (self.tmp / "applied").read_text())
        done, _ = self.run_script("keycloak-up.sh", 60, "downscoped", APPLIED=self.tmp / "downscoped")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("tokens live 60 s, downscoped realm", done.stdout)
        self.assertIn("--downscope", (self.tmp / "downscoped").read_text())
        self.assertEqual(self.run_script("keycloak-up.sh", 60, "typo", APPLIED="/dev/null")[0].returncode, 2)

    def spire(self, subject):
        part = lambda document: base64.urlsafe_b64encode(json.dumps(document).encode()).rstrip(b"=").decode()
        token = f"{part({'alg': 'ES256'})}.{part({'sub': subject})}.AA"
        (self.tmp / "svid").write_text(json.dumps([{"svids": [{"svid": token}]}, {"bundles": {}}]))
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  "apply -f -") cat > /dev/null ;;
  *"get configmap spire-bundle"*) echo certificate ;;
  *"logs job/svid") cat "$SVID" ;;
esac""")
        return token, self.run_script("spire.sh", SVID=str(self.tmp / "svid"))[0]

    def test_the_identity_is_shown_and_the_token_is_not(self):
        token, done = self.spire("spiffe://aib.local/ns/aib/sa/planner")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('"sub": "spiffe://aib.local/ns/aib/sa/planner"', done.stderr)
        self.assertNotIn(token, done.stderr + done.stdout)
        self.assertNotEqual(self.spire("spiffe://aib.local/ns/aib/sa/default")[1].returncode, 0)

    def test_every_placeholder_is_one_render_fills_in(self):
        listed = set(re.findall(r"\$\{(\w+)\}", re.search(r"envsubst '(.*)'", (SCRIPTS / "lib.sh").read_text())[1]))
        used = {name for path in MANIFESTS for name in re.findall(r"\$\{(\w+)\}", path.read_text())}
        self.assertEqual(listed, used)
        self.assertLessEqual(listed, set(FILLED))

    KUBECTL = r'''
case "$*" in
  "config current-context") echo kind-aib ;;
  *"get deployment records"*) echo "[\"tool\",\"records\",\"--validation\",\"${SERVING:-introspection}\"]" ;;
  "version -o json") echo '{"serverVersion": {"gitVersion": "v1.37.0"}}' ;;
  "apply -f -") cat > "$MANIFEST" ;;
  *"get job"*) echo "$CONDITIONS" ;;
  *"logs job/checks") cat "$LOG" ;;
esac'''

    def measured(self, conditions, log, validation="introspection", script=None, serving="introspection"):
        self.command("kubectl", self.KUBECTL)
        (self.tmp / "log").write_text(log)
        script = script or ("run.sh", "delegation", 1, validation, self.tmp / "out", 2)
        return self.run_script(*script, CONDITIONS=conditions, SERVING=serving, LOG=str(self.tmp / "log"),
                               MANIFEST=str(self.tmp / "manifest"), GITHUB_RUN_ID="7", GITHUB_SERVER_URL="https://ci.invalid", GITHUB_REPOSITORY="o/r")

    def test_a_run_becomes_one_result_file(self):
        example = (ROOT / "examples/reference/delegation-1.json").read_text()
        done, _ = self.measured("SuccessCriteriaMet Complete", example)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([p.name for p in (self.tmp / "out").iterdir()], ["delegation-1-introspection-r2.json"])
        job = yaml.safe_load((self.tmp / "manifest").read_text())
        args = parser().parse_args(job["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertEqual((args.mode, args.hops, args.validation, args.lifetime), ("delegation", 1, "introspection", 60))
        self.assertEqual(dict(args.component), {"keycloak": "26.8.4", "kubernetes": "v1.37.0"})
        self.assertEqual(args.run_url, "https://ci.invalid/o/r/actions/runs/7")
        self.assertEqual(str(args.output), "-")

    def test_a_withdrawal_run_is_one_file_with_one_agent(self):
        system = ReferenceSystem("exchange", lifetime=30)
        ctx = Context(system, 1)
        log = results.dump(results.build_withdrawals(ctx, withdrawal.try_all(ctx, ["sign-out"]), name="reference", validation="introspection",
                                                     components=system.components()))
        done, _ = self.measured("Complete", log, script=("withdraw.sh", "exchange", "introspection", self.tmp / "out", 3))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([p.name for p in (self.tmp / "out").iterdir()], ["withdrawals-exchange-introspection-r3.json"])
        args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertEqual((args.step, args.mode, args.hops, args.way), ("withdraw", "exchange", 1, None))

    def test_a_gateway_run_names_the_gateway_and_its_setting(self):
        log = json.dumps({"not": "a result"})
        done, calls = self.measured("Complete", log, script=("gateway.sh", "off", "introspection", self.tmp / "out", 2))
        self.assertEqual(done.returncode, 2, done.stderr)               # the stub's log is no result, and the report says so
        self.assertTrue(any("rollout status deployment/gateway" in call for call in calls))
        args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertEqual((args.step, args.cache, args.name), ("gateway", "off", "agentgateway"))
        self.assertEqual(dict(args.component)["agentgateway"], PINS["AGENTGATEWAY_IMAGE"].partition("@")[0].rpartition(":")[2])
        self.assertEqual(self.measured("Complete", log, script=("gateway.sh", "maybe", "introspection", self.tmp / "out"))[0].returncode, 2)

    def test_an_mcp_run_starts_the_tools_the_way_its_arrangement_needs_them(self):
        for hands_on, validation in (("nothing", "none"), ("same", "introspection"), ("exchanged", "introspection")):
            with self.subTest(hands_on=hands_on):
                done, calls = self.measured("Complete", "{}", script=("mcp.sh", hands_on, self.tmp / "out", 2), serving=validation)
                self.assertEqual(done.returncode, 2, done.stderr)       # as above: the stub's log is no result
                self.assertIn(f"tools ready: records and billing, {validation}", done.stdout)
                self.assertTrue(any("rollout status deployment/mcp-gateway" in call for call in calls))
                args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
                self.assertEqual((args.step, args.hands_on, args.validation, args.endpoint),
                                 ("mcp", hands_on, validation, f"http://mcp-gateway.aib.svc:3000/{hands_on}/mcp"))
        self.assertEqual(self.measured("Complete", "{}", script=("mcp.sh", "all", self.tmp / "out"))[0].returncode, 2)

    def test_a_failed_run_leaves_no_result_and_shows_what_was_said(self):
        done, _ = self.measured("FailureTarget Failed", "aib: http://keycloak: refused\n")
        self.assertEqual(done.returncode, 1)
        self.assertIn("aib: http://keycloak: refused", done.stderr)
        self.assertEqual(list((self.tmp / "out").glob("*.json")), [])

    def test_a_run_is_not_labelled_with_a_validation_the_tools_do_not_use(self):
        done, _ = self.measured("Complete", "{}", validation="offline")
        self.assertEqual(done.returncode, 1)
        self.assertIn("the tools do not run with offline", done.stderr)


class MakefileTests(unittest.TestCase):
    def commands(self, *arguments):
        return subprocess.run(["make", "--dry-run", *arguments], cwd=ROOT, capture_output=True, text=True, check=True).stdout.splitlines()

    def test_a_target_runs_the_script_with_what_it_was_given(self):
        self.assertIn("scripts/keycloak-up.sh 60 ", self.commands("cluster"))
        self.assertIn("scripts/keycloak-up.sh 60 downscoped", self.commands("cluster", "REALM=downscoped"))
        self.assertEqual(self.commands("withdrawals", "MODE=exchange"), ["scripts/withdraw.sh exchange introspection runs"])
        self.assertEqual(self.commands("gateway", "CACHE=off"), ["scripts/gateway.sh off introspection runs"])
        self.assertEqual(self.commands("mcp", "HANDS_ON=nothing"), ["scripts/mcp.sh nothing runs"])


class IgnoreTests(unittest.TestCase):
    def test_what_the_runs_write_is_neither_committed_nor_built_in(self):
        for name in (".gitignore", ".dockerignore"):
            lines = [line.strip("/") for line in (ROOT / name).read_text().splitlines()]
            self.assertLessEqual({"out", "runs"}, set(lines), name)
        self.assertTrue(json.loads(FILLED["ARGS"]))
