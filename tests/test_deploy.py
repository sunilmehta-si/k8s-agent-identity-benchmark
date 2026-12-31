import base64
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import yaml

from agent_identity_bench import callers, certificate, cluster, credentials, keycloak, mcp, mcp_callers, mcp_checks, mcp_rules, mcp_server, results, signin, withdrawal
from agent_identity_bench.checks import Context
from agent_identity_bench.cli import parser
from agent_identity_bench.reference import ReferenceSystem
from agent_identity_bench.tool import ACTIONS
from agent_identity_bench.versions import read_pins
from tests import certificates
from tests.certificates import issue, root
from tests.keys import key

ROOT = Path(__file__).resolve().parents[1]
DEPLOY, SCRIPTS = ROOT / "deploy", ROOT / "scripts"
MANIFESTS = sorted(DEPLOY.glob("*.yaml"))
PINS = read_pins()
FILLED = {**PINS, "VALIDATION": "introspection", "GATEWAY_CACHE_ENTRIES": "8192", "DOOR": "strict", "JOB": "checks", "ARGS": '["versions"]',
          "ACCOUNT": "default", "AUTOMOUNT": "false", "AGENT": "planner", "TOKEN_SECONDS": "600", "SPIRE_AUTHORITY": "spire", "SPIRE_ABOVE": ""}
IMAGES = {PINS[f"{name}_IMAGE"] for name in ("KEYCLOAK", "AGENTGATEWAY", "SPIRE_SERVER", "SPIRE_AGENT", "SPIRE_KEYS")} | {"aib:dev"}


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

    def test_the_dockerfile_falls_back_to_the_pinned_images_and_is_given_them(self):
        dockerfile = (ROOT / "Dockerfile").read_text()
        for name in ("PYTHON_IMAGE", "SPIRE_AGENT_IMAGE"):
            self.assertIn(f"ARG {name}={PINS[name]}\n", dockerfile)
            for path in (SCRIPTS / "cluster-up.sh", ROOT / ".github/workflows/ci.yml"):
                self.assertIn(f'--build-arg "{name}=${{{name}}}"', path.read_text(), path.name)
        self.assertEqual(re.findall(r"^FROM (.*)$", dockerfile, re.M), ["${SPIRE_AGENT_IMAGE} AS spire", "${PYTHON_IMAGE}"])

    def test_spire_moves_as_one(self):
        self.assertEqual(len({PINS[f"SPIRE_{part}_IMAGE"].partition("@")[0].rpartition(":")[2] for part in ("SERVER", "AGENT", "KEYS")}), 1)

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
            # SPIRE's server asks the API about its agents' tokens. Keycloak reads the keys such tokens are signed with.
            if where not in ("spire-server.yaml/spire-server", "keycloak.yaml/keycloak"):
                self.assertIs(pod["automountServiceAccountToken"], False, where)
            for container in pod["containers"]:
                self.assertEqual(container["securityContext"]["capabilities"], {"drop": ["ALL"]}, where)
                self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], False, where)
                self.assertIn("memory", container["resources"]["limits"], where)
        self.assertEqual(len(seen), 13, seen)

    def test_no_secret_is_written_in_a_manifest(self):
        for path in MANIFESTS:
            for document in documents(path):
                self.assertNotEqual(document["kind"], "Secret", path.name)
        for where, pod in pods():
            for variable in (v for c in pod["containers"] for v in c.get("env", []) if re.search("PASSWORD|SECRET", v["name"])):
                self.assertIn("secretKeyRef", variable["valueFrom"], where)

    def test_keycloak_runs_with_what_delegation_needs(self):
        container = one("keycloak.yaml", "Deployment", "keycloak")["spec"]["template"]["spec"]["containers"][0]
        self.assertIn("--features=token-exchange-delegation,parameterized-scopes,spiffe", container["args"])
        env = {v["name"]: v.get("value") for v in container["env"]}
        self.assertEqual(env["KC_HOSTNAME"], "http://keycloak.aib.svc:8080")     # the issuer in every token

    def test_the_realm_is_there_when_keycloak_is_started_again_and_gone_with_the_pod(self):
        pod = one("keycloak.yaml", "Deployment", "keycloak")["spec"]["template"]["spec"]
        self.assertIn({"name": "data", "mountPath": "/opt/keycloak/data"}, pod["containers"][0]["volumeMounts"])
        self.assertIn({"name": "data", "emptyDir": {}}, pod["volumes"])

    def test_tls_is_there_only_for_a_realm_that_needs_it_and_its_key_only_for_keycloak(self):
        pod = one("keycloak.yaml", "Deployment", "keycloak")["spec"]["template"]["spec"]
        self.assertEqual(pod["containers"][0]["envFrom"], [{"configMapRef": {"name": "keycloak-tls", "optional": True}}])
        self.assertIn({"name": "tls", "secret": {"secretName": "keycloak-tls", "optional": True}}, pod["volumes"])
        ports = {port["name"]: port["port"] for port in one("keycloak.yaml", "Service", "keycloak")["spec"]["ports"]}
        self.assertEqual(ports, {"http": 8080, "https": 8443})
        others = [json.dumps(pod) for where, pod in pods() if where != "keycloak.yaml/keycloak" and "keycloak-tls" in json.dumps(pod)]
        self.assertEqual(len(others), 1, "the Job alone")
        self.assertNotIn("tls.key", others[0])
        sources = one("job.yaml", "Job", "checks")["spec"]["template"]["spec"]["volumes"][0]["projected"]["sources"]
        self.assertEqual([source["secret"].get("optional", False) for source in sources], [False, True])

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


class GuardedGatewayTests(unittest.TestCase):
    CONFIGS = {name.removesuffix(".yaml"): yaml.safe_load(text) for name, text in one("guarded-gateway.yaml", "ConfigMap", "guarded-gateway")["data"].items()}

    def route(self, door):
        return self.CONFIGS[door]["binds"][0]["listeners"][0]["routes"][0]

    def test_there_is_a_file_for_every_way_to_ask(self):
        self.assertEqual({"open", *self.CONFIGS}, set(callers.DOORS))      # and open is the gateway that asks nobody

    def test_each_wants_a_certificate_of_the_platform_its_callers_are_from(self):
        pod = one("guarded-gateway.yaml", "Deployment", "guarded-gateway")["spec"]["template"]["spec"]
        self.assertEqual(pod["containers"][0]["args"], ["-f", "/config/strict.yaml"])
        socket = next(m["mountPath"] for m in pod["containers"][0]["volumeMounts"] if m["name"] == "spire") + "/agent.sock"
        for door, config in self.CONFIGS.items():
            listener = config["binds"][0]["listeners"][0]
            self.assertEqual((listener["protocol"], listener["tls"], config["config"]["spiffe"]["endpoint"]), ("HTTPS", {"spiffe": {}}, f"unix://{socket}"), door)
        self.assertIn(f'workload "$NS" {pod["serviceAccountName"]} ', (SCRIPTS / "spire.sh").read_text())

    def test_the_files_differ_in_what_they_ask_and_in_nothing_else(self):
        known, matched, strict = (self.CONFIGS[door] for door in ("known", "matched", "strict"))
        self.assertNotIn("policies", self.route("known"))
        self.assertEqual({**self.route("matched"), "policies": None}, {**self.route("known"), "policies": None})
        self.assertEqual({**strict, "frontendPolicies": None}, {**matched, "frontendPolicies": None})
        self.assertEqual(strict["frontendPolicies"], {"http": {"maxConnectionDuration": "60s"}, "accessLog": {"add": {"caller": "source.spiffeId"}}})
        self.assertFalse([door for door in (known, matched) if "frontendPolicies" in door])

    def test_the_rule_compares_the_caller_with_the_agent_the_token_is_for(self):
        policies = self.route("matched")["policies"]
        self.assertEqual(policies["jwtAuth"]["location"], {"header": {"name": "x-actor-token"}})
        self.assertEqual((policies["jwtAuth"]["mode"], policies["jwtAuth"]["preserveToken"]), ("strict", True))
        self.assertTrue(policies["jwtAuth"]["issuer"].endswith(f"/realms/{keycloak.REALM}"))
        prefix = credentials.subject(credentials.X509, "")
        self.assertEqual(policies["authorization"]["rules"], [{"require": f'source.spiffeId == "{prefix}" + jwt.azp'}])

    def test_the_exchange_is_the_one_the_other_gateway_makes(self):
        """Apart from the cache, which is on in both and says so in one."""
        config = yaml.safe_load(one("gateway.yaml", "ConfigMap", "gateway")["data"]["config.yaml"])
        other = config["binds"][0]["listeners"][0]["routes"][0]["backends"][0]["policies"]["backendAuth"]["oauthTokenExchange"]
        for door in self.CONFIGS:
            backend = self.route(door)["backends"][0]
            self.assertEqual(backend["policies"]["backendAuth"]["oauthTokenExchange"], {k: v for k, v in other.items() if k != "cache"})
            self.assertEqual(backend["host"], "records.aib.svc:8080")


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


class RuledMcpGatewayTests(unittest.TestCase):
    CONFIG = yaml.safe_load(one("mcp-rules-gateway.yaml", "ConfigMap", "mcp-rules-gateway")["data"]["config.yaml"])
    ROUTES = {route["name"]: route for route in CONFIG["binds"][0]["listeners"][0]["routes"]}

    def rules(self, name):
        return self.ROUTES[name]["policies"]["mcpAuthorization"]["rules"]

    def test_there_is_a_route_for_each_set_of_rules_and_it_differs_in_nothing_else(self):
        self.assertEqual(list(self.ROUTES), list(mcp_rules.RULES))
        plain = McpGatewayTests.ROUTES["nothing"]
        for name, route in self.ROUTES.items():
            endpoint = f"http://mcp-rules-gateway.aib.svc:3000/{name}/mcp"
            checked, other = route["policies"]["mcpAuthentication"], plain["policies"]["mcpAuthentication"]
            self.assertEqual(checked, {**other, "resourceMetadata": {**other["resourceMetadata"], "resource": endpoint}})
            self.assertEqual([match["path"]["exact"] for match in route["matches"]],
                             [f"/{name}/mcp", mcp.metadata_url(endpoint).removeprefix("http://mcp-rules-gateway.aib.svc:3000")])
            self.assertEqual(set(route["policies"]), {"mcpAuthentication", "mcpAuthorization"})

    def test_the_token_is_handed_on_where_the_server_is_to_know_whose_task_it_is(self):
        plain = McpGatewayTests.ROUTES
        self.assertEqual({name: route["backends"] for name, route in self.ROUTES.items()},
                         {name: plain["same" if name == "owner" else "nothing"]["backends"] for name in mcp_rules.RULES})
        self.assertEqual(self.rules("owner"), self.rules("kinds"))

    def test_the_rules_name_everything_the_server_has(self):
        self.assertEqual(self.rules("tools"), McpGatewayTests.ROUTES["nothing"]["policies"]["mcpAuthorization"]["rules"])
        writes = ' && jwt.scope.contains("records.write")'
        self.assertEqual(self.rules("deny"), [{"deny": 'mcp.tool.name == "write" && !jwt.scope.contains("records.write")'}])
        named = [("tool", {action: action for action in ACTIONS}), ("prompt", mcp_server.PROMPTS), ("resource", mcp_server.RESOURCES)]
        self.assertEqual(self.rules("kinds"), [f'mcp.{kind}.name == "{name}"{writes if needs == "write" else ""}' for kind, has in named for name, needs in has.items()]
                         + ['mcp.task.target == "records"'])

    def test_it_holds_no_secret(self):
        pod = one("mcp-rules-gateway.yaml", "Deployment", "mcp-rules-gateway")["spec"]["template"]["spec"]
        self.assertEqual([volume["name"] for volume in pod["volumes"]], ["config"])


class GuardedMcpGatewayTests(unittest.TestCase):
    CONFIGS = {name.removesuffix(".yaml"): yaml.safe_load(text) for name, text in one("guarded-mcp-gateway.yaml", "ConfigMap", "guarded-mcp-gateway")["data"].items()}
    RULE = {"require": f'source.spiffeId == "{credentials.subject(credentials.X509, "")}" + jwt.azp'}

    def route(self, door):
        return self.CONFIGS[door]["binds"][0]["listeners"][0]["routes"][0]

    def test_there_is_a_file_for_every_way_to_ask(self):
        self.assertEqual({"open", *self.CONFIGS}, set(mcp_callers.DOORS))      # and open is the gateway that asks nobody

    def test_each_wants_a_certificate_as_the_other_gateway_does(self):
        other = GuardedGatewayTests.CONFIGS["known"]
        for door, config in self.CONFIGS.items():
            here, there = (c["binds"][0]["listeners"][0] for c in (config, other))
            self.assertEqual(({**here, "routes": None}, config["config"]), ({**there, "routes": None}, other["config"]), door)

    def test_it_is_the_one_that_asks_nobody_apart_from_its_address(self):
        plain, here = McpGatewayTests.ROUTES["nothing"], self.route("known")
        self.assertEqual(here["backends"], plain["backends"])
        self.assertEqual(here["policies"]["mcpAuthorization"], plain["policies"]["mcpAuthorization"])
        checked, other = here["policies"]["mcpAuthentication"], plain["policies"]["mcpAuthentication"]
        self.assertEqual({**checked, "resourceMetadata": None}, {**other, "resourceMetadata": None})
        endpoint = f"https://{credentials.dns_name('guarded-mcp-gateway')}:3000"
        self.assertEqual(checked["resourceMetadata"], {**other["resourceMetadata"], "resource": f"{endpoint}/mcp"})
        self.assertEqual([match["path"]["exact"] for match in here["matches"]], ["/mcp", mcp.metadata_url(f"{endpoint}/mcp").removeprefix(endpoint)])

    def test_the_rule_is_in_one_place_or_the_other(self):
        known, tools, route = (self.route(door)["policies"] for door in ("known", "tools", "route"))
        self.assertEqual(tools, {**known, "mcpAuthorization": {"rules": [*known["mcpAuthorization"]["rules"], self.RULE]}})
        self.assertEqual(route, {**known, "authorization": {"rules": [self.RULE]}})
        self.assertEqual({door: config.get("frontendPolicies") for door, config in self.CONFIGS.items()},
                         {"known": None, "tools": None, "route": {"http": {"maxConnectionDuration": "60s"}}})

    def test_spire_knows_it_by_its_account_and_puts_its_address_in_the_certificate(self):
        pod = one("guarded-mcp-gateway.yaml", "Deployment", "guarded-mcp-gateway")["spec"]["template"]["spec"]
        self.assertIn(f'workload "$NS" {pod["serviceAccountName"]} -x509SVIDTTL 300 -dns "guarded-mcp-gateway.$NS.svc"\n', (SCRIPTS / "spire.sh").read_text())

    def test_it_exchanges_nothing_and_so_holds_no_secret(self):
        pod = one("guarded-mcp-gateway.yaml", "Deployment", "guarded-mcp-gateway")["spec"]["template"]["spec"]
        self.assertEqual({volume["name"] for volume in pod["volumes"]}, {"config", "spire"})


class AgentTests(unittest.TestCase):
    POD = one("agent.yaml", "Deployment", "planner")["spec"]["template"]["spec"]

    def test_it_is_started_with_options_the_command_has_and_credentials_for_the_realm(self):
        args = parser().parse_args(self.POD["containers"][0]["args"])
        issuer = f"http://keycloak.aib.svc:8080/realms/{keycloak.REALM}"
        self.assertEqual((args.command, args.name, args.audience, args.listen), ("agent", "planner", issuer, "0.0.0.0"))
        mounts = {m["name"]: m["mountPath"] for m in self.POD["containers"][0]["volumeMounts"]}
        self.assertEqual((str(args.tokens), str(args.socket.parent)), (mounts["tokens"], mounts["spire"]))
        volumes = {v["name"]: v for v in self.POD["volumes"]}
        tokens = {s["serviceAccountToken"]["path"]: s["serviceAccountToken"] for s in volumes["tokens"]["projected"]["sources"]}
        self.assertEqual({purpose: token["audience"] for purpose, token in tokens.items()}, {"keycloak": issuer, "elsewhere": args.elsewhere})
        self.assertGreaterEqual(min(token["expirationSeconds"] for token in tokens.values()), 600)

    def test_it_runs_as_the_account_the_realm_knows_it_by(self):
        self.assertEqual(self.POD["serviceAccountName"], one("agent.yaml", "ServiceAccount", "planner")["metadata"]["name"])
        self.assertEqual(credentials.subject("kubernetes", "planner"), f"system:serviceaccount:aib:{self.POD['serviceAccountName']}")
        self.assertEqual(credentials.NAMESPACE, one("agent.yaml", "ServiceAccount", "planner")["metadata"]["namespace"])

    def test_the_checks_may_do_what_they_do_and_no_more(self):
        role, cluster_role = (one("checks-access.yaml", kind, name)["rules"] for kind, name in (("Role", "checks"), ("ClusterRole", "aib-checks-tokenreview")))
        self.assertEqual([(rule["resources"], rule.get("resourceNames"), rule["verbs"]) for rule in (*role, *cluster_role)],
                         [(["pods"], None, ["list"]), (["deployments"], [signin.AGENT], ["delete"]), (["tokenreviews"], None, ["create"])])


class KeyChangeTests(unittest.TestCase):
    def test_the_checks_ask_for_a_step_and_may_take_none(self):
        rules = {d["metadata"]["name"]: (d["metadata"]["namespace"], d["rules"]) for d in documents(DEPLOY / "steps.yaml") if d["kind"] == "Role"}
        allowed = lambda name, verbs: [{"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [name], "verbs": verbs}]
        self.assertEqual(rules, {"steps": (credentials.NAMESPACE, allowed(cluster.STEPS, ["get", "patch"])),
                                 "checks-read-bundle": (cluster.BUNDLE[0], allowed(cluster.BUNDLE[1], ["get"]))})
        bound = [d for d in documents(DEPLOY / "steps.yaml") if d["kind"] == "RoleBinding"]
        self.assertEqual([d["subjects"] for d in bound], [[{"kind": "ServiceAccount", "name": "checks", "namespace": "aib"}]] * 2)
        one("steps.yaml", "ConfigMap", cluster.STEPS)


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
        self.assertEqual(dict(re.findall(r"^agent (\w+) -x509SVIDTTL (\d+)", script, re.M)), {name: "900" if name == signin.LONG_LIVED else "300" for name in keycloak.WORKLOADS})
        self.assertIn(f"agent {signin.LONG_LIVED} -x509SVIDTTL 900 -jwtSVIDTTL 900", script)
        self.assertGreater(900 * 0.45, signin.AGE, "or SPIRE would have replaced it before it is that old")
        socket = re.search(r'socket_path = "(.*)"', agent)[1]
        self.assertIn(socket, (SCRIPTS / "agents-up.sh").read_text())
        self.assertEqual(str(parser().parse_args(["agent", "planner", "--audience", "x"]).socket), socket)

    def test_its_keys_are_served_where_the_realm_looks_for_them(self):
        conf = one("spire-keys.yaml", "ConfigMap", "spire-keys")["data"]["provider.conf"]
        service = one("spire-keys.yaml", "Service", "spire-keys")
        host = f"{service['metadata']['name']}.{service['metadata']['namespace']}.svc"
        self.assertEqual(credentials.SPIFFE_KEYS, f"http://{host}:{service['spec']['ports'][0]['port']}/keys")
        self.assertIn(f'domains = ["{host}"]', conf)
        probe = one("spire-keys.yaml", "Deployment", "spire-keys")["spec"]["template"]["spec"]["containers"][0]["readinessProbe"]["httpGet"]
        self.assertEqual((probe["path"], probe["httpHeaders"]), ("/keys", [{"name": "Host", "value": host}]))
        self.assertEqual(credentials.TRUST_DOMAIN, "spiffe://" + re.search(r'trust_domain = "(.*)"', conf)[1])


class ScriptTests(unittest.TestCase):
    """The scripts with stand-ins for kubectl, kind and docker, which write down how they were called."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        (self.tmp / "bin").mkdir()
        for name in ("kubectl", "kind", "docker"):
            self.command(name, "exit 97")
        self.command("sleep", "exit 0")                 # what is waited for here is there at once or never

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
        return done, [call for call in calls.read_text().splitlines() if not call.startswith("sleep ")]

    def test_every_script_is_valid_and_stops_at_the_first_error(self):
        for path in SCRIPTS.glob("*.sh"):
            self.assertEqual(subprocess.run(["bash", "-n", str(path)]).returncode, 0, path.name)
            if path.name not in ("lib.sh", "steps.sh"):
                self.assertIn("\nset -euo pipefail\n. \"$(dirname \"$0\")/lib.sh\"\n", path.read_text(), path.name)
                self.assertTrue(os.access(path, os.X_OK), path.name)

    def test_no_script_acts_on_another_cluster(self):
        self.command("kubectl", 'if [ "$1 $2" = "config current-context" ]; then echo production; else exit 97; fi')
        for name in ("keycloak-up.sh", "tools-up.sh", "run.sh", "withdraw.sh", "gateway.sh", "mcp.sh", "spire.sh", "agents-up.sh", "signin.sh", "keychange.sh", "callers.sh", "mcp-callers.sh", "diagnose.sh"):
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

    def test_diagnostics_go_on_after_an_error(self):
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  *"get pods -o name") echo pod/keycloak-x ;;
  *) exit 1 ;;
esac""")
        done, calls = self.run_script("diagnose.sh")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(any("logs pod/keycloak-x" in call for call in calls))
        self.assertTrue(any("entry show" in call for call in calls))
        self.assertTrue(any("get configmap steps" in call for call in calls), "where a key change broke off")
        self.assertFalse([call for call in calls if "secret" in call], "a log of a public repository is no place for one")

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
        self.assertEqual({call[4:] for call in calls if call.startswith("key ")}, {"secrets.json", "admin-password", "records", "billing", "planner", "researcher", "outsider", "handover"})
        self.assertFalse(Path(next(call[7:] for call in calls if call.startswith("folder "))).exists())
        self.assertNotIn("--downscope", (self.tmp / "applied").read_text())
        gone = next(call for call in calls if "delete deployment keycloak " in call).split(" deployment ")[1].split(" --")[0].split()
        ours = {d["metadata"]["name"] for path in MANIFESTS for d in documents(path) if d["kind"] == "Deployment" and d["metadata"].get("namespace") == "aib"}
        self.assertEqual(set(gone), ours | set(keycloak.WORKLOADS), "nothing is left that knew the realm before")
        done, _ = self.run_script("keycloak-up.sh", 60, "downscoped", APPLIED=self.tmp / "downscoped")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("tokens live 60 s, downscoped realm", done.stdout)
        self.assertIn("--downscope", (self.tmp / "downscoped").read_text())
        done, _ = self.run_script("keycloak-up.sh", 60, "spiffe", APPLIED=self.tmp / "spiffe")
        self.assertIn("tokens live 60 s, agents sign in with spiffe", done.stdout)
        self.assertIn('"--sign-in", "spiffe"', (self.tmp / "spiffe").read_text())
        self.assertEqual(self.run_script("keycloak-up.sh", 60, "typo", APPLIED="/dev/null")[0].returncode, 2)

    def test_keycloak_gets_a_certificate_that_the_checks_accept_and_the_agents_authority(self):
        authority, kept = root(time.time() - 10, time.time() + 3600), self.tmp / "kept"
        (self.tmp / "bundle").write_text(authority)
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  *"get configmap spire-bundle"*) cat "$BUNDLE" ;;
  *"create secret generic keycloak-tls"*) all="$*"; folder="${all#*--from-file=}"; cp -R "${folder%% *}" "$KEPT" ;;
  "apply -f -") cat >> "$APPLIED" ;;
  *"get job"*) echo Complete ;;
esac""")
        around = {"BUNDLE": str(self.tmp / "bundle"), "KEPT": str(kept), "APPLIED": str(self.tmp / "applied")}
        done, calls = self.run_script("keycloak-up.sh", 60, "x509-named", **around)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual({path.name for path in kept.iterdir()}, {"tls.crt", "tls.key", "workloads.pem"})
        self.assertEqual((kept / "workloads.pem").read_text(), authority)
        self.assertIn('"--sign-in", "x509-named", "--workload-authority", "/secrets/workloads.pem"', (self.tmp / "applied").read_text())
        settings = dict(re.findall(r"--from-literal=(\w+)=(\S+)", next(call for call in calls if "create configmap keycloak-tls" in call)))
        self.assertEqual((settings["KC_HTTPS_CLIENT_AUTH"], settings["KC_TRUSTSTORE_KUBERNETES_ENABLED"], settings["KC_HTTP_MANAGEMENT_SCHEME"]), ("request", "false", "http"))
        self.assertEqual({Path(value).name for value in settings.values() if value.startswith("/run/keycloak-tls/")}, {path.name for path in kept.iterdir()})
        self.shows_it_is("keycloak.aib.svc", kept)

        done, calls = self.run_script("keycloak-up.sh", 60, "spiffe", **around)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertTrue(any("delete secret/keycloak-tls configmap/keycloak-tls" in call for call in calls), "or the realm before leaves its own behind")
        self.assertFalse([call for call in calls if "create" in call and "keycloak-tls" in call])
        (self.tmp / "bundle").write_text("")
        done, _ = self.run_script("keycloak-up.sh", 60, "x509", **around)
        self.assertEqual(done.returncode, 1)
        self.assertIn("SPIRE has no authority to trust yet", done.stderr)

    def shows_it_is(self, host, folder):
        """A connection as the checks make it, with every rule of Python's newest versions."""
        there, here = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), ssl.create_default_context(cafile=folder / "tls.crt")
        there.load_cert_chain(folder / "tls.crt", folder / "tls.key")
        here.verify_flags |= ssl.VERIFY_X509_STRICT
        ours, theirs = socket.socketpair()
        serving = threading.Thread(target=lambda: there.wrap_socket(theirs, server_side=True).close())
        serving.start()
        self.addCleanup(serving.join)
        with here.wrap_socket(ours, server_hostname=host) as connection:
            self.assertEqual(connection.getpeercert()["subjectAltName"], (("DNS", host),))

    def svid(self, agent, subject, name=None):
        """What the SPIRE agent would give this pod, for the stub to answer with. Returns the token in it."""
        made = certificate.blocks(issue(certificates.name(("C", "US"), ("O", "SPIRE"), *([("CN", name)] if name else [])),
                                        certificate.public_key(key("leaf")), certificates.ROOT, key("root"), 1000, 1300))[0][1]
        (self.tmp / f"x509-{agent}").write_text(json.dumps({"svids": [{"x509_svid": base64.b64encode(made).decode(), "x509_svid_key": "S0VZ"}]}))
        part = lambda document: base64.urlsafe_b64encode(json.dumps(document).encode()).rstrip(b"=").decode()
        token = f"{part({'alg': 'ES256'})}.{part({'sub': subject})}.AA"
        (self.tmp / f"svid-{agent}").write_text(json.dumps([{"svids": [{"svid": token}]}, {"bundles": {}}]))
        return token

    def agents(self, way="spiffe", named=False, **subjects):
        tokens = [self.svid(agent, subject, f"{agent}.aib.svc" if named else None) for agent, subject in subjects.items()]
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  "apply -f -") cat >> "$APPLIED"; echo --- >> "$APPLIED" ;;
  *"exec deployment/"*) all="$*"; agent="${all#*deployment/}"; file="$SVID"; case "$*" in *"fetch x509"*) file="${SVID%svid}x509" ;; esac
    cat "$file-${agent%% *}" ;;
esac""")
        (self.tmp / "applied").write_text("")
        return tokens, self.run_script("agents-up.sh", way, SVID=str(self.tmp / "svid"), APPLIED=self.tmp / "applied")[0]

    def test_the_identity_is_shown_and_the_token_is_not(self):
        right = {name: f"spiffe://aib.local/ns/aib/sa/{name}" for name in keycloak.WORKLOADS}
        tokens, done = self.agents(**right)
        self.assertEqual(done.returncode, 0, done.stderr)
        for name, identity in right.items():
            self.assertIn(f"{name} is {identity}\n", done.stdout)
        self.assertFalse([token for token in tokens if token in done.stderr + done.stdout])
        _, done = self.agents(**{**right, "researcher": right["planner"]})
        self.assertEqual(done.returncode, 1)
        self.assertIn("SPIRE takes researcher for 'spiffe://aib.local/ns/aib/sa/planner', expected 'spiffe://aib.local/ns/aib/sa/researcher'", done.stderr)

    def test_the_subject_of_a_certificate_is_waited_for_as_well(self):
        """An entry that was replaced is one the agent on the node still has the old certificate for."""
        right = {name: f"spiffe://aib.local/ns/aib/sa/{name}" for name in keycloak.WORKLOADS}
        for way, named, subject in (("x509", False, "O=SPIRE,C=US"), ("x509-named", True, "CN=planner.aib.svc,O=SPIRE,C=US")):
            with self.subTest(way=way):
                done = self.agents(way, named, **right)[1]
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn(f"planner is {right['planner']}, with a certificate for {subject}\n", done.stdout)
                self.assertNotIn("S0VZ", done.stdout + done.stderr)
                done = self.agents(way, not named, **right)[1]
                self.assertEqual(done.returncode, 1)
                self.assertIn(f"expected '{subject}'", done.stderr)

    def test_each_agent_gets_a_pod_and_the_second_one_a_longer_token(self):
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  "apply -f -") cat >> "$APPLIED"; echo --- >> "$APPLIED" ;;
esac""")
        done, calls = self.run_script("agents-up.sh", APPLIED=self.tmp / "applied")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse([call for call in calls if " exec " in call], "without SPIRE there is nobody to ask")
        made = {d["metadata"]["name"]: d["spec"]["template"]["spec"] for d in yaml.safe_load_all((self.tmp / "applied").read_text())
                if d and d["kind"] == "Deployment"}
        self.assertEqual({name: pod["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]["expirationSeconds"] for name, pod in made.items()},
                         {"planner": 600, signin.LONG_LIVED: 900, "outsider": 600})

    def test_spire_is_told_of_every_workload_once(self):
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  "apply -f -") cat > /dev/null ;;
  *"get configmap spire-bundle"*) echo certificate ;;
  *"entry show"*) echo "Found 0 or 1 entries"; [ -z "$KNOWN" ] || printf 'Entry ID         : e-1\\nSPIFFE ID        : x\\n%s' "${KNOWN#1}" ;;
esac""")
        dns = "1DNS name         : x\n"
        gateways = {"guarded-gateway", "guarded-mcp-gateway"}
        # Of the seven entries three are agents', and only those can have a DNS name or lose it. The gateways' always have one.
        for way, known, created, deleted in (("spiffe", "", 7, 0), ("spiffe", "1", 2, 2), ("x509", "1", 2, 2), ("x509-named", "", 7, 0), ("x509-named", "1", 5, 5), ("x509", dns, 5, 5)):
            with self.subTest(way=way, known=known):
                done, calls = self.run_script("spire.sh", way, KNOWN=known)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertEqual([sum(f"entry {what}" in call for call in calls) for what in ("create", "delete -entryID e-1")], [created, deleted])
                named = {call.rpartition(" -dns ")[2] for call in calls if " -dns " in call}
                self.assertEqual(named, {credentials.dns_name(name) for name in (*(keycloak.WORKLOADS if way == "x509-named" else ()), *(gateways if known != dns else ()))})
        done, calls = self.run_script("spire.sh", KNOWN="")
        planner = next(call for call in calls if "entry create -spiffeID spiffe://aib.local/ns/aib/sa/planner " in call)
        self.assertIn("-parentID spiffe://aib.local/node -selector k8s:ns:aib -selector k8s:sa:planner -x509SVIDTTL 300", planner)

    def test_an_authority_above_spire_is_made_once_and_only_when_asked_for(self):
        self.command("kubectl", """case "$*" in
  "config current-context") echo kind-aib ;;
  "apply -f -") cat >> "$APPLIED" ;;
  *"get deployment spire-server"*) echo "$THERE" ;;
  *"create secret tls spire-above"*) all="$*"; cp "$(sed 's/.*--cert=//; s/ .*//' <<< "$all")" "$(sed 's/.*--key=//; s/ .*//' <<< "$all")" "$KEPT" ;;
  *"get configmap spire-bundle"*) echo certificate ;;
esac""")
        kept, applied = self.tmp / "kept", self.tmp / "applied"
        kept.mkdir()

        def spire(*args, there=""):
            applied.write_text("")
            done, calls = self.run_script("spire.sh", *args, THERE=there, KEPT=str(kept), APPLIED=str(applied))
            return done, sum("create secret tls spire-above" in call for call in calls)
        done, made = spire("x509-named")
        self.assertEqual((done.returncode, made, "UpstreamAuthority" in applied.read_text()), (0, 0, False), done.stderr)
        done, made = spire("x509-named", "above")
        self.assertEqual((done.returncode, made), (0, 1), done.stderr)
        found = [d for d in yaml.safe_load_all(applied.read_text()) if d and d["metadata"]["name"] == "spire-server"]
        conf = next(d for d in found if d["kind"] == "ConfigMap")["data"]["server.conf"]
        self.assertRegex(conf, r'(?s)plugins \{.*UpstreamAuthority "disk" \{\s+plugin_data \{\s+cert_file_path = "/run/spire/above/tls.crt"\n.*\}\n\s+\}\s+\}\nhealth_checks')
        template = next(d for d in found if d["kind"] == "Deployment")["spec"]["template"]
        self.assertEqual(template["metadata"]["annotations"], {"aib/authority": "above"})
        self.assertEqual(certificate.read((kept / "tls.crt").read_text()).subject, "CN=workloads,O=aib")
        listed = subprocess.run(["openssl", "x509", "-in", kept / "tls.crt", "-noout", "-text"], capture_output=True, text=True, check=True).stdout
        self.assertIn("CA:TRUE", listed)
        self.assertEqual(spire("x509-named", "above", there="above")[1], 0, "the one that is there is kept")
        for args, there, said in ((("x509-named",), "above", "SPIRE of the other kind (above)"), (("x509-named", "above"), "spire", "SPIRE of the other kind (spire)"),
                                  (("x509-named", "beside"), "", "not beside")):
            done, made = spire(*args, there=there)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn(said, done.stderr)
            self.assertEqual((made, applied.read_text()), (0, ""))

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
  "apply -f -") cat > "$MANIFEST.all"; ! grep -q "^kind: Job" "$MANIFEST.all" || cp "$MANIFEST.all" "$MANIFEST" ;;
  *"get job checks "*) echo "$CONDITIONS" ;;
  *"get job"*) echo Complete ;;
  *"get configmap spire-bundle"*) echo certificate ;;
  *"exec deployment/spire-server"*) ;;
  *"api fetch x509"*) all="$*"; agent="${all#*deployment/}"; cat "${SVID%svid}x509-${agent%% *}" ;;
  *"exec deployment/"*) all="$*"; agent="${all#*deployment/}"; cat "$SVID-${agent%% *}" ;;
  *"logs job/checks") cat "$LOG" ;;
esac'''

    def measured(self, conditions, log, validation="introspection", script=None, serving="introspection"):
        self.command("kubectl", self.KUBECTL)
        (self.tmp / "log").write_text(log)
        script = script or ("run.sh", "delegation", 1, validation, self.tmp / "out", 2)
        return self.run_script(*script, CONDITIONS=conditions, SERVING=serving, LOG=str(self.tmp / "log"), SVID=str(self.tmp / "svid"),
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

    def test_a_run_about_the_rules_asks_the_route_that_has_them(self):
        for rules in mcp_rules.RULES:
            validation = "introspection" if rules == "owner" else "none"
            with self.subTest(rules=rules):
                done, calls = self.measured("Complete", "{}", script=("mcp-rules.sh", rules, self.tmp / "out", 2), serving=validation)
                self.assertEqual(done.returncode, 2, done.stderr)       # as above: the stub's log is no result
                self.assertIn(f"tools ready: records and billing, {validation}", done.stdout)
                self.assertTrue(any("rollout status deployment/mcp-rules-gateway" in call for call in calls))
                args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
                self.assertEqual((args.step, args.rules, args.validation), ("mcp-rules", rules, validation))
                self.assertEqual(args.endpoint, RuledMcpGatewayTests.ROUTES[rules]["policies"]["mcpAuthentication"]["resourceMetadata"]["resource"])
        self.assertEqual(self.measured("Complete", "{}", script=("mcp-rules.sh", "none", self.tmp / "out"))[0].returncode, 2)

    def test_the_sign_in_questions_run_with_an_account_and_nothing_else_does(self):
        for name in keycloak.WORKLOADS:
            self.svid(name, f"spiffe://aib.local/ns/aib/sa/{name}")
        done, _ = self.measured("Complete", "{}", script=("signin.sh", "spiffe", self.tmp / "out", 2))
        self.assertEqual(done.returncode, 2, done.stderr)               # the stub's log is no result, and the report says so
        job = yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]
        self.assertEqual((job["serviceAccountName"], job["automountServiceAccountToken"]), ("checks", True))
        args = parser().parse_args(job["containers"][0]["args"])
        self.assertEqual((args.step, args.sign_in, args.agents, args.validation), ("signin", "spiffe", "http://NAME.aib.svc:8080", "introspection"))
        self.assertEqual(dict(args.component)["spire"], "1.16.0")
        self.assertIsNone(args.tls_url)
        self.assertEqual(self.measured("Complete", "{}", script=("signin.sh", "typo", self.tmp / "out"))[0].returncode, 2)
        self.measured("Complete", "{}")
        job = yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]
        self.assertEqual((job["serviceAccountName"], job["automountServiceAccountToken"]), ("default", False))

    # What is asked for is replaced in one move: sed -i takes the file away for a moment, and then the checks seem to be done.
    STEPS = r'''
case "$*" in
  *"get configmap steps"*) head -1 "$ASKED"; exit ;;
  *"patch configmap steps"*) [ ! -e "$ASKED.busy" ] || { rm "$ASKED.busy"; exit 1; }; all="$*"; echo "${all#*-p }" >> "$ASKED.answers"; sed 1d "$ASKED" > "$ASKED.left"; mv "$ASKED.left" "$ASKED"; exit ;;
  *"get job checks "*) [ -s "$ASKED" ] || echo Complete; exit ;;
  *"get configmap spire-bundle"*) printf 'old\nnew\n'; exit ;;
  *"patch secret keycloak-tls"*) all="$*"; echo "${all#*-p }" > "$ASKED.file"; exit ;;
  *"localauthority"*" prepare"*) echo '{"prepared_authority":{"authority_id":"key-2","expires_at":"1"}}'; exit ;;
  *"localauthority"*" activate -authorityID key-2 "*) echo '{"activated_authority":{"authority_id":"key-2","expires_at":"1"}}'; exit ;;
  *"localauthority"*) exit 1 ;;
  *"exec deployment/keycloak -- bash -c kill 1") echo 1 > "$ASKED.restarts"; exit 137 ;;
  *"exec deployment/keycloak "*) printf 'old\nnew\n'; exit ;;
  *"logs deployment/"*) echo "a line of the gateway's"; exit ;;
  *"restartCount"*) cat "$ASKED.restarts" 2>/dev/null || echo 0; exit ;;
  *"containerStatuses[0].ready"*) echo true; exit ;;
esac'''

    def changed(self, *script, steps=("prepare", "activate", "trust", "restart"), busy=False):
        for name in keycloak.WORKLOADS:
            self.svid(name, f"spiffe://aib.local/ns/aib/sa/{name}", credentials.dns_name(name))
        return self.stepped("keychange.sh", script[0], self.tmp / "out", 2, 60, *script[1:], steps=steps, busy=busy)

    def stepped(self, *script, steps, busy=False):
        """The script, with checks that ask for these steps and then end."""
        asked = self.tmp / "asked"
        asked.write_text("".join(f"{step}\n" for step in steps))
        for left in self.tmp.glob("asked.*"):
            left.unlink()
        if busy:
            (self.tmp / "asked.busy").touch()
        with mock.patch.object(type(self), "KUBECTL", self.STEPS + self.KUBECTL), mock.patch.dict(os.environ, {"ASKED": str(asked)}):
            done, calls = self.measured("", "{}", script=script)
        answers = [json.loads(line)["data"] for line in (self.tmp / "asked.answers").read_text().splitlines()] if (self.tmp / "asked.answers").exists() else []
        return done, calls, answers

    def test_a_key_change_takes_each_step_the_checks_ask_for(self):
        done, calls, answers = self.changed("x509-named")
        self.assertEqual([(a["answered"], a.get("said"), bool(a["failed"])) for a in answers],
                         [("prepare", "key-2", False), ("activate", "key-2", False), ("trust", "", False), ("restart", "", False)], done.stderr)
        self.assertLess(abs(float(answers[0]["at"]) - time.time()), 60)
        self.assertEqual({call.split("localauthority ")[1].split()[0] for call in calls if "localauthority" in call}, {"x509"})
        file = json.loads((self.tmp / "asked.file").read_text())["data"]
        self.assertEqual({name: base64.b64decode(value).decode() for name, value in file.items()}, {"workloads.pem": "old\nnew"})
        args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertEqual((args.step, args.sign_in, args.authority_above, args.tls_authority.name), ("keychange", "x509-named", False, "keycloak.pem"))

    def test_the_gateway_is_asked_who_may_call_it_and_the_steps_are_taken(self):
        for door, name, address in (("open", "gateway", "http://gateway.aib.svc:3000"), ("matched", "guarded-gateway", "https://guarded-gateway.aib.svc:3000")):
            with self.subTest(door=door):
                for agent in keycloak.WORKLOADS:
                    self.svid(agent, f"spiffe://aib.local/ns/aib/sa/{agent}")
                done, calls, answers = self.stepped("callers.sh", door, self.tmp / "out", 2, steps=("log", "prepare", "activate", "trust"))
                self.assertEqual([(a["answered"], a.get("said"), bool(a["failed"])) for a in answers],
                                 [("log", "a line of the gateway's", False), ("prepare", "key-2", False), ("activate", "key-2", False), ("trust", None, True)], done.stderr)
                self.assertEqual({call.split("localauthority ")[1].split()[0] for call in calls if "localauthority" in call}, {"x509"})
                self.assertTrue(any(f"rollout status deployment/{name} " in call for call in calls))
                self.assertTrue(any(f"logs deployment/{name} " in call for call in calls))
                job = yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]
                args = parser().parse_args(job["containers"][0]["args"])
                self.assertEqual((args.step, args.door, args.gateway, args.agents, args.name), ("callers", door, address, "http://NAME.aib.svc:8080", "agentgateway"))
                self.assertEqual(job["serviceAccountName"], "checks")
                self.assertLessEqual({"agentgateway", "keycloak", "spire", "kubernetes"}, set(dict(args.component)))
        self.assertEqual(self.measured("", "{}", script=("callers.sh", "ajar", self.tmp / "out"))[0].returncode, 2)

    def test_the_gateway_in_front_of_an_mcp_server_is_asked_who_may_call_it(self):
        for agent in keycloak.WORKLOADS:
            self.svid(agent, f"spiffe://aib.local/ns/aib/sa/{agent}")
        for door, name in (("open", "mcp-gateway"), ("tools", "guarded-mcp-gateway"), ("route", "guarded-mcp-gateway")):
            with self.subTest(door=door):
                done, calls = self.measured("Complete", "{}", script=("mcp-callers.sh", door, self.tmp / "out", 2), serving="none")
                self.assertEqual(done.returncode, 2, done.stderr)       # as above: the stub's log is no result
                self.assertIn("tools ready: records and billing, none", done.stdout)
                self.assertTrue(any(f"rollout status deployment/{name} " in call for call in calls))
                job = yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]
                args = parser().parse_args(job["containers"][0]["args"])
                self.assertEqual((args.step, args.door, args.agents, args.validation, args.name), ("mcp-callers", door, "http://NAME.aib.svc:8080", "none", "agentgateway"))
                routes = McpGatewayTests.CONFIG if door == "open" else GuardedMcpGatewayTests.CONFIGS[door]
                self.assertIn(args.endpoint, [route["policies"]["mcpAuthentication"]["resourceMetadata"]["resource"] for route in routes["binds"][0]["listeners"][0]["routes"]])
                self.assertEqual(job["serviceAccountName"], "checks")
                self.assertLessEqual({"agentgateway", "keycloak", "spire", "kubernetes"}, set(dict(args.component)))
        self.assertEqual(self.measured("", "{}", script=("mcp-callers.sh", "matched", self.tmp / "out"))[0].returncode, 2)

    def test_a_key_change_with_tokens_or_with_an_authority_above_says_so(self):
        for script, kind, above in ((("spiffe",), "jwt", False), (("x509-named", "above"), "x509", True)):
            done, calls, answers = self.changed(*script, steps=("prepare", "activate"))
            self.assertEqual([a.get("said") for a in answers], ["key-2"] * 2, done.stderr)
            self.assertEqual({call.split("localauthority ")[1].split()[0] for call in calls if "localauthority" in call}, {kind})
            args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
            self.assertEqual((args.sign_in, args.authority_above), (script[0], above))
            self.assertEqual(any("create secret tls spire-above" in call for call in calls), above)
        for wrong in (("spiffe", "above"), ("x509",), ("kubernetes",)):
            self.assertEqual(self.measured("", "{}", script=("keychange.sh", wrong[0], self.tmp / "out", 1, 60, *wrong[1:]))[0].returncode, 2)

    def test_a_step_is_taken_once_though_the_answer_does_not_get_through_at_first(self):
        done, calls, answers = self.changed("spiffe", steps=("prepare", "activate"), busy=True)
        self.assertEqual([a["answered"] for a in answers], ["prepare", "activate"], done.stderr)
        self.assertEqual(sum("localauthority jwt prepare" in call for call in calls), 1)
        self.assertEqual(sum("patch configmap steps" in call for call in calls), 3)

    def test_a_step_that_cannot_be_taken_is_answered_too(self):
        _, _, answers = self.changed("spiffe", steps=("activate", "typo"))
        self.assertEqual([(a["answered"], "could not take it" in a["failed"], a["said"]) for a in answers], [("activate", True, None), ("typo", True, None)])

    def test_the_checks_can_run_with_agents_that_sign_in_another_way(self):
        example = (ROOT / "examples/reference/delegation-1.json").read_text()
        done, _ = self.measured("Complete", example, script=("run.sh", "delegation", 1, "introspection", self.tmp / "out", 2, 60, "kubernetes"))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([p.name for p in (self.tmp / "out").iterdir()], ["delegation-1-introspection-kubernetes-r2.json"])
        args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertEqual((args.sign_in, args.agents), ("kubernetes", "http://NAME.aib.svc:8080"))
        self.assertNotIn("spire", dict(args.component))
        self.measured("Complete", example, script=("run.sh", "delegation", 1, "introspection", self.tmp / "out", 2, 60, "spiffe"))
        args = parser().parse_args(yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]["containers"][0]["args"])
        self.assertEqual(dict(args.component)["spire"], "1.16.0")

    def test_the_checks_are_told_where_certificates_are_taken_and_whose_to_accept(self):
        example = (ROOT / "examples/reference/delegation-1.json").read_text()
        self.measured("Complete", example, script=("run.sh", "delegation", 1, "introspection", self.tmp / "out", 2, 60, "x509-named"))
        job = yaml.safe_load((self.tmp / "manifest").read_text())["spec"]["template"]["spec"]
        args = parser().parse_args(job["containers"][0]["args"])
        self.assertEqual((args.sign_in, args.tls_url, str(args.tls_authority)), ("x509-named", "https://keycloak.aib.svc:8443", "/secrets/keycloak.pem"))
        self.assertEqual(dict(args.component)["spire"], "1.16.0")
        self.assertEqual({item["path"] for source in job["volumes"][0]["projected"]["sources"] for item in source["secret"]["items"]},
                         {"secrets.json", "keycloak.pem", "workloads.pem"})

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
        self.assertEqual(self.commands("signin", "SIGN_IN=spiffe"), ["scripts/signin.sh spiffe runs"])
        self.assertEqual(self.commands("keychange", "SIGN_IN=x509-named", "ABOVE=above"), ["scripts/keychange.sh x509-named runs 1 60 above"])
        self.assertEqual(self.commands("callers", "DOOR=known"), ["scripts/callers.sh known runs"])
        self.assertEqual(self.commands("mcp-callers", "DOOR=route"), ["scripts/mcp-callers.sh route runs"])
        self.assertEqual(self.commands("mcp-rules", "RULES=deny"), ["scripts/mcp-rules.sh deny runs"])


class IgnoreTests(unittest.TestCase):
    def test_what_the_runs_write_is_neither_committed_nor_built_in(self):
        for name in (".gitignore", ".dockerignore"):
            lines = [line.strip("/") for line in (ROOT / name).read_text().splitlines()]
            self.assertLessEqual({"out", "runs"}, set(lines), name)
        self.assertTrue(json.loads(FILLED["ARGS"]))
