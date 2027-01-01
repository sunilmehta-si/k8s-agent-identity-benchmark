import os
import re
import subprocess
import unittest
from pathlib import Path

import yaml

from agent_identity_bench import callers, mcp_callers, mcp_rules
from agent_identity_bench.cli import VALIDATIONS
from agent_identity_bench.credentials import SECRET, WAYS
from agent_identity_bench.mcp_checks import HANDS_ON
from agent_identity_bench.system import AGENTS, MODES
from tests.test_deploy import one

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = {path.name: path.read_text() for path in sorted((ROOT / ".github/workflows").glob("*.yml"))}
PARSED = {name: yaml.safe_load(text) for name, text in WORKFLOWS.items()}


def steps(name):
    return [(job_name, step) for job_name, job in PARSED[name]["jobs"].items() for step in job["steps"]]


class WorkflowTests(unittest.TestCase):
    def test_every_action_is_pinned_to_a_commit_with_its_release_named(self):
        for name, text in WORKFLOWS.items():
            for line in re.findall(r"uses: (.*)", text):
                self.assertRegex(line, r"^[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", name)
        self.assertEqual({text for text in re.findall(r"checkout@(\w+)", "".join(WORKFLOWS.values()))},
                         {"3d3c42e5aac5ba805825da76410c181273ba90b1"})

    def test_no_job_can_write_except_the_review_to_its_pull_request(self):
        for name, workflow in PARSED.items():
            self.assertEqual(workflow["permissions"], {"contents": "read"}, name)
            for job_name, job in workflow["jobs"].items():
                self.assertLessEqual(set(job.get("permissions", {}).items()), {("contents", "read"), ("pull-requests", "write")}, job_name)
                self.assertLessEqual(job["timeout-minutes"], 40, job_name)

    def test_checkouts_keep_no_credentials_and_pipes_fail(self):
        for name, workflow in PARSED.items():
            self.assertEqual(workflow["defaults"]["run"]["shell"], "bash", name)
            for _, step in steps(name):
                if step.get("uses", "").startswith("actions/checkout@"):
                    self.assertIs(step["with"]["persist-credentials"], False, name)

    def test_no_expression_is_pasted_into_a_shell_line(self):
        for name in PARSED:
            for job, step in steps(name):
                self.assertNotIn("${{", step.get("run", ""), f"{name}/{job}")

    def test_every_run_block_is_valid_bash(self):
        for name in PARSED:
            for job, step in steps(name):
                if "run" in step:
                    done = subprocess.run(["bash", "-n"], input=step["run"], text=True, capture_output=True)
                    self.assertEqual(done.returncode, 0, f"{name}/{job}: {done.stderr}")


class ClusterTests(unittest.TestCase):
    JOBS = PARSED["cluster.yml"]["jobs"]

    def test_it_covers_every_mode_validation_and_chain_length(self):
        matrix = self.JOBS["checks"]["strategy"]["matrix"]
        self.assertEqual((tuple(matrix["mode"]), tuple(matrix["validation"])), (tuple(MODES), VALIDATIONS))
        runs = [s["run"] for s in self.JOBS["checks"]["steps"] if s.get("run", "").startswith("scripts/run.sh")]
        self.assertEqual([run.split()[2] for run in runs], [str(n + 1) for n in range(len(AGENTS))])
        report = self.JOBS["report"]["steps"][-2]["run"]
        self.assertIn(f"for mode in {' '.join(MODES)};", report)

    def test_withdrawals_are_tried_wherever_there_is_something_to_exchange(self):
        job = self.JOBS["withdrawals"]
        self.assertEqual(set(job["strategy"]["matrix"]["mode"]), set(MODES) - {"passthrough"})
        self.assertTrue(any(s.get("run", "").startswith("scripts/withdraw.sh") for s in job["steps"]))

    def test_the_downscoped_realm_is_measured_where_there_is_an_exchange_and_kept_apart(self):
        job = self.JOBS["downscoped"]
        self.assertEqual(set(job["strategy"]["matrix"]["mode"]), set(MODES) - {"passthrough"})
        runs = "\n".join(s.get("run", "") for s in job["steps"])
        self.assertIn('scripts/keycloak-up.sh "$LIFETIME" downscoped', runs)
        self.assertEqual(runs.count("introspection out/downscoped "), runs.count("scripts/run.sh"))

    def test_the_gateway_is_asked_with_and_without_its_cache_on_one_cluster(self):
        runs = [s["run"] for s in self.JOBS["gateway"]["steps"] if s.get("run", "").startswith("scripts/gateway.sh")]
        self.assertEqual([run.split()[1] for run in runs], ["on", "off"])

    def test_the_mcp_gateway_is_asked_about_each_thing_it_can_hand_on_and_reported_in_that_order(self):
        runs = [s["run"] for s in self.JOBS["mcp"]["steps"] if s.get("run", "").startswith("scripts/mcp.sh")]
        self.assertEqual([run.split()[1] for run in runs], list(HANDS_ON))
        reported = re.search(r"runs=\((out/mcp-nothing.*)\)", self.JOBS["report"]["steps"][-2]["run"])[1]
        self.assertEqual(reported.split(), [f"out/mcp-{name}-*.json" for name in HANDS_ON])

    def test_every_way_to_sign_in_is_asked_about_and_the_checks_run_again_with_those_that_are_new(self):
        job = self.JOBS["signin"]
        self.assertEqual(job["strategy"]["matrix"]["sign_in"], list(WAYS))
        again = next(s for s in job["steps"] if "scripts/run.sh" in s.get("run", ""))
        self.assertIn(f"matrix.sign_in != '{SECRET}'", again["if"])
        self.assertLess(again["run"].index("scripts/agents-up.sh"), again["run"].index("scripts/run.sh"))
        reported = re.search(r'for way in (.*); do runs\+=\("out/signin/\$named-\$way-r"\*\.json\)', self.JOBS["report"]["steps"][-2]["run"])[1]
        self.assertEqual(reported.split(), list(WAYS))

    def test_a_key_change_is_watched_in_every_arrangement_and_reported_in_that_order(self):
        job = self.JOBS["keychange"]
        asked = [(agents["sign_in"], agents["above"]) for agents in job["strategy"]["matrix"]["agents"]]
        self.assertEqual(asked, [("spiffe", ""), ("x509-named", ""), ("x509-named", "above")])
        self.assertTrue(any("scripts/keychange.sh" in s.get("run", "") for s in job["steps"]))
        reported = re.search(r'for agents in (.*); do runs\+=\("out/keychange/keychange-\$agents-r"\*\.json\)', self.JOBS["report"]["steps"][-2]["run"])[1]
        self.assertEqual(reported.split(), ["-".join(filter(None, agents)) for agents in asked])

    def test_the_gateway_is_asked_in_every_way_and_reported_in_that_order(self):
        for name, asked in (("callers", callers), ("mcp-callers", mcp_callers)):
            with self.subTest(name):
                job = self.JOBS[name]
                self.assertEqual(job["strategy"]["matrix"]["door"], list(asked.DOORS))
                self.assertIn(f'scripts/{name}.sh "$DOOR" out/{name} "$REPEAT" "$LIFETIME"', [s.get("run") for s in job["steps"]])
                said = self.JOBS["report"]["steps"][-2]["run"]
                self.assertIn(name, re.search(r"for asked in (callers.*); do", said)[1].split())
                reported = re.search(r'for door in (.*); do runs\+=\("out/\$asked/\$asked-\$door-r"\*\.json\)', said)[1]
                self.assertEqual([door for door in reported.split() if door in asked.DOORS], list(asked.DOORS))

    def test_every_set_of_rules_is_tried_and_reported_in_that_order(self):
        runs = [s["run"] for s in self.JOBS["mcp-rules"]["steps"] if s.get("run", "").startswith("scripts/mcp-rules.sh")]
        self.assertEqual([run.split()[1:3] for run in runs], [[rules, "out/mcp-rules"] for rules in mcp_rules.RULES])
        reported = re.search(r'for rules in (.*); do runs\+=\("out/mcp-rules/mcp-rules-\$rules-r"\*\.json\)', self.JOBS["report"]["steps"][-2]["run"])[1]
        self.assertEqual(reported.split(), list(mcp_rules.RULES))

    def test_a_dispatch_can_ask_for_one_part_and_everything_else_runs_them_all(self):
        parts = set(self.JOBS) - {"report"}
        options = PARSED["cluster.yml"][True]["workflow_dispatch"]["inputs"]["what"]["options"]       # YAML reads `on` as True
        self.assertEqual(set(options), parts | {"everything"})
        for name in parts:
            self.assertIn(f"""fromJSON('["", "everything", "{name}"]')""", self.JOBS[name]["if"])
        self.assertEqual(set(self.JOBS["report"]["needs"]), parts)

    def test_the_runner_is_pinned(self):
        self.assertEqual({job["runs-on"] for job in self.JOBS.values()}, {"ubuntu-24.04"})

    def test_the_scripts_it_calls_exist(self):
        for path in set(re.findall(r"scripts/[\w-]+\.sh", "".join(WORKFLOWS.values()) + (ROOT / "Makefile").read_text())):
            self.assertTrue((ROOT / path).is_file(), path)


class CiTests(unittest.TestCase):
    def test_the_oldest_supported_python_is_tested(self):
        versions = PARSED["ci.yml"]["jobs"]["test"]["strategy"]["matrix"]["python"]
        self.assertIn(f'requires-python = ">={versions[0]}"', (ROOT / "pyproject.toml").read_text())

    def test_the_gateway_step_cuts_out_the_configuration_the_cluster_uses(self):
        step = next(s["run"] for job, s in steps("ci.yml") if job == "gateway-config" and "run" in s)
        line = next(part.strip() for part in step.splitlines() if part.strip().startswith("sed"))
        for name in ("gateway", "mcp-gateway", "mcp-rules-gateway", "guarded-gateway", "guarded-mcp-gateway"):
            files = {file.removesuffix(".yaml"): text for file, text in one(f"{name}.yaml", "ConfigMap", name)["data"].items()}
            self.assertIn(f"validate {name}.yaml" if "config" in files else f'for door in {" ".join(files)}; do validate {name}.yaml "$door"; done', step)
            for file, text in files.items():
                asked = [] if file == "config" else [file]
                cut = subprocess.run(["bash", "-c", line.partition(" > ")[0], "validate", f"{name}.yaml", *asked], cwd=ROOT, capture_output=True, text=True,
                                     check=True, env={**os.environ, "GATEWAY_CACHE_ENTRIES": "8192"}).stdout
                self.assertEqual(yaml.safe_load(cut), yaml.safe_load(text), (name, file))


class DependabotTests(unittest.TestCase):
    def test_updates_wait_as_long_as_the_pins_do(self):
        from agent_identity_bench.versions import MIN_RELEASE_AGE_DAYS
        config = yaml.safe_load((ROOT / ".github/dependabot.yml").read_text())
        self.assertEqual({u["package-ecosystem"] for u in config["updates"]}, {"github-actions", "pip"})
        for update in config["updates"]:
            self.assertEqual(update["cooldown"], {"default-days": MIN_RELEASE_AGE_DAYS})
