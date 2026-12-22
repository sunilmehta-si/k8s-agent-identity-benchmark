import re
import unittest
from pathlib import Path

from agent_identity_bench import __version__, results
from agent_identity_bench.checks import CHECKS, OUTCOMES, QUESTIONS, Context, run_all
from agent_identity_bench.cli import parser
from agent_identity_bench.reference import FAULTS, ReferenceSystem
from agent_identity_bench.system import MODES
from agent_identity_bench.versions import pinned_version, read_pins

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text()
METHODOLOGY = (ROOT / "docs/methodology.md").read_text()
DOCS = sorted([*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), *ROOT.glob("results/**/*.md"), *ROOT.glob("examples/**/*.md")])
WORDS = {18: "eighteen", 19: "nineteen"}


class NoResultsTests(unittest.TestCase):
    """Until a run has been committed, the README says there is none. The day one is, this fails and the README changes."""

    def test_the_readme_says_there_are_no_product_results_because_there_are_none(self):
        self.assertEqual([p.name for p in ROOT.glob("results/**/*") if p.is_file()], ["README.md"])
        self.assertIn("**There are no results for any product here yet.** The cluster workflow is written and has never run.", README.replace("\n> ", " "))
        self.assertIn("None yet.", (ROOT / "results/README.md").read_text())

    def test_every_committed_run_is_a_reference_run(self):
        runs = [results.load(path) for path in ROOT.glob("examples/**/*.json")]
        self.assertEqual({run["evidence"] for run in runs}, {"reference"})

    def test_what_is_expected_is_not_told_as_measured(self):
        section = README.split("## What the first run is expected to show")[1].split("\n## ")[0]
        self.assertIn("not measurements", section)
        self.assertRegex(README, r"Keycloak 26\.8\.4")
        self.assertEqual(pinned_version(read_pins()["KEYCLOAK_IMAGE"]), (26, 8, 4))


class ClaimTests(unittest.TestCase):
    def test_the_questions_and_checks_are_the_ones_that_run(self):
        rows = dict(re.findall(r"^\| ([^|]*\?) \| ([^|]*) \|$", README, re.M))
        self.assertEqual(rows, {text: " ".join(f"`{c.id}`" for c in CHECKS if c.question == q) for q, text in QUESTIONS.items()})

    def test_the_modes_and_outcomes_are_the_ones_there_are(self):
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", README, re.M), list(MODES))
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", METHODOLOGY, re.M), list(OUTCOMES))

    def test_the_counts(self):
        for text in (README, METHODOLOGY, (ROOT / "CHANGELOG.md").read_text()):
            self.assertIn(f"{WORDS[len(CHECKS)]} checks", text.lower())
        for text in (README.replace("\n", " "), METHODOLOGY.replace("\n", " ")):
            self.assertRegex(text, rf"{WORDS[len(FAULTS)]} (ways|faults)")

    def test_the_commands_in_the_readme_do_what_it_says_they_do(self):
        commands = [line.split()[3:] for line in README.splitlines() if line.startswith("python3 -m agent_identity_bench")]
        self.assertEqual(len(commands), 4)
        first, second, *_ = (parser().parse_args(command) for command in commands)
        outcomes = lambda args: {k: f.outcome for k, f in run_all(Context(ReferenceSystem(args.mode, args.fault, args.lifetime), args.hops)).items()}
        self.assertEqual(set(outcomes(first).values()), {"pass"})
        self.assertEqual([name for name, outcome in outcomes(second).items() if outcome == "fail"],
                         re.findall(r"`([\w-]+)`", re.search(r"in one way,\nand (.*) fail\.", README)[1]))

    def test_the_package_needs_nothing_installed(self):
        self.assertIn("\ndependencies = []\n", (ROOT / "pyproject.toml").read_text())

    def test_the_defaults_named_in_the_methodology(self):
        args = parser().parse_args(["run"])
        self.assertEqual((args.every, args.objective), (1, 5))
        self.assertIn("(one second by\ndefault) and the objective (five seconds by default)", METHODOLOGY)

    def test_the_changelog_names_the_releases_that_are_pinned_and_every_command(self):
        text = (ROOT / "CHANGELOG.md").read_text()
        pins = read_pins()
        for name, label in (("KEYCLOAK_IMAGE", "Keycloak {}"), ("AGENTGATEWAY_IMAGE", "agentgateway v{}"), ("SPIRE_SERVER_IMAGE", "SPIRE {}")):
            self.assertIn(label.format(".".join(map(str, pinned_version(pins[name])))), text)
        commands = next(a for a in parser()._actions if a.dest == "command").choices
        listed = re.search(r"- `aib`: (.*)\.", text)[1]
        self.assertEqual(set(re.findall(r"`(\w+)`", listed)), set(commands))
        self.assertEqual(__version__, "0.1.0")


class LinkTests(unittest.TestCase):
    def test_every_local_link_leads_somewhere(self):
        for path in DOCS:
            for target in re.findall(r"\]\((?!https?://)([^)]+)\)", path.read_text()):
                file, _, anchor = target.partition("#")
                found = (path.parent / file).resolve() if file else path
                self.assertTrue(found.exists(), f"{path.name}: {target}")
                if anchor and found.suffix == ".md":
                    headings = [re.sub(r"[^\w -]", "", h).strip().lower().replace(" ", "-") for h in re.findall(r"^#+ (.*)$", found.read_text(), re.M)]
                    self.assertIn(anchor, headings, f"{path.name}: {target}")
