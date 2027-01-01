import json
import re
import shlex
import unittest
from collections import Counter, defaultdict
from pathlib import Path

from agent_identity_bench import __version__, callers, credentials, gateway, keychange, keycloak, mcp, mcp_callers, mcp_checks, mcp_rules, report, results, server, signin
from agent_identity_bench.checks import CHECKS, OUTCOMES, QUESTIONS, Context, run_all
from agent_identity_bench.cli import parser
from agent_identity_bench.reference import FAULTS, ReferenceSystem
from agent_identity_bench.system import MODES
from agent_identity_bench.versions import pinned_version, read_pins
from agent_identity_bench.withdrawal import PROBES, WAYS

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text()
METHODOLOGY = (ROOT / "docs/methodology.md").read_text()
DOCS = sorted([*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), *ROOT.glob("results/**/*.md"), *ROOT.glob("examples/**/*.md")])
WORDS = {7: "seven", 8: "eight", 9: "nine", 10: "ten", 11: "eleven", 13: "thirteen", 14: "fourteen", 18: "eighteen", 19: "nineteen"}


class ResultTests(unittest.TestCase):
    """What the README says about Keycloak is what the committed runs hold."""

    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/keycloak-26.8.4"
        cls.runs = [results.load(path) for path in sorted(cls.dir.glob("*.json"))]
        cls.section = README.split("## What Keycloak 26.8.4 does")[1].split("\n## ")[0]

    def outcomes(self, check, mode, hops=1, validation="introspection"):
        return [r["checks"][check] for r in self.runs
                if (r["mode"], r["hops"], r["validation"]) == (mode, hops, validation)]

    def test_the_runs_are_measured_on_the_release_named_three_per_configuration(self):
        self.assertEqual({r["evidence"] for r in self.runs}, {"measured"})
        self.assertEqual({r["components"]["keycloak"] for r in self.runs}, {"26.8.4"})
        self.assertEqual(len({r["run_url"] for r in self.runs}), 1)
        self.assertIn(self.runs[0]["run_url"], (ROOT / "results/README.md").read_text())
        for mode in MODES:
            for hops in (1, 2):
                for validation in ("introspection", "offline"):
                    self.assertEqual(len(self.outcomes("user-kept", mode, hops, validation)), 3)
        self.assertEqual(len(self.runs), 36)

    def test_the_repeats_agree_on_every_check_and_none_is_an_error(self):
        for check in CHECKS:
            for mode in MODES:
                for hops in (1, 2):
                    for validation in ("introspection", "offline"):
                        seen = {f["outcome"] for f in self.outcomes(check.id, mode, hops, validation)}
                        self.assertEqual(len(seen), 1, (check.id, mode, hops, validation))
                        self.assertNotIn("error", seen)

    def test_the_table_is_the_runs(self):
        rows = re.findall(r"^\| `([\w-]+)` \| (\w+) \| (\w+) \| (\w+) \|$", self.section, re.M)
        self.assertEqual(len(rows), 5)
        for check, *cells in rows:
            self.assertEqual(cells, [self.outcomes(check, mode)[0]["outcome"] for mode in ("passthrough", "exchange", "delegation")], check)

    def test_the_claims_below_the_table(self):
        for check in CHECKS:
            for finding in self.outcomes(check.id, "delegation", 2):
                self.assertEqual(finding["outcome"], "unsupported")
                self.assertIn("Invalid may_act claim in the subject_token", finding["detail"])
        kept = [f["seconds"] for f in self.outcomes("revocation-stops-calls", "delegation")]
        self.assertIn(f"{min(kept):g} to {max(kept):g} seconds", self.section)
        self.assertLessEqual(max(f["seconds"] for f in self.outcomes("revocation-stops-calls", "exchange")), 0.1)
        self.assertEqual({r["token_lifetime_seconds"] for r in self.runs}, {60})
        for mode in MODES:
            for hops in (1, 2):
                self.assertNotIn("pass", {f["outcome"] for f in self.outcomes("call-traced", mode, hops)})

    def test_the_reports_are_made_from_the_files_beside_them(self):
        for hops in (1, 2):
            runs = [r for mode in ("passthrough", "exchange", "delegation") for r in self.runs if (r["mode"], r["hops"]) == (mode, hops)]
            self.assertEqual((self.dir / f"{hops}-agents.md").read_text(encoding="utf-8"), report.markdown(runs))

    def test_the_examples_are_reference_runs(self):
        runs = [results.load(path) for path in ROOT.glob("examples/**/*.json")]
        self.assertEqual({run["evidence"] for run in runs}, {"reference"})


class DownscopedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/keycloak-26.8.4"
        cls.before, cls.after = ([results.load(path) for path in sorted(side.glob("*.json"))] for side in (cls.dir, cls.dir / "downscoped"))

    def test_the_runs_are_three_per_configuration_on_a_downscoped_realm(self):
        self.assertEqual({(r["evidence"], r["realm"], r["components"]["keycloak"], r["validation"]) for r in self.after},
                         {("measured", "downscoped", "26.8.4", "introspection")})
        self.assertEqual(Counter((r["mode"], r["hops"]) for r in self.after), {(m, h): 3 for m in ("exchange", "delegation") for h in (1, 2)})
        self.assertIn(self.after[0]["run_url"], (ROOT / "results/README.md").read_text())

    def test_the_policy_changes_two_checks_and_no_other(self):
        text = report.comparison(self.before, self.after)
        titles = {c.title for c in CHECKS if c.id in ("scope-not-widened", "audience-not-widened")}
        rows = re.findall(r"^\| (\w+, \d agents?), introspection \| (.*?) \| \*\*fail\*\* \| pass \|$", text, re.M)
        self.assertEqual({title for _, title in rows}, titles)
        self.assertEqual({where for where, _ in rows}, {"delegation, 1 agent", "exchange, 1 agent", "exchange, 2 agents"})
        self.assertIn(f"4 configurations on both sides, {len(rows)} checks changed.", text)

    def test_the_reports_are_made_from_the_files_beside_them(self):
        for hops in (1, 2):
            runs = [r for mode in ("exchange", "delegation") for r in self.after if (r["mode"], r["hops"]) == (mode, hops)]
            self.assertEqual((self.dir / f"downscoped/{hops}-agents.md").read_text(encoding="utf-8"), report.markdown(runs))


class WithdrawalResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/keycloak-26.8.4/withdrawals"
        cls.runs = [results.load(path) for path in sorted(cls.dir.glob("*.json"))]

    def ended(self, way, probe, mode):
        return {r["ways"][way][probe]["ended_by"] for r in self.runs if r["mode"] == mode}

    def test_every_way_was_tried_three_times_in_each_mode(self):
        self.assertEqual(Counter(r["mode"] for r in self.runs), {"exchange": 3, "delegation": 3})
        self.assertEqual({(r["evidence"], r["components"]["keycloak"], r["validation"], r["token_lifetime_seconds"]) for r in self.runs},
                         {("measured", "26.8.4", "introspection", 60)})
        listed = (ROOT / "results/README.md").read_text()
        for run in self.runs:
            self.assertEqual(list(run["ways"]), list(WAYS))
            self.assertEqual({found["outcome"] for found in run["ways"].values()}, {"timed"})
            self.assertIn(run["run_url"], listed)

    def test_the_table_in_the_readme_is_the_runs(self):
        section = README.split("## What stops a withdrawn request")[1].split("\n## ")[0]
        rows = [[cell.strip() for cell in line.strip("|").split("|")] for line in section.splitlines() if line.startswith("| ")][1:]
        self.assertEqual(len(rows), len(WAYS) - 1)
        said = {"withdrawal": "stops", "expiry": "**goes on**"}
        for (_, *cells), way in zip(rows, list(WAYS)[1:]):
            new = {said[e] for mode in ("exchange", "delegation") for e in self.ended(way, "exchange", mode)}
            self.assertEqual(cells, [*new, *(said[e] for mode in ("exchange", "delegation") for e in self.ended(way, "call", mode))], way)
        stopped = [found[probe]["seconds"] for r in self.runs for found in r["ways"].values() for probe in PROBES if found[probe]["ended_by"] == "withdrawal"]
        self.assertIn(f"within {max(stopped):g} seconds", section)

    def test_the_repeats_agree_and_the_control_goes_on_to_the_end(self):
        for way in WAYS:
            for probe in PROBES:
                for mode in ("exchange", "delegation"):
                    self.assertEqual(len(self.ended(way, probe, mode)), 1, (way, probe, mode))
        self.assertEqual({e for probe in PROBES for mode in ("exchange", "delegation") for e in self.ended("nothing", probe, mode)}, {"expiry"})

    def test_the_report_is_made_from_the_files_beside_it(self):
        runs = sorted(self.runs, key=lambda r: r["mode"], reverse=True)
        self.assertEqual((self.dir / "withdrawals.md").read_text(encoding="utf-8"), report.markdown(runs))


class GatewayResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/agentgateway-1.8.1"
        cls.runs = [results.load(path) for path in sorted(cls.dir.glob("gateway-*.json"))]

    def found(self, check, cache):
        return [r["checks"][check] for r in self.runs if r["cache"] == cache]

    def test_the_runs_are_three_per_setting_on_the_release_named(self):
        self.assertEqual(Counter(r["cache"] for r in self.runs), {"on": 3, "off": 3})
        self.assertEqual({(r["evidence"], r["components"]["agentgateway"], r["components"]["keycloak"], r["validation"], r["token_lifetime_seconds"])
                          for r in self.runs}, {("measured", "v1.8.1", "26.8.4", "introspection", 60)})
        self.assertIn(self.runs[0]["run_url"], (ROOT / "results/README.md").read_text())

    def test_the_repeats_agree_and_only_these_fail(self):
        for cache, failed in (("on", {"stolen-pair", "withdrawal-stops-calls", "each-call-exchanged"}), ("off", {"stolen-pair"})):
            for item in gateway.CHECKS:
                self.assertEqual({f["outcome"] for f in self.found(item.id, cache)}, {"fail" if item.id in failed else "pass"}, (item.id, cache))

    def test_the_claims_in_the_readme(self):
        section = README.split("## What agentgateway v1.8.1 does")[1].split("\n## ")[0]
        kept, stopped = ([f["seconds"] for f in self.found("withdrawal-stops-calls", cache)] for cache in ("on", "off"))
        self.assertIn(f"for {min(kept):g} to {max(kept):g} seconds", section)
        self.assertLessEqual(max(stopped), 0.1)
        for cache in results.CACHE:
            for finding in self.found("other-agent", cache):
                self.assertIn("the issuer's log has the refusal; the caller was told: ", finding["detail"])
                self.assertIn("answered 500", finding["detail"])

    def test_the_report_is_made_from_the_files_beside_it(self):
        runs = sorted(self.runs, key=lambda r: r["cache"])
        self.assertEqual((self.dir / "gateway.md").read_text(encoding="utf-8"), report.markdown(runs))


class SignInResultTests(unittest.TestCase):
    """What the README says about signing in, and the eighteen checks with agents that sign in without a secret."""

    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/keycloak-26.8.4/signin"
        cls.runs = [results.load(path) for path in sorted(cls.dir.glob("signin-*.json"))]
        cls.checks = [results.load(path) for path in sorted(cls.dir.glob("delegation-1-*.json"))]
        cls.section = README.split("## How an agent signs in to Keycloak")[1].split("\n## ")[0]

    def found(self, check, way):
        return [r["checks"][check] for r in self.runs if r["sign_in"] == way]

    def test_the_runs_are_three_for_each_way_on_the_releases_named(self):
        self.assertEqual(Counter(r["sign_in"] for r in self.runs), {way: 3 for way in credentials.WAYS})
        self.assertEqual(Counter(r["sign_in"] for r in self.checks), {way: 3 for way in credentials.WAYS if way != credentials.SECRET})
        self.assertEqual({(r["evidence"], r["components"]["keycloak"], r["token_lifetime_seconds"]) for r in (*self.runs, *self.checks)},
                         {("measured", "26.8.4", 60)})
        self.assertEqual({r["components"].get("spire") for r in (*self.runs, *self.checks) if r["sign_in"] in (credentials.SPIFFE, *credentials.CERTIFICATES)}, {"1.16.0"})
        listed = (ROOT / "results/README.md").read_text()
        for url in {r["run_url"] for r in (*self.runs, *self.checks)}:
            self.assertIn(url, listed)

    def test_the_table_has_every_check_that_differs_or_fails_and_is_the_runs(self):
        rows = {name: tuple(cells) for name, *cells in re.findall(r"^\| `([\w-]+)`" + r" \| \**(\w+)\**" * len(credentials.WAYS) + r" \|$", self.section, re.M)}
        self.assertEqual(len(rows), len(re.findall(r"^\| `", self.section, re.M)))
        for item in signin.CHECKS:
            outcomes = [{f["outcome"] for f in self.found(item.id, way)} for way in credentials.WAYS]
            self.assertEqual({len(seen) for seen in outcomes}, {1}, f"the repeats of {item.id} do not agree")
            cells = tuple(seen.pop() for seen in outcomes)
            self.assertNotIn("error", cells, item.id)
            if item.id in rows:
                self.assertEqual(rows[item.id], cells, item.id)
            else:
                self.assertLessEqual(set(cells), {"pass", "skipped"}, f"{item.id} is not in the table")

    def test_the_eighteen_checks_are_what_they_were_with_a_secret(self):
        before = [results.load(path) for path in sorted(self.dir.parent.glob("delegation-1-introspection-*.json"))]
        for way in credentials.WAYS:
            if way == credentials.SECRET:
                continue
            after = [r for r in self.checks if r["sign_in"] == way]
            for check in CHECKS:
                self.assertEqual({r["checks"][check.id]["outcome"] for r in after}, {r["checks"][check.id]["outcome"] for r in before}, (way, check.id))

    def test_the_reports_are_made_from_the_files_beside_them(self):
        order = list(credentials.WAYS).index
        for name, runs in (("signin", self.runs), ("checks", self.checks)):
            self.assertEqual((self.dir / f"{name}.md").read_text(encoding="utf-8"),
                             report.markdown(sorted(runs, key=lambda r: order(r["sign_in"]))))

    def test_the_claims_below_the_table(self):
        section = " ".join(self.section.split())
        disowned = [float(re.search(r"disowned it after ([\d.]+) s", f["detail"])[1]) for f in self.found("gone-workload", credentials.KUBERNETES)]
        self.assertIn(f"disowned the same token within {max(disowned):g} seconds", section)
        calls = [f["seconds"] for way in credentials.WAYS for f in self.found("distrusted-calls", way)]
        self.assertIn(f"to the end of its 60-second life, {max(calls):g} seconds at most", section)
        for way, minutes in ((credentials.KUBERNETES, 10), (credentials.SPIFFE, 5)):
            self.assertEqual({f["detail"] for f in self.found("expires-by-itself", way)}, {f"it was made to live {minutes * 60} s"})
            for finding in self.found("gone-workload", way):
                self.assertIn("Token is not active", finding["detail"])
            self.assertLessEqual(max(f["seconds"] for f in self.found("distrusted-sign-in", way)), 1)
        self.assertIn("a copy of the kubernetes token lasts at most its 10 minutes, a copy of the JWT-SVID its 5", section.lower().replace("jwt-svid", "JWT-SVID"))
        self.assertIn("three repeats for each of five ways", section)
        self.assertIn(f"`{credentials.distinguished_name(credentials.X509, signin.AGENT)}`", section)
        for finding in self.found("other-workload", credentials.X509):
            self.assertEqual(finding["detail"], "outsider signed in as planner with its own credential: accepted")
        for way in credentials.CERTIFICATES:
            for finding in (*self.found("seen-credential", way), *self.found("forged", way)):
                self.assertRegex(finding["detail"], r": refused \(tls: [a-z ]+\)$")     # by the handshake, and not by a name in it
            for finding in self.found("expires-by-itself", way):
                self.assertEqual(finding["detail"], "it was made to live 310 s")      # five minutes, and ten seconds before it was made
            for finding in self.found("gone-workload", way):
                self.assertRegex(finding["detail"], r"its credential stopped working after [\d.]+ s \(tls: [a-z ]+\)")
            self.assertLessEqual(max(f["seconds"] for f in self.found("distrusted-sign-in", way)), 1)
        for finding in self.found("gone-workload", credentials.SECRET):
            self.assertNotIn("seconds", finding)
        for finding in self.found("whole-life", credentials.SPIFFE):
            self.assertIn("a life of 900 s the platform still handed it out, and it was refused (invalid_client: Token was issued too far", finding["detail"])


class McpResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/agentgateway-1.8.1"
        cls.runs = [run for path in sorted(cls.dir.glob("mcp-*.json")) if results.kind(run := results.load(path)) == "mcp"]
        cls.section = README.split("## What an MCP server learns behind it")[1].split("\n## ")[0]

    def found(self, check, hands_on):
        return [r["checks"][check] for r in self.runs if r["hands_on"] == hands_on]

    def seconds(self, check, hands_on):
        times = [f["seconds"] for f in self.found(check, hands_on)]
        return f"{min(times):g} to {max(times):g} seconds"

    def test_the_runs_are_three_per_arrangement_on_the_release_named(self):
        self.assertEqual(Counter(r["hands_on"] for r in self.runs), {name: 3 for name in mcp_checks.HANDS_ON})
        self.assertEqual({(r["evidence"], r["components"]["agentgateway"], r["components"]["keycloak"], r["token_lifetime_seconds"], r["tokens"])
                          for r in self.runs}, {("measured", "v1.8.1", "26.8.4", 60, "bearer")})
        self.assertEqual({(r["hands_on"], r["validation"]) for r in self.runs},
                         {("nothing", "none"), ("same", "introspection"), ("exchanged", "introspection")})
        self.assertIn(self.runs[0]["run_url"], (ROOT / "results/README.md").read_text())

    def test_the_table_has_every_check_that_fails_and_is_the_runs(self):
        rows = re.findall(r"^\| `([\w-]+)` \| (\w+) \| (\w+) \| (\w+) \|$", self.section, re.M)
        for item in mcp_checks.CHECKS:
            outcomes = [{f["outcome"] for f in self.found(item.id, hands_on)} for hands_on in mcp_checks.HANDS_ON]
            self.assertEqual([len(seen) for seen in outcomes], [1, 1, 1], f"the repeats of {item.id} do not agree")
            cells = [seen.pop() for seen in outcomes]
            if item.id in {name for name, *_ in rows}:
                self.assertIn((item.id, *cells), rows)
            elif item.id != "users-kept-apart":     # said by names-kept: a server that sees nobody cannot tell two apart
                self.assertEqual(cells, ["pass"] * 3, item.id)

    def test_the_claims_below_the_table(self):
        self.assertIn(f"refused {self.seconds('expiry-stops-calls', 'nothing')} after it expired", self.section.replace("\n  ", " "))
        self.assertIn(f"calls went on for {self.seconds('withdrawal-stops-calls', 'exchanged')} after the sign-out", self.section.replace("\n  ", " "))
        self.assertIn(f"with the same token**, {self.seconds('withdrawal-stops-calls', 'same')}", self.section.replace("\n  ", " "))
        for finding in self.found("withdrawal-ends-stream", "nothing"):
            self.assertIn("past the token's own expiry", finding["detail"])
        for hands_on in ("same", "exchanged"):
            self.assertLessEqual(max(f["seconds"] for f in self.found("withdrawal-ends-stream", hands_on)), 61)
            self.assertLessEqual(max(f["seconds"] for f in self.found("expiry-stops-calls", hands_on)), 1)

    def test_the_report_is_made_from_the_files_beside_it(self):
        runs = sorted(self.runs, key=lambda r: list(mcp_checks.HANDS_ON).index(r["hands_on"]))
        self.assertEqual((self.dir / "mcp.md").read_text(encoding="utf-8"), report.markdown(runs))


class KeyChangeResultTests(unittest.TestCase):
    """What the README says about a change of SPIRE's key is what the committed runs hold."""
    ARRANGEMENTS = ((credentials.SPIFFE, None), (credentials.NAMED, "spire"), (credentials.NAMED, "above"))

    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/keycloak-26.8.4/keychange"
        cls.runs = [results.load(path) for path in sorted(cls.dir.glob("*.json"))]
        cls.section = README.split("## When the platform changes its key")[1].split("\n## ")[0]

    def found(self, check, arrangement):
        return [r["checks"][check] for r in self.runs if (r["sign_in"], r.get("authority")) == arrangement]

    def outcome(self, check, arrangement):
        seen = {f["outcome"] for f in self.found(check, arrangement)}
        self.assertEqual(len(seen), 1, f"the repeats of {check} do not agree")
        return seen.pop()

    def test_the_runs_are_three_for_each_arrangement_on_the_releases_named(self):
        self.assertEqual(Counter((r["sign_in"], r.get("authority")) for r in self.runs), {arrangement: 3 for arrangement in self.ARRANGEMENTS})
        self.assertEqual({(r["evidence"], r["components"]["keycloak"], r["components"]["spire"], r["resolution_seconds"]) for r in self.runs},
                         {("measured", "26.8.4", "1.16.0", 1)})
        listed = (ROOT / "results/README.md").read_text()
        for url in {r["run_url"] for r in self.runs}:
            self.assertIn(url, listed)

    def test_the_table_has_every_check_that_is_not_the_same_everywhere_and_is_the_runs(self):
        rows = {name: tuple(cells) for name, *cells in re.findall(r"^\| `([\w-]+)`" + r" \| \**(\w+)\**" * 3 + r" \|$", self.section, re.M)}
        self.assertEqual(len(rows), len(re.findall(r"^\| `", self.section, re.M)))
        for item in keychange.CHECKS:
            cells = tuple(self.outcome(item.id, arrangement) for arrangement in self.ARRANGEMENTS)
            self.assertEqual(rows.get(item.id, ("pass",) * 3), cells, item.id)

    def test_the_table_written_before_the_runs_was_right(self):
        table = (ROOT / "docs/facts.md").read_text().split("### When the platform changes its keys")[1].split("\n## ")[0]
        rows = [[cell.strip() for cell in line.strip("|").split("|")[1:]] for line in table.splitlines() if line.startswith("| ")][1:]
        said = {"pass": ("yes", "works", "taken", "never", "refused", "enough"), "fail": ("**refused**", "**from then on**", "not enough"),
                "skipped": ("there is nothing to publish", "not needed"), "unsupported": ("cannot sign in as itself either",)}
        for item, cells in zip(keychange.CHECKS, rows, strict=True):
            for arrangement, cell in zip(self.ARRANGEMENTS, cells, strict=True):
                outcome = self.outcome(item.id, arrangement)
                self.assertTrue(cell.startswith(said[outcome]), f"{item.id}, {arrangement}: {cell!r} was expected and the runs say {outcome}")

    def test_the_claims_below_the_table(self):
        section = " ".join(self.section.split())
        own = (credentials.NAMED, "spire")
        after = [int(re.search(r"given it (\d+) s after", f["detail"])[1]) for f in self.found("first-new", own)]
        self.assertTrue(all(60 <= seconds <= 150 for seconds in after), f"a minute or two, it says, and not {after}")
        self.assertIn("for a minute or two", section)
        for finding in self.found("never-turned-away", own):
            self.assertTrue(finding["detail"].endswith("to the last"), finding["detail"])
        self.assertIn("every 12 hours by default", section)
        facts = " ".join((ROOT / "docs/facts.md").read_text().split())
        self.assertIn("is one every 12 hours by default", facts)
        self.assertIn("about 20 hours after a new server started", section)
        self.assertIn("With the default life of 24 hours the first is after 12 and the second after 20", facts)

    def test_the_report_is_made_from_the_files_beside_it(self):
        runs = sorted(self.runs, key=lambda r: self.ARRANGEMENTS.index((r["sign_in"], r.get("authority"))))
        self.assertEqual((self.dir / "keychange.md").read_text(encoding="utf-8"), report.markdown(runs))


class _FourWays:
    """What is true of the runs about a gateway that is set up in four ways. FIELD is where a result says which, and WAYS has them all."""
    ASKED, KIND, SECTION, FACTS = callers, "callers", "## Who may call the gateway", "### Who is calling"
    FIELD, WAYS, COMPONENTS = "door", callers.DOORS, {"agentgateway": "v1.8.1", "keycloak": "26.8.4", "spire": "1.16.0"}

    @classmethod
    def setUpClass(cls):
        cls.dir = ROOT / "results/agentgateway-1.8.1"
        cls.runs = [results.load(path) for path in sorted(cls.dir.glob(f"{cls.KIND}-*.json"))]
        cls.section = README.split(f"{cls.SECTION}\n")[1].split("\n## ")[0]

    def found(self, check, way):
        return [r["checks"][check] for r in self.runs if r[self.FIELD] == way]

    def outcome(self, check, way):
        seen = {f["outcome"] for f in self.found(check, way)}
        self.assertEqual(len(seen), 1, f"the repeats of {check} do not agree")
        return seen.pop()

    def test_the_runs_are_three_for_each_way_on_the_releases_named(self):
        self.assertEqual(Counter(r[self.FIELD] for r in self.runs), dict.fromkeys(self.WAYS, 3))
        for run in self.runs:
            self.assertEqual((run["evidence"], {name: run["components"].get(name) for name in self.COMPONENTS}), ("measured", self.COMPONENTS))
        listed = (ROOT / "results/README.md").read_text()
        for url in {r["run_url"] for r in self.runs}:
            self.assertIn(url, listed)

    def test_the_table_written_before_the_runs_was_right(self):
        table = re.split("\n##+ ", (ROOT / "docs/facts.md").read_text().split(f"{self.FACTS}\n")[1])[0]
        rows = [[cell.strip() for cell in line.strip("|").split("|")[1:]] for line in table.splitlines() if line.startswith("| ")][1:]
        said = {"yes": "pass", "no": "fail", "no, but within a minute": "fail", "not asked": "skipped"}
        for item, cells in zip(self.ASKED.CHECKS, rows, strict=True):
            self.assertEqual([said[cell] for cell in cells], [self.outcome(item.id, way) for way in self.WAYS], item.id)

    def test_the_table_has_every_check_that_is_not_the_same_everywhere_and_is_the_runs(self):
        rows = {name: tuple(cells) for name, *cells in re.findall(r"^\| `([\w-]+)`" + r" \| \**(\w+)\**" * 4 + r" \|$", self.section, re.M)}
        self.assertEqual(len(rows), len(re.findall(r"^\| `", self.section, re.M)))
        for item in self.ASKED.CHECKS:
            cells = tuple(self.outcome(item.id, way) for way in self.WAYS)
            self.assertEqual(rows.get(item.id, ("pass",) * 4), cells, item.id)

    def test_the_report_is_made_from_the_files_beside_it(self):
        runs = sorted(self.runs, key=lambda r: list(self.WAYS).index(r[self.FIELD]))
        self.assertEqual((self.dir / f"{self.KIND}.md").read_text(encoding="utf-8"), report.markdown(runs))


class CallerResultTests(_FourWays, unittest.TestCase):
    """What is said about who may call the gateway is what the committed runs hold."""

    def test_the_facts_say_how_long_a_limited_connection_lasted(self):
        ended = sorted(f["seconds"] for f in self.found("connection-ends", "strict"))
        facts = " ".join((ROOT / "docs/facts.md").read_text().split())
        self.assertIn(f"With one of 60 seconds it was over {ended[0]:g} to {ended[-1]:g} seconds after", facts)

    def test_the_claims_below_the_table(self):
        section = " ".join(self.section.split())
        self.assertIn(f"{WORDS[len(callers.CHECKS)].capitalize()} questions", section)
        for door in ("known", "matched"):
            for finding in self.found("connection-ends", door):
                self.assertTrue(finding["detail"].endswith(f"still good for calls {callers.WATCHED:.0f} s after it"), finding["detail"])
        self.assertIn(f"One opened {callers.BEFORE_THE_END:.0f} seconds before the end was still good for calls {callers.WATCHED:.0f} seconds after it", section)
        ended = sorted(f["seconds"] for f in self.found("connection-ends", "strict"))
        self.assertIn("it was over after " + (f"{ended[0]:g}" if ended[0] == ended[-1] else f"{ended[0]:g} to {ended[-1]:g}") + " seconds", section)
        for door in ("matched", "strict"):
            for finding in self.found("stolen-pair", door):
                self.assertIn("answered 403", finding["detail"])
        for door in ("known", "matched", "strict"):
            for finding in self.found("new-key", door):
                self.assertIn("none was refused", finding["detail"])


class McpCallerResultTests(_FourWays, unittest.TestCase):
    """What is said about who may call an MCP server is what the committed runs hold."""
    ASKED, KIND, SECTION, FACTS = mcp_callers, "mcp-callers", "## Who may call an MCP server", "### Who is calling an MCP server"
    WAYS = mcp_callers.DOORS

    def test_the_claims_below_the_table(self):
        section = " ".join(self.section.split())
        self.assertIn(f"{WORDS[len(mcp_callers.CHECKS)].capitalize()} questions", section)
        self.assertIn(f"One opened {callers.BEFORE_THE_END:.0f} seconds before the end still delivered {callers.WATCHED:.0f} seconds after it", section)
        for door in ("known", "tools", "route"):
            for finding in self.found("stream-ends", door):
                self.assertTrue(finding["detail"].endswith(f"still delivered {callers.WATCHED:.0f} s after it"), finding["detail"])
        for finding in self.found("stolen-list", "tools"):
            self.assertTrue(finding["detail"].endswith("and was told of none"), finding["detail"])
        for finding in self.found("stolen-stream", "tools"):
            self.assertTrue(finding["detail"].endswith("and heard of a change"), finding["detail"])
        for check in ("stolen-call", "stolen-list", "stolen-stream"):
            for finding in self.found(check, "route"):
                self.assertIn("answered 403", finding["detail"])


class McpRulesResultTests(_FourWays, unittest.TestCase):
    """What is said about what a gateway's rules reach is what the committed runs hold."""
    ASKED, KIND, SECTION, FACTS = mcp_rules, "mcp-rules", "## What a gateway's rules reach", "### What a rule about an MCP server reaches"
    FIELD, WAYS, COMPONENTS = "rules", mcp_rules.RULES, {"agentgateway": "v1.8.1", "keycloak": "26.8.4"}

    def test_the_claims_below_the_table(self):
        self.assertIn(f"{WORDS[len(mcp_rules.CHECKS)].capitalize()} questions, three repeats", self.section)
        for rules in mcp_rules.RULES:
            self.assertEqual({self.outcome(check, rules) for check in ("tool-called", "write-refused")}, {"pass"})
        for check in ("task-kept", "task-not-cancelled"):
            for finding in self.found(check, "owner"):              # by the server, which says so in other words than the gateway
                self.assertIn("unknown task: (its ID)", finding["detail"])
        for finding in self.found("task-not-cancelled", "kinds"):
            self.assertTrue(finding["detail"].endswith("accepted, and for alice it was then cancelled"), finding["detail"])

    def test_what_the_gateway_refuses_it_refuses_in_the_same_words(self):
        self.assertIn("What a rule refuses is an `unknown resource` in every case", (ROOT / "docs/facts.md").read_text())
        for rules, checks in (("tools", ("write-refused", "prompt-refused", "resource-refused", "watch-refused", "task-kept", "task-not-cancelled")),
                              ("deny", ("write-refused",)), ("kinds", ("write-refused", "prompt-refused", "resource-refused", "watch-refused")),
                              ("owner", ("write-refused", "prompt-refused", "resource-refused", "watch-refused"))):
            for check in checks:
                for finding in self.found(check, rules):
                    self.assertIn("refused (answered 400: -32602 unknown resource)", finding["detail"], (rules, check))


class GuideTests(unittest.TestCase):
    """What the guide tells people to set is what the runs had set."""
    TEXT = (ROOT / "docs/spire-with-keycloak.md").read_text()
    SCRIPTS = {name: (ROOT / f"scripts/{name}.sh").read_text() for name in ("spire", "keycloak-up")}

    def test_the_settings_of_keycloak_are_the_ones_the_script_makes(self):
        named = set(re.findall(r"`(KC_\w+)`", self.TEXT))
        self.assertEqual(len(named), 3)
        for name, value in (("KC_HTTPS_CLIENT_AUTH", "request"), ("KC_TRUSTSTORE_KUBERNETES_ENABLED", "false")):
            self.assertRegex(self.TEXT, rf"\| `{name}` \| `{value}`")
            self.assertIn(f"--from-literal={name}={value}", self.SCRIPTS["keycloak-up"])
        for name in named:
            self.assertIn(f"--from-literal={name}=", self.SCRIPTS["keycloak-up"])

    def test_the_attributes_are_the_ones_the_client_is_given(self):
        config = next(client for client in keycloak.clients(defaultdict(str), credentials.NAMED, "CN=above") if client["clientId"] == "planner")
        self.assertEqual(set(re.findall(r"^\| `(x509[\w.]+)`", self.TEXT, re.M)), {name for name in config["attributes"] if name.startswith("x509.")})
        self.assertIn(f"`{config['clientAuthenticatorType']}`", self.TEXT)

    def test_spire_is_configured_as_the_script_does_it(self):
        squeezed = lambda text: " ".join(text.split())
        block = re.search(r"```hcl\n(.*?)```", self.TEXT, re.S)[1]
        self.assertIn(squeezed(block), squeezed(self.SCRIPTS["spire"]))
        self.assertIn(f"-dns {credentials.dns_name('planner')}\n", self.TEXT)
        self.assertIn("-parentID spiffe://aib.local/node -selector", self.SCRIPTS["spire"])

    def test_the_comparison_is_what_the_runs_said(self):
        runs = [results.load(path) for path in (ROOT / "results/keycloak-26.8.4/signin").glob("signin-*.json")]
        rows = dict(re.findall(r"^\| (.+?) \| (\w+.*? \| \w+.*?) \|$", self.TEXT.split("## Give every agent")[0], re.M))
        for start, check, said in (("Whoever sees", "seen-credential", {"fail": "yes", "pass": "no"}), ("Whoever copies", "copied-credential", {"fail": "yes", "pass": "no"}),
                                   ("Keycloak's log", "workload-logged", {"pass": "yes", "fail": "no"})):
            cells = next(cells for row, cells in rows.items() if row.startswith(start)).split(" | ")
            for way, cell in zip((credentials.SPIFFE, credentials.NAMED), cells, strict=True):
                self.assertEqual({said[r["checks"][check]["outcome"]] for r in runs if r["sign_in"] == way}, {cell.partition(",")[0]}, (check, way))


class GatewayGuideTests(unittest.TestCase):
    """What the guide tells people to set is what the measured gateway has."""
    TEXT = (ROOT / "docs/gateway-with-spire.md").read_text()
    MANIFEST, MCP_MANIFEST = ((ROOT / f"deploy/{name}.yaml").read_text() for name in ("guarded-gateway", "guarded-mcp-gateway"))

    def test_every_setting_is_in_the_manifest_as_it_is_written_here(self):
        before, about_mcp = self.TEXT.split("## In front of an MCP server\n")
        about_mcp, after = about_mcp.split("\n## ", 1)
        for text, count, manifest in ((before + after, 3, self.MANIFEST), (about_mcp, 1, self.MCP_MANIFEST)):
            blocks = re.findall(r"```yaml\n(.*?)```", text, re.S)
            self.assertEqual(len(blocks), count)
            for block in blocks:
                self.assertLessEqual({line.strip() for line in block.splitlines()}, {line.strip() for line in manifest.splitlines()})

    def test_the_rule_for_mcp_is_shown_where_it_covers_everything(self):
        """That is the set-up `route`; in `tools` the same rule stands under mcpAuthorization."""
        rules = re.search(r"^authorization:\n(.*?)^mcpAuthorization:\n(.*?)```", self.TEXT.split("## In front of an MCP server\n")[1], re.S | re.M)
        self.assertIn("source.spiffeId", rules[1])
        self.assertNotIn("source.spiffeId", rules[2])

    def test_the_entries_are_the_ones_the_script_makes(self):
        script = (ROOT / "scripts/spire.sh").read_text()
        self.assertIn('workload "$NS" guarded-gateway -x509SVIDTTL 300 -dns "guarded-gateway.$NS.svc"', script)
        self.assertIn(f"-dns {credentials.dns_name('guarded-gateway')}\n", self.TEXT)
        self.assertIn(f"-spiffeID {credentials.subject(credentials.X509, 'guarded-gateway')} ", self.TEXT)
        self.assertIn("`-x509SVIDTTL 300`", self.TEXT)
        self.assertIn("agent planner -x509SVIDTTL 300\n", script)

    def test_the_call_to_try_goes_where_the_gateway_is_and_carries_what_it_reads(self):
        call = re.search(r"^curl .*?\n```", self.TEXT.split("## See whether it is right")[1], re.S | re.M)[0]
        self.assertIn(f"https://{credentials.dns_name('guarded-gateway')}:3000/read", call)
        self.assertIn("port: 3000", self.MANIFEST)
        for header in ("Authorization: Bearer", gateway.ACTOR_HEADER):
            self.assertIn(header.lower(), call.lower())

    def test_the_stream_to_try_is_asked_for_as_the_checks_ask_for_theirs(self):
        call = re.findall(r"^curl .*?\n```", self.TEXT.split("## See whether it is right")[1], re.S | re.M)[1].removesuffix("\n```")
        words = shlex.split(call)
        sent, body = dict(words[n + 1].split(": ", 1) for n, word in enumerate(words) if word == "-H"), json.loads(words[words.index("-d") + 1])
        ours = mcp.request("subscriptions/listen", {"notifications": {"toolsListChanged": True}})
        ours["params"]["_meta"][f"{mcp.META}/clientInfo"] = {"name": "curl", "version": "1"}
        self.assertEqual(body, ours)
        self.assertEqual(sent, {**mcp.headers(ours), "Authorization": "Bearer $TOKEN", "Content-Type": "application/json"})
        address = words[words.index("POST") + 1]
        self.assertIn(f"resource: {address}\n", self.MCP_MANIFEST)
        self.assertIn(f"https://{credentials.dns_name('guarded-mcp-gateway')}:3000/", address)

    def test_a_rule_that_denies_is_warned_of_as_the_source_does(self):
        self.assertIn("Use `require` and not `deny`", self.TEXT)
        self.assertNotIn("deny", self.MANIFEST + self.MCP_MANIFEST)


class McpRulesGuideTests(unittest.TestCase):
    """What the guide tells people to write is what the measured gateway has."""
    TEXT = (ROOT / "docs/mcp-rules.md").read_text()
    MANIFEST = (ROOT / "deploy/mcp-rules-gateway.yaml").read_text()

    def test_every_list_of_rules_is_one_that_was_measured(self):
        squeezed = lambda text: "\n".join(line.strip() for line in text.splitlines())
        blocks = re.findall(r"```yaml\n(.*?)```", self.TEXT, re.S)
        self.assertEqual(len(blocks), 4)
        routes = dict(re.findall(r"^ +- name: (tools|deny|kinds|owner)\n(.*?)(?=^ +- name: (?:tools|deny|kinds|owner)\n|^---)", self.MANIFEST, re.S | re.M))
        for block, rules in zip(blocks, mcp_rules.RULES, strict=True):
            after = "" if rules == "owner" else "\nbackends:"      # the whole list: what comes next is no rule
            self.assertIn(squeezed(block) + after, squeezed(routes[rules]), rules)

    def test_the_request_to_try_is_the_one_the_checks_make(self):
        call = re.search(r"^curl .*?\n```", self.TEXT, re.S | re.M)[0].removesuffix("\n```")
        words = shlex.split(call)
        sent, body = dict(words[n + 1].split(": ", 1) for n, word in enumerate(words) if word == "-H"), json.loads(words[words.index("-d") + 1])
        ours = mcp.request("prompts/get", {"name": mcp_rules.WRITERS["prompt"][1]})
        ours["params"]["_meta"][f"{mcp.META}/clientInfo"] = {"name": "curl", "version": "1"}
        self.assertEqual(body, ours)
        self.assertEqual(sent, {**mcp.headers(ours), "Authorization": "Bearer $TOKEN", "Content-Type": "application/json"})
        self.assertIn(f"resource: {words[words.index('POST') + 1]}\n", self.MANIFEST)
        self.assertIn(f"Ask for `{mcp_rules.READERS['prompt'][1]}` as well", self.TEXT)


class ClaimTests(unittest.TestCase):
    def test_the_questions_and_checks_are_the_ones_that_run(self):
        rows = dict(re.findall(r"^\| ([^|]*\?) \| ([^|]*) \|$", README, re.M))
        self.assertEqual(rows, {text: " ".join(f"`{c.id}`" for c in CHECKS if c.question == q) for q, text in QUESTIONS.items()})

    def test_the_modes_and_outcomes_are_the_ones_there_are(self):
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", README, re.M), list(MODES))
        outcomes = METHODOLOGY.split("## The outcomes")[1].split("\n## ")[0]
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", outcomes, re.M), list(OUTCOMES))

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

    def test_the_section_about_a_key_change_names_what_is_asked_and_how_it_is_read(self):
        section = " ".join(METHODOLOGY.split("## Changing the platform's key")[1].split("\n## ")[0].split())
        self.assertIn(f"asks {WORDS[len(keychange.CHECKS)]} questions", section)
        self.assertIn(f"`aib keycloak keychange`: {WORDS[len(keychange.CHECKS)]} questions", (ROOT / "CHANGELOG.md").read_text())
        self.assertIn(f"until {keychange.AFTERWARDS:.0f} seconds after its first credential signed with the new key", section)
        self.assertLessEqual(set(re.findall(r"`([a-z]+(?:-[a-z]+)+)`", section)), {item.id for item in keychange.CHECKS})
        self.assertEqual(sum(item.question == "mend" for item in keychange.CHECKS), 3, "the last three questions, it says")

    def test_the_section_about_callers_names_what_is_asked_and_how_it_is_timed(self):
        section = METHODOLOGY.split("## Who may call the gateway")[1].split("\n## ")[0]
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", section, re.M), list(callers.DOORS))
        section = " ".join(section.split())
        self.assertIn(f"asks {WORDS[len(callers.CHECKS)]} questions", section)
        self.assertIn("so the tools here speak HTTP/1.1.", section)
        self.assertEqual(server._Handler.protocol_version, "HTTP/1.1")
        for said in (f"opened {callers.BEFORE_THE_END:.0f} seconds before the certificate", f"or {callers.WATCHED:.0f} seconds after that end",
                     f"starts to sign with it {callers.SETTLED:.0f} seconds after it was published", f"until {callers.AFTERWARDS:.0f} seconds after both"):
            self.assertIn(said, section)
        self.assertLessEqual(set(re.findall(r"`([a-z]+(?:-[a-z]+)+)`", section)), {item.id for item in callers.CHECKS})
        self.assertIn(f"`aib keycloak callers`: {WORDS[len(callers.CHECKS)]} questions", (ROOT / "CHANGELOG.md").read_text())

    def test_the_defaults_named_in_the_methodology(self):
        args = parser().parse_args(["run"])
        self.assertEqual((args.every, args.objective), (1, 5))
        self.assertIn("(one second by\ndefault) and the objective (five seconds by default)", METHODOLOGY)

    def test_the_gateway_has_as_many_questions_of_its_own_as_it_says(self):
        self.assertIn(f"has\n{WORDS[len(gateway.CHECKS)]} of its own", METHODOLOGY)
        self.assertIn("`stolen-pair`", METHODOLOGY)
        self.assertIn("stolen-pair", {item.id for item in gateway.CHECKS})

    def test_the_mcp_gateway_is_asked_as_many_questions_as_it_says_in_every_arrangement(self):
        self.assertIn(f"asks its {WORDS[len(mcp_checks.CHECKS)]} questions", METHODOLOGY)
        self.assertIn(f"`aib keycloak mcp`: {WORDS[len(mcp_checks.CHECKS)]} questions", (ROOT / "CHANGELOG.md").read_text())
        section = METHODOLOGY.split("## A gateway in front of an MCP server")[1].split("\n## ")[0]
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", section, re.M), list(mcp_checks.HANDS_ON))
        self.assertIn(f"tried for {mcp_checks.LATE:g} seconds after its expiry", section)

    def test_who_may_call_an_mcp_server_is_asked_as_described(self):
        section = METHODOLOGY.split("## Who may call an MCP server")[1].split("\n## ")[0]
        self.assertIn(f"asks {WORDS[len(mcp_callers.CHECKS)]} questions", section)
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", section, re.M), list(mcp_callers.DOORS))
        self.assertLessEqual(set(re.findall(r"`(stream-\w+)`", section)), {item.id for item in mcp_callers.CHECKS})
        self.assertIn(f"`aib keycloak mcp-callers`: {WORDS[len(mcp_callers.CHECKS)]} questions", (ROOT / "CHANGELOG.md").read_text())
        self.assertIn(f"opens a stream {callers.BEFORE_THE_END:.0f} seconds before its certificate ends", section)
        self.assertIn(f"or {callers.WATCHED:.0f} seconds after the certificate did", section.replace("\n", " "))
        self.assertIn(f"{WORDS[len(callers.CHECKS)]} about its callers,\n  and {WORDS[len(mcp_callers.CHECKS)]} about the callers of an MCP server", METHODOLOGY)

    def test_the_rules_are_asked_about_as_described(self):
        section = METHODOLOGY.split("## What the rules of a gateway reach")[1].split("\n## ")[0]
        self.assertIn(f"asks {WORDS[len(mcp_rules.CHECKS)]} questions", section)
        self.assertEqual(re.findall(r"^\| `(\w+)` \|", section, re.M), list(mcp_rules.RULES))
        self.assertLessEqual(set(re.findall(r"`(\w+-\w+)`", section)), {item.id for item in mcp_rules.CHECKS})
        self.assertIn(f"`aib keycloak mcp-rules`: {WORDS[len(mcp_rules.CHECKS)]} questions", (ROOT / "CHANGELOG.md").read_text())
        self.assertIn(f"{WORDS[len(mcp_rules.CHECKS)].capitalize()} more are about its rules", METHODOLOGY)

    def test_the_readme_names_every_way_to_set_up_the_gateways(self):
        for target, asked in (("callers", callers), ("mcp-callers", mcp_callers)):
            *others, last = (f"`{door}`" for door in asked.DOORS)
            said = re.search(rf"`DOOR` as ([^:]*):\n\n```bash\nmake {target} DOOR=(\w+)", README)
            self.assertEqual(said[1], f"{', '.join(others)} or {last}")
            self.assertIn(said[2], asked.DOORS)

    def test_the_readme_names_every_set_of_rules(self):
        *others, last = (f"`{rules}`" for rules in mcp_rules.RULES)
        said = re.search(r"`RULES` as ([^:]*):\n\n```bash\nmake mcp-rules RULES=(\w+)", README)
        self.assertEqual(said[1], f"{', '.join(others)} or {last}")
        self.assertIn(said[2], mcp_rules.RULES)

    def test_the_questions_about_signing_in_are_the_ones_described(self):
        section = METHODOLOGY.split("## How the agents sign in")[1].split("\n## ")[0]
        self.assertIn(f"asks {WORDS[len(signin.CHECKS)]} questions", section)
        self.assertEqual(re.findall(r"^\| `([\w-]+)` \|", section, re.M), list(credentials.WAYS))
        self.assertLessEqual(set(re.findall(r"`([a-z]+-[a-z-]+)`", section)), {item.id for item in signin.CHECKS})
        self.assertIn(f"`aib keycloak signin`: {WORDS[len(signin.CHECKS)]} questions", (ROOT / "CHANGELOG.md").read_text())
        self.assertIn(f"is {signin.AGE:g} seconds old", section.replace("\n", " "))

    def test_the_ways_to_withdraw_are_as_many_as_it_says(self):
        self.assertIn(f"withdrawn in {WORDS[len(WAYS) - 1]} ways and once not at all", (ROOT / "CHANGELOG.md").read_text())
        self.assertEqual(next(iter(WAYS)), "nothing")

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
    def test_no_table_is_cut_in_two_by_an_empty_line(self):
        """A row after an empty line has no heading above it, and is shown as text full of bars."""
        for path in DOCS:
            for block in re.split(r"\n\s*\n", path.read_text()):
                rows = [line for line in block.splitlines() if line.startswith("|")]
                self.assertTrue(not rows or any(re.fullmatch(r"\|[-| ]+\|", row) for row in rows[1:2]), f"{path.name}: {rows[:1]}")

    def test_every_local_link_leads_somewhere(self):
        for path in DOCS:
            for target in re.findall(r"\]\((?!https?://)([^)]+)\)", path.read_text()):
                file, _, anchor = target.partition("#")
                found = (path.parent / file).resolve() if file else path
                self.assertTrue(found.exists(), f"{path.name}: {target}")
                if anchor and found.suffix == ".md":
                    headings = [re.sub(r"[^\w -]", "", h).strip().lower().replace(" ", "-") for h in re.findall(r"^#+ (.*)$", found.read_text(), re.M)]
                    self.assertIn(anchor, headings, f"{path.name}: {target}")
