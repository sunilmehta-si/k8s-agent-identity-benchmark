import copy
import unittest
from pathlib import Path

from agent_identity_bench import callers, credentials, keychange, mcp_callers, mcp_rules, report, results, signin, withdrawal
from agent_identity_bench.checks import Context
from agent_identity_bench.reference import ReferenceSystem
from agent_identity_bench.results import REFERENCE_NOTE, ResultError, load
from tests.keys import key
from tests.test_results import reference_result


def measured(base, **changes):
    """A made-up measured result: the numbers are invented here to test the report and appear nowhere else."""
    out = {**copy.deepcopy(base), "evidence": "measured", "system": "example", "components": {"example": "1.0"}, **changes}
    del out["note"], out["faults"]
    return out


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.one = reference_result("exchange", 1)
        cls.other = reference_result("passthrough", 1)

    def test_a_reference_report_says_so_before_anything_else(self):
        text = report.markdown([self.one])
        self.assertTrue(text.startswith(f"# Reference run\n\n> **{REFERENCE_NOTE}**\n"))

    def test_a_measured_report_does_not_carry_the_reference_note(self):
        text = report.markdown([measured(self.one)])
        self.assertNotIn("eference", text)
        self.assertIn("- example, exchange, 1 agent: example: 1.0", text)

    def test_reference_and_measured_runs_are_never_in_one_table(self):
        with self.assertRaisesRegex(ResultError, "not comparable: evidence is measured and reference"):
            report.markdown([self.one, measured(self.one)])

    def test_runs_that_differ_in_what_they_measured_are_refused(self):
        for key in ("token_lifetime_seconds", "objective_seconds", "resolution_seconds"):
            with self.subTest(key=key), self.assertRaisesRegex(ResultError, key):
                report.markdown([self.one, {**self.one, key: 7}])
        with self.assertRaisesRegex(ResultError, "different releases"):
            report.markdown([measured(self.one), measured(self.one, components={"example": "1.1"})])
        with self.assertRaisesRegex(ResultError, "no results"):
            report.markdown([])

    def test_each_configuration_is_a_column_and_each_check_a_row(self):
        text = report.markdown([self.one, self.other])
        self.assertIn("| Check | exchange | passthrough |", text)
        self.assertIn(" In every column: reference, 1 agent.\n", text)
        self.assertIn("| A stolen tool token does not work for another workload | pass | **fail** |", text)
        self.assertEqual(text.count("\n| ") - text.count("| Check |"), 18)

    def test_bearer_and_bound_tokens_are_two_configurations(self):
        text = report.markdown([self.one, {**self.one, "tokens": "bearer"}])
        self.assertIn("| Check | reference, exchange, 1 agent | reference, exchange, 1 agent, bearer tokens |", text)
        self.assertNotIn("In every column", text)       # nothing would be left to call the first one

    def test_the_reason_a_check_did_not_pass_is_given(self):
        self.assertIn("- `chain-complete` fail: the token says alice; it was alice via planner", report.markdown([self.other]))

    def test_repeats_that_disagree_are_counted(self):
        self.assertEqual(report.cell([{"outcome": "pass"}] * 3), "pass")
        self.assertEqual(report.cell([{"outcome": "pass"}, {"outcome": "fail"}, {"outcome": "pass"}]), "**2 pass, 1 fail**")

    def test_times_are_a_median_and_a_range_and_missing_ones_are_counted(self):
        def timed(*seconds):
            return report.cell([{"outcome": "fail"} | ({} if s is None else {"seconds": s}) for s in seconds])
        self.assertEqual(timed(10, 30, 12), "**fail (12 s, 10–30)**")
        self.assertEqual(timed(4, 4), "**fail (4 s)**")
        self.assertEqual(timed(4, None), "**fail (4 s in 1 of 2 runs)**")

    def test_text_from_a_server_cannot_become_markup(self):
        bad = copy.deepcopy(self.other)
        bad["checks"]["caller-named"]["detail"] = "a | b\n## [x](http://y) <img>"
        text = report.markdown([bad])
        self.assertIn(r"a \| b ## \[x\](http://y) \<img\>", text)


def withdrawals(mode="delegation", *faults):
    system = ReferenceSystem(mode, faults, lifetime=30, keys=key)
    ctx = Context(system, 1)
    return results.build_withdrawals(ctx, withdrawal.try_all(ctx, ["nothing", "sign-out"]), name="reference",
                                     components=system.components(), validation="introspection", faults=list(faults))


class ComparisonTests(unittest.TestCase):
    def setUp(self):
        self.before = reference_result("exchange", 1, "widen-scope")
        self.after = reference_result()

    def test_only_the_checks_that_changed_are_listed(self):
        changed = [name for name in self.after["checks"] if self.after["checks"][name]["outcome"] != self.before["checks"][name]["outcome"]]
        self.assertIn("scope-not-widened", changed)
        text = report.comparison([self.before], [self.after])
        self.assertTrue(text.startswith(f"1 configuration on both sides, {len(changed)} check{'' if len(changed) == 1 else 's'} changed.\n"), text)
        self.assertEqual(text.count("| **fail** | pass |"), len(changed))

    def test_nothing_changed_is_said_in_one_line(self):
        self.assertEqual(report.comparison([self.after], [self.after]), "1 configuration on both sides, 0 checks changed.\n")

    def test_what_cannot_be_compared_is_refused(self):
        for why, other in (("no configuration in common", {**self.after, "hops": 2 if self.after["hops"] == 1 else 1}),
                           ("not comparable: token_lifetime", {**self.after, "token_lifetime_seconds": 1}),
                           ("no results to report", None)):
            with self.subTest(why), self.assertRaisesRegex(ResultError, why):
                report.comparison([self.after], [other] if other else [])
        with self.assertRaisesRegex(ResultError, "only runs of the same checks"):
            report.comparison([withdrawals()], [withdrawals()])

    def test_settings_of_a_gateway_are_configurations_of_their_own(self):
        folder = Path(__file__).resolve().parents[1] / "results/agentgateway-1.8.1"
        on, off = (load(folder / f"gateway-{cache}-introspection-r1.json") for cache in ("on", "off"))
        self.assertEqual(report.comparison([on, off], [off, on]), "2 configurations on both sides, 0 checks changed.\n")
        broken = copy.deepcopy(off)
        broken["checks"]["names-kept"]["outcome"] = "fail"
        self.assertIn("| delegation, 1 agent, cache off | The tool sees the user, and the agent acting for them | pass | **fail** |",
                      report.comparison([on, off], [on, broken]))


class RealmTests(unittest.TestCase):
    def test_a_downscoped_realm_is_a_column_of_its_own(self):
        plain = reference_result()
        text = report.markdown([plain, results.validate({**plain, "realm": "downscoped"})])
        self.assertIn("1 per column", text)
        headings = [line for line in text.splitlines() if line.startswith("| Check |")]
        self.assertTrue(headings)
        for heading in headings:
            self.assertEqual((heading.count("reference, exchange"), heading.count(", downscoped realm |")), (2, 1), heading)

    def test_the_way_the_agents_sign_in_is_a_column_and_can_be_compared(self):
        plain = measured(reference_result())
        other = results.validate({**plain, "sign_in": "kubernetes"})
        self.assertIn("| Check | example, exchange, 1 agent | example, exchange, 1 agent, signs in with a Kubernetes token |", report.markdown([plain, other]))
        self.assertEqual(report.comparison([plain], [other]), "1 configuration on both sides, 0 checks changed.\n")
        with self.assertRaisesRegex(ResultError, "unknown way to sign in 'magic'"):
            results.validate({**plain, "sign_in": "magic"})

    def test_questions_about_signing_in_stand_under_their_own_headings(self):
        def asked(way, outcome):
            return results.validate({**measured(reference_result()), "kind": "signin", "sign_in": way,
                                     "checks": {item.id: {"outcome": outcome, "detail": "x"} for item in signin.CHECKS}})
        text = report.markdown([asked("secret", "fail"), asked("kubernetes", "pass"), asked("spiffe", "pass")])
        self.assertEqual([line[3:] for line in text.splitlines() if line.endswith("?")], list(signin.QUESTIONS.values()))
        self.assertIn("| Check | signs in with a client secret | signs in with a Kubernetes token | signs in with a JWT-SVID |", text)
        compared = report.comparison([asked("secret", "pass"), asked("spiffe", "pass")], [asked("secret", "pass"), asked("spiffe", "fail")])
        self.assertIn(f"2 configurations on both sides, {len(signin.CHECKS)} checks changed.", compared)
        self.assertEqual(compared.count("| signs in with a JWT-SVID |"), len(signin.CHECKS))
        everything = report.markdown([asked(way, "pass") for way in credentials.WAYS])
        self.assertIn("| signs in with an X509-SVID | signs in with an X509-SVID that has a DNS name |", everything)
        with self.assertRaisesRegex(ResultError, "sign_in is missing"):
            results.validate({k: v for k, v in asked("secret", "pass").items() if k != "sign_in"})

    def test_a_key_change_has_a_column_for_each_authority(self):
        def asked(outcome="pass", **how):
            return results.validate({**measured(reference_result()), "kind": "keychange", **how,
                                     "checks": {item.id: {"outcome": outcome, "detail": "x"} for item in keychange.CHECKS}})
        token, own, above = {"sign_in": "spiffe"}, {"sign_in": "x509-named", "authority": "spire"}, {"sign_in": "x509-named", "authority": "above"}
        text = report.markdown([asked(**how) for how in (token, own, above)])
        self.assertEqual([line[3:] for line in text.splitlines() if line.endswith("?")], list(keychange.QUESTIONS.values()))
        self.assertIn("| Check | signs in with a JWT-SVID | signs in with an X509-SVID that has a DNS name, SPIRE its own authority "
                      "| signs in with an X509-SVID that has a DNS name, an authority above SPIRE |", text)
        compared = report.comparison([asked(**own), asked(**above)], [asked("fail", **own), asked(**above)])
        self.assertEqual(compared.count("SPIRE its own authority |"), len(keychange.CHECKS))
        self.assertNotIn("an authority above SPIRE", compared)

    def test_a_realm_nobody_knows_is_refused(self):
        with self.assertRaisesRegex(ResultError, "unknown realm 'magic'"):
            results.validate({**reference_result(), "realm": "magic"})


class WithdrawalReportTests(unittest.TestCase):
    def test_what_a_withdrawal_did_not_stop_stands_out_and_the_control_does_not(self):
        text = report.markdown([withdrawals("delegation", "exchange-after-revocation"), withdrawals("passthrough")])
        exchange, call = text.split("## After it was withdrawn: ")[1:]
        self.assertIn("| `nothing`: nothing is withdrawn: the control | went on until it expired (30 s) | does not arise |", exchange)
        self.assertIn("| `sign-out`: the user's session is ended | **went on until it expired (30 s)** | does not arise |", exchange)
        self.assertIn("| `sign-out`: the user's session is ended | stopped (0 s) | stopped (0 s) |", call)

    def test_repeats_that_disagree_are_counted_and_never_merged(self):
        end = lambda by, seconds: {"outcome": "timed", "call": {"ended_by": by, "seconds": seconds, "reason": "x"}}
        self.assertEqual(report.ending("sign-out", "call", [end("withdrawal", 0.1), end("expiry", 60), end("withdrawal", 0.3)]),
                         "**stopped (0.2 s, 0.1–0.3) in 2 of 3 runs; went on until it expired (60 s) in 1 of 3 runs**")
        self.assertEqual(report.ending("sign-out", "call", [{"outcome": "unsupported", "reason": "x"}]), "unsupported")
        self.assertEqual(report.ending("sign-out", "call", [{"outcome": "error", "reason": "x"}]), "**error**")

    def test_checks_and_withdrawals_are_not_put_in_one_report(self):
        with self.assertRaisesRegex(ResultError, "different things: checks and withdrawals"):
            report.markdown([withdrawals(), reference_result()])


class CallersReportTests(unittest.TestCase):
    def result(self, door, outcome="pass"):
        return results.validate({**measured(reference_result()), "kind": "callers", "door": door,
                                 "checks": {item.id: {"outcome": outcome, "detail": "x"} for item in callers.CHECKS}})

    def test_every_way_to_ask_has_a_column_and_the_questions_their_headings(self):
        text = report.markdown([self.result(door) for door in callers.DOORS])
        self.assertIn("| Check | asks nobody | any workload | the token's own agent | the same, for a minute at a time |", text)
        self.assertEqual([line[3:] for line in text.splitlines() if line.endswith("?")], list(callers.QUESTIONS.values()))

    def test_the_two_places_for_a_rule_have_a_column_each(self):
        checks = {item.id: {"outcome": "pass", "detail": "x"} for item in mcp_callers.CHECKS}
        text = report.markdown([results.validate({**measured(reference_result()), "kind": "mcp-callers", "door": door, "checks": checks}) for door in mcp_callers.DOORS])
        self.assertIn("| Check | asks nobody | any workload | the token's own agent, by a rule about tools | the token's own agent, by a rule about the request |", text)
        self.assertEqual([line[3:] for line in text.splitlines() if line.endswith("?")], list(mcp_callers.QUESTIONS.values()))
        self.assertEqual(set(report._DOOR), {*callers.DOORS, *mcp_callers.DOORS})

    def ruled(self, rules, outcome="pass"):
        return results.validate({**measured(reference_result()), "kind": "mcp-rules", "rules": rules, "validation": "introspection" if rules == "owner" else "none",
                                 "checks": {item.id: {"outcome": outcome, "detail": "x"} for item in mcp_rules.CHECKS}})

    def test_every_set_of_rules_has_a_column_and_the_questions_their_headings(self):
        text = report.markdown([self.ruled(rules) for rules in mcp_rules.RULES])
        self.assertIn("| Check | allows each tool | denies one tool | a rule for everything | the same, and hands the token on |", text)
        self.assertEqual([line[3:] for line in text.splitlines() if line.endswith("?")], list(mcp_rules.QUESTIONS.values()))
        self.assertEqual(set(report._RULES), set(mcp_rules.RULES))

    def test_only_the_same_way_to_ask_is_compared_with_itself(self):
        text = report.comparison([self.result("open"), self.result("known")], [self.result("known", "fail")])
        self.assertIn(f"1 configuration on both sides, {len(callers.CHECKS)} checks changed.", text)
        self.assertEqual(text.count("| the gateway takes calls from any workload |"), len(callers.CHECKS))
        mcp = lambda door, outcome="pass": results.validate({**measured(reference_result()), "kind": "mcp-callers", "door": door,
                                                             "checks": {item.id: {"outcome": outcome, "detail": "x"} for item in mcp_callers.CHECKS}})
        text = report.comparison([mcp("tools"), mcp("route")], [mcp("tools"), mcp("route", "fail")])
        self.assertIn(f"2 configurations on both sides, {len(mcp_callers.CHECKS)} checks changed.", text)
        self.assertEqual(text.count("| the gateway takes calls from the token's own agent, by a rule about the request |"), len(mcp_callers.CHECKS))
        self.assertNotIn("by a rule about tools", text)
        text = report.comparison([self.ruled("tools"), self.ruled("kinds")], [self.ruled("tools"), self.ruled("kinds", "fail")])
        self.assertIn(f"2 configurations on both sides, {len(mcp_rules.CHECKS)} checks changed.", text)
        self.assertEqual(text.count("| the gateway's rules: a rule for everything |"), len(mcp_rules.CHECKS))
        text = report.comparison([self.result("open")], [self.result("open", "fail")])
        self.assertIn("| the gateway asks nobody |", text)
