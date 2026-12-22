import unittest
from functools import lru_cache

from agent_identity_bench.checks import CHECKS, OUTCOMES, QUESTIONS, Context, run_all
from agent_identity_bench.reference import FAULTS, ReferenceSystem
from agent_identity_bench.system import Refused, SystemFailure
from tests.keys import key

# What each fault breaks when the request goes through two agents, and nothing else. This is the evidence that a pass
# means something: every check fails for at least one reason it exists for, and stays quiet about the others.
BREAKS = {
    "drop-actor": {"caller-named", "chain-complete"},
    "forget-earlier-actors": {"chain-complete"},
    "swap-subject-and-actor": {"user-kept", "caller-named", "chain-complete", "spliced-chain", "refusals-logged"},
    "widen-scope": {"scope-not-widened"},
    "widen-audience": {"audience-not-widened"},
    "trust-any-client": {"stolen-subject-token"},
    "trust-held-actor-token": {"stolen-token-pair"},
    "splice-chains": {"chain-complete", "spliced-chain"},
    "unbound-tokens": {"stolen-token", "replayed-request"},
    "exchange-after-revocation": {"revocation-stops-exchange"},
    "revoke-one-token-only": {"revocation-stops-exchange", "revocation-stops-calls"},
    "outlive-subject-token": {"ends-with-login"},
    "unlinked-events": {"call-traced", "requests-told-apart"},
    "unlogged-refusals": {"refusals-logged"},
    "reused-token-ids": {"call-traced", "requests-told-apart"},
    "tool-ignores-scope": {"scope-enforced"},
    "tool-ignores-audience": {"audience-enforced"},
    "tool-forgets-proofs": {"replayed-request"},
    "tool-checks-offline": {"revocation-stops-calls"},
}
# With these two the attack that should have been refused, and so logged, is let through.
NOTHING_TO_LOG = {"trust-any-client", "tool-ignores-audience"}
ALL = {item.id for item in CHECKS}


@lru_cache(maxsize=None)
def outcomes(mode="delegation", hops=2, *faults):
    return run_all(Context(ReferenceSystem(mode, faults, lifetime=30, keys=key), hops))


def having(findings, outcome):
    return {name for name, finding in findings.items() if finding.outcome == outcome}


class CheckTests(unittest.TestCase):
    def test_a_system_that_gets_everything_right_passes_every_check(self):
        for hops in (1, 2):
            with self.subTest(hops=hops):
                self.assertEqual(having(outcomes("delegation", hops), "pass"), ALL)

    def test_each_fault_fails_the_checks_it_should_and_no_other(self):
        self.assertEqual(set(BREAKS), set(FAULTS))
        for fault, broken in BREAKS.items():
            with self.subTest(fault=fault):
                findings = outcomes("delegation", 2, fault)
                self.assertEqual(having(findings, "fail"), broken)
                self.assertEqual(having(findings, "unsupported"), {"refusals-logged"} if fault in NOTHING_TO_LOG else set())

    def test_every_check_has_a_fault_that_fails_it(self):
        self.assertEqual(set().union(*BREAKS.values()), ALL)

    def test_every_question_is_asked_and_every_check_belongs_to_one(self):
        self.assertEqual({item.question for item in CHECKS}, set(QUESTIONS))
        self.assertEqual((len(CHECKS), len(ALL), len(QUESTIONS)), (18, 18, 5))

    def test_forwarding_the_users_token_loses_the_agents_and_their_limits(self):
        self.assertEqual(having(outcomes("passthrough", 2), "fail"),
                         {"caller-named", "chain-complete", "scope-enforced", "stolen-token", "replayed-request", "call-traced"})

    def test_exchanging_without_an_actor_token_loses_the_agents_at_the_tool_but_not_in_the_log(self):
        findings = outcomes("exchange", 2)
        self.assertEqual(having(findings, "fail"), {"caller-named", "chain-complete"})
        self.assertEqual(having(findings, "skipped"), {"stolen-token-pair", "spliced-chain"})

    def test_a_revoked_token_checked_offline_lasts_until_it_expires(self):
        finding = outcomes("delegation", 2, "tool-checks-offline")["revocation-stops-calls"]
        self.assertEqual(finding.seconds, 30)
        self.assertIn("(expired)", finding.detail)

    def test_the_reversed_claims_are_recognised(self):
        self.assertIn("the reverse of RFC 8693", outcomes("delegation", 2, "swap-subject-and-actor")["user-kept"].detail)

    def test_a_token_that_never_stops_working_fails_without_a_time(self):
        system = ReferenceSystem(lifetime=30, keys=key)
        system.tools["records"].clock = type("Stopped", (), {"now": staticmethod(lambda start=system.clock.now(): start)})()
        system.tools["records"].introspect = None
        finding = run_all(Context(system, 1))["revocation-stops-calls"]
        self.assertEqual((finding.outcome, finding.seconds), ("fail", None))
        self.assertIn("past the token's own expiry", finding.detail)


class UnusableAnswerTests(unittest.TestCase):
    """A refusal, an outage and a wrong answer must not be mistaken for each other."""

    def test_a_system_that_does_not_answer_is_an_error_everywhere_and_never_a_pass(self):
        system = ReferenceSystem(keys=key)

        def down(*_args):
            raise SystemFailure("connection refused")
        system.login = down
        self.assertEqual(having(run_all(Context(system, 2)), "error"), ALL)

    def test_an_issuer_that_refuses_everything_supports_nothing_rather_than_resisting_attacks(self):
        system = ReferenceSystem(keys=key)

        def refuse(*_args):
            raise Refused("unsupported_grant_type", "token exchange is off")
        system.exchange = refuse
        findings = run_all(Context(system, 2))
        self.assertEqual(having(findings, "unsupported"), ALL)
        self.assertIn("planner exchanges its token", findings["stolen-token"].detail)

    def test_a_tool_that_refuses_everything_supports_nothing(self):
        system = ReferenceSystem("exchange", keys=key)
        for tool in system.tools.values():
            tool.keys = dict
        self.assertEqual(having(run_all(Context(system, 1)), "pass"), set())

    def test_only_known_outcomes_exist(self):
        seen = {f.outcome for mode in ("passthrough", "exchange", "delegation") for f in outcomes(mode, 2).values()}
        self.assertLessEqual(seen, set(OUTCOMES))
