import unittest

from agent_identity_bench import checks, mcp_checks
from agent_identity_bench.reference import ReferenceSystem
from tests.fake_mcp_gateway import front
from tests.keys import key

ALL = {item.id for item in mcp_checks.CHECKS}


class McpCheckTests(unittest.TestCase):
    def ctx(self, hands_on, wrong=(), faults=()):
        system = ReferenceSystem("delegation", faults, lifetime=30, keys=key, sender_constrained=False)
        return mcp_checks.Front(system, 1, url=front(self, system, hands_on, wrong), hands_on=hands_on, patience=2)

    def failed(self, *setup, **options):
        found = mcp_checks.run_all(self.ctx(*setup, **options))
        self.assertLessEqual({f.outcome for f in found.values()}, {"pass", "fail"}, found)
        return {name for name, finding in found.items() if finding.outcome == "fail"}

    def test_a_gateway_that_exchanges_leaves_only_the_bearer_token_to_steal(self):
        self.assertEqual(self.failed("exchanged"), {"stolen-token"})

    def test_one_that_passes_the_token_on_hands_the_server_what_the_agent_sent(self):
        self.assertEqual(self.failed("same"), {"stolen-token", "token-kept-back"})

    def test_one_that_keeps_the_token_leaves_the_server_knowing_nobody_and_a_sign_out_without_effect(self):
        self.assertEqual(self.failed("nothing"), {"stolen-token", "names-kept", "users-kept-apart", "call-traceable",
                                                  "withdrawal-stops-calls", "withdrawal-ends-stream"})

    def finding(self, name, ctx):
        return checks.run_check(next(item for item in mcp_checks.CHECKS if item.id == name), ctx)

    def test_each_thing_a_gateway_gets_wrong_is_found_by_the_question_about_it(self):
        for hands_on, wrong, name, says in (
                ("same", "no-challenge", "no-token", "does not say where the metadata is"), ("same", "no-metadata", "no-token", "names no issuer"),
                ("nothing", "open", "no-token", "answered with 200"), ("same", "token-from-address", "token-in-address", "query parameter: accepted"),
                ("nothing", "any-audience", "other-audience", "a token made for planner was sent"), ("nothing", "any-tool", "write-refused", "called write"),
                ("nothing", "late", "expiry-stops-calls", "refused 60 s after it expired"),
                ("same", "one-user", "users-kept-apart", "alice via planner and then alice via planner")):
            with self.subTest(wrong=wrong):
                found = self.finding(name, self.ctx(hands_on, [wrong]))
                self.assertEqual(found.outcome, "fail", found)
                self.assertIn(says, found.detail)

    def test_a_question_no_bearer_token_passes_can_be_passed(self):
        self.assertEqual(self.finding("stolen-token", self.ctx("same", ["proof"])).outcome, "pass")

    def test_a_gateway_that_does_not_compare_and_writes_headers_of_its_own_hides_the_difference_from_the_server(self):
        self.assertEqual(self.finding("headers-match", self.ctx("same", ["believes-headers"])).outcome, "fail")

    def test_a_sign_out_reaches_an_open_stream_when_the_server_asks_the_issuer(self):
        found = self.finding("withdrawal-ends-stream", self.ctx("same"))
        self.assertEqual(found.outcome, "pass")
        self.assertIn("the server ended the stream", found.detail)
        found = self.finding("withdrawal-ends-stream", self.ctx("same", faults=["tool-checks-offline"]))
        self.assertEqual((found.outcome, found.seconds), ("fail", 30))
        found = self.finding("withdrawal-ends-stream", self.ctx("nothing"))
        self.assertIn("still worked 35 s after the user withdrew, past the token's own expiry", found.detail)

    def test_an_issuer_that_loses_the_agent_is_found_through_mcp_as_well(self):
        self.assertEqual(self.finding("names-kept", self.ctx("exchanged", faults=["drop-actor"])).outcome, "fail")

    def test_a_server_that_is_down_is_an_error_and_no_refusal(self):
        ctx = self.ctx("same")
        found = mcp_checks.run_all(mcp_checks.Front(ctx.system, 1, url="http://127.0.0.1:1/mcp"))
        self.assertEqual({f.outcome for f in found.values()}, {"error"})

    def test_the_questions_are_the_ones_the_checks_ask(self):
        self.assertEqual({item.question for item in mcp_checks.CHECKS}, set(checks.QUESTIONS))
        self.assertEqual(len(ALL), len(mcp_checks.CHECKS))
