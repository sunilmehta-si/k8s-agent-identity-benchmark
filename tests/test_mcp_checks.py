import unittest

from agent_identity_bench import checks, mcp_checks, report, results
from agent_identity_bench.reference import ReferenceSystem
from tests.fake_mcp_gateway import WRONG, front
from tests.keys import key
from tests.test_results import reference_result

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

    # What a stand-in gets wrong, the question that finds it, and what the answer says.
    FOUND = (("same", "no-challenge", "no-token", "does not say where the metadata is"), ("same", "no-metadata", "no-token", "names no issuer"),
             ("nothing", "open", "no-token", "answered with 200"), ("same", "token-from-address", "token-in-address", "query parameter: accepted"),
             ("nothing", "any-audience", "other-audience", "a token made for planner was sent"), ("nothing", "any-tool", "write-refused", "called write"),
             ("nothing", "late", "expiry-stops-calls", "refused 60 s after it expired"),
             ("same", "one-user", "users-kept-apart", "alice via planner and then alice via planner"),
             # It writes the headers for the server from the body, so the server cannot see that they differed either.
             ("same", "believes-headers", "headers-match", "the header said write and the body read: accepted"))

    def test_each_thing_a_gateway_gets_wrong_is_found_by_the_question_about_it(self):
        for hands_on, wrong, name, says in self.FOUND:
            with self.subTest(wrong=wrong):
                found = self.finding(name, self.ctx(hands_on, [wrong]))
                self.assertEqual(found.outcome, "fail", found)
                self.assertIn(says, found.detail)

    def test_a_token_that_is_also_for_the_server_is_no_token_for_someone_else(self):
        """Keycloak names every tool the scope reaches, so a sign-in for records is accepted there, and rightly."""
        ctx = self.ctx("same")
        login = ctx.system.login
        ctx.system.login = lambda user, audience, scope, delegate: login(user, audience, ["records.read"], delegate)
        issue = ctx.system.issuer._issue
        ctx.system.issuer._issue = lambda claims, *rest: issue({**claims, "aud": ["planner", "records"]} if claims.get("azp") == "portal" else claims, *rest)
        found = self.finding("other-audience", ctx)
        self.assertEqual((found.outcome, found.detail), ("error", "the token to try was made for planner and records, which is no wrong audience here"))

    def test_a_question_no_bearer_token_passes_can_be_passed(self):
        self.assertEqual(self.finding("stolen-token", self.ctx("same", ["proof"])).outcome, "pass")

    def test_every_question_can_be_answered_wrongly_and_every_wrong_is_asked_about(self):
        self.assertEqual({name for _, _, name, _ in self.FOUND} | self.failed("nothing") | self.failed("same"), ALL)
        self.assertEqual({wrong for _, wrong, _, _ in self.FOUND} | {"proof"}, WRONG)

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


class McpResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = []
        case = unittest.TestCase()
        cls.addClassCleanup(case.doCleanups)
        for hands_on in mcp_checks.HANDS_ON:
            system = ReferenceSystem("delegation", lifetime=30, keys=key, sender_constrained=False)
            ctx = mcp_checks.Front(system, 1, url=front(case, system, hands_on), hands_on=hands_on, patience=2)
            cls.results.append(results.build_mcp(ctx, mcp_checks.run_all(ctx), name="reference", components=system.components(), tokens="bearer",
                                                 validation="none" if hands_on == "nothing" else "introspection"))

    def test_what_is_handed_on_stands_side_by_side(self):
        text = report.markdown(self.results)
        self.assertIn("| Check | reference, delegation, 1 agent, bearer tokens, hands on nothing | "
                      "reference, delegation, 1 agent, bearer tokens, hands on the same token | "
                      "reference, delegation, 1 agent, bearer tokens, hands on an exchanged token |", text)
        self.assertIn("| The server is not handed the token the agent sent | pass | **fail** | pass |", text)
        self.assertEqual(set(report._HANDS_ON), set(mcp_checks.HANDS_ON))

    def test_the_file_has_to_say_what_was_handed_on(self):
        for why, broken in (("hands_on must be one of nothing, same, exchanged", {**self.results[0], "hands_on": "all"}),
                            ("not the ones this version knows", {**self.results[0], "kind": "gateway", "cache": "on"})):
            with self.subTest(why), self.assertRaisesRegex(results.ResultError, why):
                results.validate(broken)

    def test_it_is_not_put_in_a_table_with_the_checks(self):
        with self.assertRaisesRegex(results.ResultError, "different things: checks and mcp"):
            report.markdown([self.results[0], reference_result()])
