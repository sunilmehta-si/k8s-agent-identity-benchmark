import unittest

from agent_identity_bench import checks, gateway, report, results
from agent_identity_bench.jose import claims_unverified
from agent_identity_bench.reference import ReferenceSystem
from agent_identity_bench.system import SystemFailure
from tests.fake_gateway import FakeGateway, behind
from tests.keys import key
from tests.test_results import reference_result
from tests.test_server import StubIssuer, serve


class GatewayTests(unittest.TestCase):
    def ctx(self, cache=True, faults=(), **changes):
        system = ReferenceSystem("delegation", faults, lifetime=30, keys=key)
        return gateway.Behind(system, 1, gateway=behind(self, system, cache, **changes))

    def failed(self, ctx):
        found = gateway.run_all(ctx)
        self.assertLessEqual({f.outcome for f in found.values()}, {"pass", "fail"}, found)
        return {name for name, finding in found.items() if finding.outcome == "fail"}

    def test_without_a_memory_only_the_two_bearer_tokens_are_a_way_in(self):
        self.assertEqual(self.failed(self.ctx(cache=False)), {"stolen-pair"})

    def test_with_one_calls_share_an_exchange_and_outlive_a_withdrawal_the_tool_cannot_see(self):
        ctx = self.ctx(faults=["tool-checks-offline"])
        self.assertEqual(self.failed(ctx), {"stolen-pair", "withdrawal-stops-calls", "each-call-exchanged"})
        found = gateway.withdrawal_stops_calls(ctx)
        self.assertEqual(found.seconds, 15)
        self.assertIn("stopped working after 15 s (the gateway answered 400: token exchange failed", found.detail)

    def test_a_tool_that_asks_the_issuer_sees_the_withdrawal_whatever_the_gateway_remembers(self):
        self.assertEqual(gateway.withdrawal_stops_calls(self.ctx()).outcome, "pass")

    def test_a_memory_that_forgets_whose_token_it_was_is_found(self):
        self.assertIn("users-kept-apart", self.failed(self.ctx(key=lambda login, actor: claims_unverified(actor)["sub"])))
        self.assertIn("other-agent", self.failed(self.ctx(key=lambda login, actor: login)))

    def test_an_issuer_that_loses_the_agent_is_found(self):
        self.assertIn("names-kept", self.failed(self.ctx(cache=False, faults=["drop-actor"])))

    def test_every_question_can_be_answered_wrongly(self):
        """One stand-in after another gets something wrong; together they fail everything there is to ask."""
        wrong = [self.ctx(faults=["tool-checks-offline"]), self.ctx(key=lambda login, actor: claims_unverified(actor)["sub"]),
                 self.ctx(key=lambda login, actor: login), self.ctx(cache=False, faults=["drop-actor"]),
                 self.ctx(cache=False, faults=["tool-ignores-scope"]), self.ctx(actor_optional=True)]
        self.assertEqual(set().union(*map(self.failed, wrong)), {item.id for item in gateway.CHECKS})

    def test_a_refusal_that_looks_like_an_outage_counts_only_when_the_issuer_logged_it(self):
        found = gateway.run_check(next(c for c in gateway.CHECKS if c.id == "other-agent"), self.ctx(vague=True))
        self.assertEqual(found.outcome, "pass")
        self.assertIn("the issuer's log has the refusal; the caller was told: http://", found.detail)
        self.assertIn("answered 500: backend authentication failed", found.detail)
        found = gateway.run_all(self.ctx(vague=True, faults=["unlogged-refusals"]))
        self.assertEqual(found["other-agent"].outcome, "error")

    def test_a_refusal_is_no_outage_and_an_outage_no_refusal(self):
        found = gateway.run_all(self.ctx(down=True))
        self.assertEqual({f.outcome for f in found.values()}, {"error"})
        ctx = self.ctx()
        with self.assertRaisesRegex(SystemFailure, "answered 404"):
            gateway.send(gateway.Behind(ctx.system, 1, gateway=serve(self, StubIssuer())), "read", "x", "y")

    def test_a_legitimate_call_that_is_refused_makes_every_check_unsupported(self):
        ctx = self.ctx()
        ctx.system.own_token = lambda agent, real=ctx.system.own_token: real("outsider")
        self.assertEqual({f.outcome for f in gateway.run_all(ctx).values()}, {"unsupported"})

    def test_the_questions_are_the_ones_the_checks_ask(self):
        self.assertEqual({item.question for item in gateway.CHECKS}, set(checks.QUESTIONS))
        self.assertEqual(len({item.id for item in gateway.CHECKS}), len(gateway.CHECKS))


class GatewayResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = {}
        for cache in results.CACHE:
            system = ReferenceSystem("delegation", ["tool-checks-offline"], lifetime=30, keys=key)
            server = FakeGateway(system, cache == "on")
            case = unittest.TestCase()
            ctx = gateway.Behind(system, 1, gateway=serve(case, server))
            cls.addClassCleanup(case.doCleanups)
            cls.results[cache] = results.build_gateway(ctx, gateway.run_all(ctx), cache=cache, name="reference", components=system.components(),
                                                       validation="offline", faults=["tool-checks-offline"])

    def test_the_two_settings_stand_side_by_side(self):
        text = report.markdown(list(self.results.values()))
        self.assertIn("| Check | cache on | cache off |", text)
        self.assertIn("In every column: reference, delegation, 1 agent, offline, fault: tool-checks-offline.", text)
        self.assertIn("| After the user signs out, the agent gets no further through the gateway | **fail (15 s)** | pass (0 s) |", text)
        self.assertIn("- `each-call-exchanged` fail: two calls, 1 exchange on record", text)

    def test_the_file_has_to_say_which_setting_it_was_and_answer_every_question(self):
        good = self.results["on"]
        for why, broken in (("cache must be one of on, off", {**good, "cache": "maybe"}),
                            ("not the ones this version knows", {**good, "checks": {}}),
                            ("not the ones this version knows", {**good, "kind": "checks"})):
            with self.subTest(why), self.assertRaisesRegex(results.ResultError, why):
                results.validate(broken)

    def test_it_is_not_put_in_a_table_with_the_checks(self):
        with self.assertRaisesRegex(results.ResultError, "different things: checks and gateway"):
            report.markdown([self.results["on"], reference_result()])
