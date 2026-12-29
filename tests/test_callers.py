import unittest
from dataclasses import replace

from agent_identity_bench import callers
from agent_identity_bench.callers import CHECKS, DOORS, QUESTIONS, Callers
from agent_identity_bench.checks import run_check
from agent_identity_bench.reference import ReferenceSystem
from tests.fake_gateway import guarded
from tests.keys import key
from tests.test_checks import having

ALL = {item.id for item in CHECKS}
# What docs/facts.md expects of agentgateway, and the stand-in therefore does: what fails, and what does not arise.
EXPECTED = {
    "open": ({"gateway-proven", "no-certificate", "stolen-pair", "caller-logged"},
             {"forged-certificate", "copied-certificate", "expired-certificate", "connection-ends", "new-key"}),
    "known": ({"stolen-pair", "copied-certificate", "connection-ends", "caller-logged"}, set()),
    "matched": ({"copied-certificate", "connection-ends", "caller-logged"}, set()),
    "strict": ({"copied-certificate", "connection-ends"}, set()),
}


class CallerTests(unittest.TestCase):
    """What passes here says the checks can tell the difference, not that agentgateway passes."""

    def ctx(self, door, faults=(), **changes):
        system = ReferenceSystem("delegation", faults, lifetime=60, keys=key)
        url, self.platform, self.gateway = guarded(self, system, door, **changes)
        return Callers(system, 1, gateway=url, platform=self.platform, door=door)

    def one(self, name, ctx):
        return run_check(next(item for item in CHECKS if item.id == name), ctx)

    def test_each_door_answers_as_the_source_says(self):
        self.assertEqual(set(EXPECTED), set(DOORS))
        for door, (failed, skipped) in EXPECTED.items():
            with self.subTest(door=door):
                findings = callers.run_all(self.ctx(door))
                self.assertEqual((having(findings, "fail"), having(findings, "skipped")), (failed, skipped), findings)
                self.assertEqual(having(findings, "pass"), ALL - failed - skipped)

    def test_what_always_fails_there_can_pass(self):
        for name, changes in {"connection-ends": {"ends_with_certificate": True}, "stolen-pair": {"wants": "its"}, "caller-logged": {"names_caller": True}}.items():
            finding = self.one(name, self.ctx("known", **changes))
            self.assertEqual(finding.outcome, "pass", (name, finding))

    def test_what_always_passes_there_can_fail(self):
        """A gateway that shows a certificate and asks for none, and one that loses the agent on the way."""
        for name in ("no-certificate", "forged-certificate", "expired-certificate"):
            finding = self.one(name, self.ctx("known", asks=False))
            self.assertEqual(finding.outcome, "fail", (name, finding))
        self.assertEqual(self.one("agent-calls", self.ctx("known", faults=["drop-actor"])).outcome, "fail")

    def test_the_answer_says_whether_the_other_workload_was_asked_who_it_is(self):
        for door, said in (("open", "and was not asked who it is: accepted"), ("known", "with its own certificate: accepted"),
                           ("matched", "with its own certificate: refused (the gateway answered 403")):
            self.assertIn(f"outsider sent both of the agent's tokens {said}", self.one("stolen-pair", self.ctx(door)).detail)

    def test_a_copy_is_the_one_thing_no_door_can_tell(self):
        """Which is why nothing here makes that check pass: the checks themselves call with a copy, from a pod of their own."""
        always = set.intersection(*(failed | skipped for failed, skipped in EXPECTED.values()))
        self.assertEqual(always, {"copied-certificate", "connection-ends"})

    def test_the_time_an_open_connection_goes_on_is_measured(self):
        finding = self.one("connection-ends", self.ctx("strict"))
        self.assertEqual(finding.outcome, "fail")
        self.assertTrue(48 <= finding.seconds <= 54, finding)
        self.assertRegex(finding.detail, r"opened 10 s before the certificate's end was good for calls until .* s after it \(the last answer said it was the last on this connection\)")
        finding = self.one("connection-ends", self.ctx("matched"))
        self.assertIsNone(finding.seconds)
        self.assertIn("still good for calls 120 s after it", finding.detail)

    def test_a_connection_that_was_over_before_the_certificate_answers_nothing(self):
        """As with a server behind the gateway that speaks HTTP/1.0: every connection ends at once, and no certificate had a part in it."""
        finding = self.one("connection-ends", self.ctx("matched", limit=0))
        self.assertEqual(finding.outcome, "unsupported")
        self.assertRegex(finding.detail, r"was over \d s before it already, for another reason: the last answer said it was the last")
        self.assertEqual(self.one("expired-certificate", self.ctx("matched", limit=0)).outcome, "pass")

    def test_the_certificate_is_waited_for_once(self):
        ctx = self.ctx("strict")
        self.one("expired-certificate", ctx)
        before = ctx.system.clock.now()
        self.one("connection-ends", ctx)
        self.assertEqual(ctx.system.clock.now(), before)

    def test_a_gateway_that_misses_the_new_key_is_found(self):
        ctx = self.ctx("known")
        self.platform.follows = {"certificate"}
        finding = self.one("new-key", ctx)
        self.assertEqual(finding.outcome, "fail")
        self.assertRegex(finding.detail, r"\d+ calls, \d+ were refused, the first after \d+ s \(the gateway ended the handshake: unknown ca\)")
        ctx = self.ctx("known")
        self.platform.follows = {"trust"}
        finding = self.one("new-key", ctx)
        self.assertEqual(finding.outcome, "fail")
        self.assertIn("none was refused; the agent had one of the new key after 1", finding.detail)
        self.assertIn("the gateway never had one of the new key", finding.detail)

    def test_a_log_without_the_call_is_no_answer(self):
        ctx = self.ctx("strict")
        self.platform.take = lambda step, real=self.platform.take: replace(real(step), said="info request src.addr=127.0.0.1:1 caller=x")
        finding = self.one("caller-logged", ctx)
        self.assertEqual(finding.outcome, "error")
        self.assertIn("has no line about the call from 127.0.0.1:", finding.detail)

    def test_a_name_that_only_begins_like_the_agents_is_another(self):
        ctx = self.ctx("strict")
        self.platform.take = lambda step, real=self.platform.take: replace(real(step), said=real(step).said.replace("sa/planner", "sa/planner-2"))
        self.assertEqual(self.one("caller-logged", ctx).outcome, "fail")

    def test_an_agent_that_is_turned_away_makes_every_check_unsupported(self):
        ctx = self.ctx("strict")
        ctx.system.own_token = lambda agent, real=ctx.system.own_token: real("outsider")
        findings = callers.run_all(ctx)
        self.assertEqual({finding.outcome for finding in findings.values()}, {"unsupported"}, findings)
        self.assertIn("answered 403: authorization failed", findings["agent-calls"].detail)

    def test_a_gateway_that_is_down_refused_nothing(self):
        findings = callers.run_all(self.ctx("matched", down=True))
        self.assertEqual({finding.outcome for finding in findings.values()}, {"error"}, findings)

    def test_every_question_has_checks_and_every_check_a_question(self):
        self.assertEqual({item.question for item in CHECKS}, set(QUESTIONS))
        self.assertEqual(len(ALL), len(CHECKS))


if __name__ == "__main__":
    unittest.main()
