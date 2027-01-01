import unittest
from unittest import mock

from agent_identity_bench import mcp_rules
from agent_identity_bench.checks import run_check
from agent_identity_bench.mcp_rules import CHECKS, Ruled
from agent_identity_bench.reference import ReferenceSystem
from tests.fake_mcp_gateway import ruled
from tests.keys import key
from tests.test_checks import having

ALL = {item.id for item in CHECKS}
TASKS = {"task-kept", "task-not-cancelled"}
# What docs/facts.md expects of agentgateway, and the stand-in therefore does: what fails.
EXPECTED = {"tools": {"prompt-given", "resource-read", "task-finished"}, "deny": {"prompt-refused", "resource-refused", "watch-refused", "lists-fit", *TASKS}, "kinds": TASKS, "owner": set()}


class McpRuleTests(unittest.TestCase):
    """What passes here says the checks can tell the difference, not that agentgateway passes."""

    def ctx(self, rules, wrong=(), **changes):
        system = ReferenceSystem("delegation", lifetime=60, keys=key, sender_constrained=False)
        url, self.gateway = ruled(self, system, rules, wrong, **changes)
        return Ruled(system, 1, url=url, rules=rules, hands_on=self.gateway.hands_on, patience=2)

    def one(self, name, ctx):
        return run_check(next(item for item in CHECKS if item.id == name), ctx)

    def test_each_set_of_rules_answers_as_the_source_says(self):
        self.assertEqual(set(EXPECTED), set(mcp_rules.RULES))
        for rules, failed in EXPECTED.items():
            with self.subTest(rules=rules):
                findings = mcp_rules.run_all(self.ctx(rules))
                self.assertEqual(having(findings, "fail"), failed, findings)
                self.assertEqual(having(findings, "pass"), ALL - failed, findings)

    def test_what_was_refused_is_told_in_the_gateways_words(self):
        """Which are the same for everything, and give away neither what it was nor whether there is one."""
        self.assertEqual(self.one("prompt-given", self.ctx("tools")).detail, "planner asked for the prompt summary: refused (answered 400: -32602 unknown resource)")
        self.assertEqual(self.one("resource-read", self.ctx("kinds")).detail, "planner asked for records://today: given")

    def test_a_gateway_that_forgets_a_list_or_a_stream_is_found(self):
        for name, forgets, says in (("lists-fit", "filters", "tools: read, write; prompts: correction, summary; resources: records://drafts, records://today"),
                                    ("watch-refused", "hears", "opened a stream about records://drafts, and heard of a change")):
            ctx = self.ctx("kinds", **{forgets: False})
            finding = self.one(name, ctx)
            self.assertEqual((finding.outcome, finding.detail.endswith(says)), ("fail", True), finding)
            self.assertEqual(self.one("resource-refused", ctx).outcome, "pass")

    def test_a_server_that_looks_for_itself_refuses_what_the_gateway_forgot(self):
        """Handed the token, it knows what the agent may have. A list is the same for everybody there."""
        findings = mcp_rules.run_all(self.ctx("owner", allows=lambda kind, name, writes: True))
        self.assertEqual(having(findings, "fail"), {"lists-fit"}, findings)
        self.assertIn("needs records.write", findings["prompt-refused"].detail)

    def test_a_task_is_somebodys_only_where_the_server_is_told_who_asks(self):
        for rules, name, says in (("kinds", "task-kept", "bob, with the same agent, asked for the result of alice's task: given"),
                                  ("kinds", "task-not-cancelled", "cancelled alice's task: accepted, and for alice it was then cancelled"),
                                  ("owner", "task-kept", "refused (answered 400: -32602 unknown task: (its ID)); alice: given"),
                                  ("tools", "task-kept", "task: refused (answered 400: -32602 unknown resource); alice: refused (answered 400: -32602 unknown resource)"),
                                  ("owner", "task-finished", "planner asked for the result of its task: given")):
            with self.subTest(rules=rules, name=name):
                self.assertTrue((detail := self.one(name, self.ctx(rules)).detail).endswith(says), detail)

    def test_a_server_without_tasks_is_no_evidence_about_them(self):
        ctx = self.ctx("kinds")
        with mock.patch("agent_identity_bench.mcp.knows_tasks", return_value=False):
            findings = {name: self.one(name, ctx) for name in ("task-finished", *TASKS)}
        self.assertEqual({finding.outcome for finding in findings.values()}, {"error"}, findings)
        self.assertIn("did not", findings["task-finished"].detail)

    def test_a_task_that_never_ends_is_not_waited_for_forever(self):
        ctx = self.ctx("kinds")
        with mock.patch.object(ctx.system.clock, "sleep"):
            finding = self.one("task-finished", ctx)
        self.assertEqual(finding.outcome, "error")
        self.assertIn("the task came to nothing: {'resultType': 'complete'", finding.detail)

    def test_every_question_has_a_heading_and_every_heading_a_question(self):
        self.assertEqual({item.question for item in CHECKS}, set(mcp_rules.QUESTIONS))
        self.assertEqual(len(ALL), len(CHECKS))

    def test_an_agent_that_is_turned_away_makes_every_check_unsupported(self):
        findings = mcp_rules.run_all(self.ctx("kinds", allows=lambda kind, name, writes: False))
        self.assertEqual({finding.outcome for finding in findings.values()}, {"unsupported"}, findings)

    def test_a_server_that_is_down_refused_nothing(self):
        ctx = self.ctx("kinds")
        findings = mcp_rules.run_all(Ruled(ctx.system, 1, url="http://localhost:1/mcp", rules="kinds"))
        self.assertEqual({finding.outcome for finding in findings.values()}, {"error"}, findings)
