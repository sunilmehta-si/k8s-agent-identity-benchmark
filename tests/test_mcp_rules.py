import unittest

from agent_identity_bench import mcp_rules
from agent_identity_bench.checks import run_check
from agent_identity_bench.mcp_rules import CHECKS, Ruled
from agent_identity_bench.reference import ReferenceSystem
from tests.fake_mcp_gateway import ruled
from tests.keys import key
from tests.test_checks import having

ALL = {item.id for item in CHECKS}
# What docs/facts.md expects of agentgateway, and the stand-in therefore does: what fails.
EXPECTED = {"tools": {"prompt-given", "resource-read"}, "deny": set(), "kinds": set(), "owner": set()}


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
        self.assertEqual(self.one("prompt-given", self.ctx("tools")).detail, "planner asked for the prompt summary: refused (answered 200: -32602 unknown prompt: summary)")
        self.assertEqual(self.one("resource-read", self.ctx("kinds")).detail, "planner asked for records://today: given")

    def test_an_agent_that_is_turned_away_makes_every_check_unsupported(self):
        findings = mcp_rules.run_all(self.ctx("kinds", allows=lambda kind, name, writes: False))
        self.assertEqual({finding.outcome for finding in findings.values()}, {"unsupported"}, findings)

    def test_a_server_that_is_down_refused_nothing(self):
        ctx = self.ctx("kinds")
        findings = mcp_rules.run_all(Ruled(ctx.system, 1, url="http://localhost:1/mcp", rules="kinds"))
        self.assertEqual({finding.outcome for finding in findings.values()}, {"error"}, findings)
