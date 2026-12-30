import unittest

from agent_identity_bench import mcp_callers
from agent_identity_bench.checks import run_check
from agent_identity_bench.mcp_callers import CHECKS, DOORS, QUESTIONS, Door
from agent_identity_bench.reference import ReferenceSystem
from tests.fake_mcp_gateway import guarded
from tests.keys import key
from tests.test_checks import having

ALL = {item.id for item in CHECKS}
SENT = {"stolen-call", "stolen-list", "stolen-stream"}
# What docs/facts.md expects of agentgateway, and the stand-in therefore does: what fails, and what does not arise.
EXPECTED = {"open": ({"no-certificate", *SENT}, {"stream-ends"}), "known": ({*SENT, "stream-ends"}, set()),
            "tools": ({"stolen-stream", "stream-ends"}, set()), "route": ({"stream-ends"}, set())}


class McpCallerTests(unittest.TestCase):
    """What passes here says the checks can tell the difference, not that agentgateway passes."""

    def ctx(self, door, faults=(), **changes):
        system = ReferenceSystem("delegation", faults, lifetime=60, keys=key, sender_constrained=False)
        url, platform, self.gateway = guarded(self, system, door, **changes)
        return Door(system, 1, url=url, platform=platform, door=door, patience=2)

    def one(self, name, ctx):
        return run_check(next(item for item in CHECKS if item.id == name), ctx)

    def test_each_door_answers_as_the_source_says(self):
        self.assertEqual(set(EXPECTED), set(DOORS))
        for door, (failed, skipped) in EXPECTED.items():
            with self.subTest(door=door):
                findings = mcp_callers.run_all(self.ctx(door))
                self.assertEqual((having(findings, "fail"), having(findings, "skipped")), (failed, skipped), findings)
                self.assertEqual(having(findings, "pass"), ALL - failed - skipped)

    def test_what_always_fails_there_can_pass(self):
        """A stream that is ended with its certificate, and rules about tools that are asked about streams as well."""
        finding = self.one("stream-ends", self.ctx("known", ends_with_certificate=True))
        self.assertEqual(finding.outcome, "pass", finding)
        self.assertRegex(finding.detail, r"opened 10 s before the certificate's end delivered until \S+ s after it \(the connection was closed\)")
        ctx = self.ctx("tools", covers={"tools/call", "tools/list", "subscriptions/listen"})
        self.assertEqual(self.one("stolen-stream", ctx).outcome, "pass")

    def test_what_always_passes_there_can_fail(self):
        for name, wrong, says in (("told-where", ["no-challenge"], "does not say where the metadata is"), ("told-where", ["no-metadata"], "names no issuer")):
            finding = self.one(name, self.ctx("route", wrong=wrong))
            self.assertEqual(finding.outcome, "fail", (name, finding))
            self.assertIn(says, finding.detail)
        finding = self.one("no-certificate", self.ctx("known", asks=False))
        self.assertEqual((finding.outcome, finding.detail.endswith(": accepted")), ("fail", True), finding)

    def test_a_rule_that_hides_the_tools_from_the_agent_too_is_found(self):
        ctx = self.ctx("tools")
        self.gateway.covers = {"tools/list"}
        self.gateway.RequestHandlerClass.stopped, real = (lambda handler, message, token: message["method"] == "tools/list"
                                                          and (handler._result(1, {"tools": []}) or True)), self.gateway.RequestHandlerClass.stopped
        self.addCleanup(setattr, self.gateway.RequestHandlerClass, "stopped", real)
        finding = self.one("agent-served", ctx)
        self.assertEqual((finding.outcome, finding.detail), ("fail", "it called read, was told of no tools, and heard of a change"))

    def test_the_answers_say_what_the_other_workload_showed_and_got(self):
        for door, name, said in (("open", "stolen-call", "outsider, not asked who it is, called read with the agent's token: accepted"),
                                 ("known", "stolen-list", "outsider, with its own certificate, asked for the list of tools with the agent's token, and was told of read and write"),
                                 ("tools", "stolen-list", "with the agent's token, and was told of none"), ("tools", "stolen-call", "unknown resource"),
                                 ("route", "stolen-list", "refused (answered 403"), ("route", "stolen-stream", "refused (answered 403"),
                                 ("tools", "stolen-stream", "opened a stream with the agent's token, and heard of a change")):
            with self.subTest(door=door, name=name):
                self.assertIn(said, self.one(name, self.ctx(door)).detail)

    def test_an_agent_that_is_turned_away_makes_every_check_unsupported(self):
        ctx = self.ctx("route")
        ctx.platform.credential = lambda agent, real=ctx.platform.credential: real("outsider")
        findings = mcp_callers.run_all(ctx)
        self.assertEqual({finding.outcome for finding in findings.values()}, {"unsupported"}, findings)
        self.assertIn("the legitimate call was refused: answered 403", findings["agent-served"].detail)

    def test_a_server_that_is_down_refused_nothing(self):
        ctx = self.ctx("known")
        findings = mcp_callers.run_all(Door(ctx.system, 1, url="https://localhost:1/mcp", platform=ctx.platform, door="known"))
        self.assertEqual({finding.outcome for finding in findings.values()}, {"error"}, findings)

    def test_every_question_has_a_heading_and_every_heading_a_question(self):
        self.assertEqual({item.question for item in CHECKS}, set(QUESTIONS))
        self.assertEqual(len(ALL), len(CHECKS))
