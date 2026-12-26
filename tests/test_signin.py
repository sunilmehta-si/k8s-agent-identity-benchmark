import unittest
from unittest import mock

from agent_identity_bench import signin
from agent_identity_bench.checks import run_check
from agent_identity_bench.credentials import KUBERNETES, SECRET, SPIFFE, WAYS
from agent_identity_bench.signin import CHECKS, QUESTIONS, Workloads
from tests.test_checks import having
from tests.test_keycloak import Bench

ALL = {item.id for item in CHECKS}
# What docs/facts.md expects of Keycloak, and the stand-in therefore does.
SHORT = {"copied-credential", "gone-workload", "distrusted-calls"}
EXPECTED = {
    SECRET: (SHORT | {"expires-by-itself", "workload-logged", "credential-logged", "refusal-logged"}, {"other-audience", "whole-life"}),
    KUBERNETES: (SHORT, set()),
    SPIFFE: (SHORT | {"whole-life", "credential-logged"}, set()),
}


class SignInCheckTests(unittest.TestCase):
    """What passes here says the checks can tell the difference, not that Keycloak passes."""

    def bench(self, way, **options):
        bench = Bench(self, sign_in=way, **options)
        bench.ctx = Workloads(bench.system, 1, platform=bench.platform)
        return bench

    def one(self, name, way, **options):
        return run_check(next(item for item in CHECKS if item.id == name), self.bench(way, **options).ctx)

    def test_each_way_answers_as_the_source_says(self):
        for way, (failed, skipped) in EXPECTED.items():
            with self.subTest(way=way):
                findings = signin.run_all(self.bench(way).ctx)
                self.assertEqual((having(findings, "fail"), having(findings, "skipped")), (failed, skipped), findings)
                self.assertEqual(having(findings, "pass"), ALL - failed - skipped)

    def test_the_checks_that_always_fail_there_can_pass(self):
        strict = {"copied-credential": {"also": {"once"}, "platform": {"once": True}}, "gone-workload": {"also": {"ask-the-platform"}},
                  "distrusted-calls": {"also": {"end-tokens-with-trust"}}}
        self.assertEqual(set(strict), SHORT)
        for name, options in strict.items():
            finding = self.one(name, KUBERNETES, **options)
            self.assertEqual(finding.outcome, "pass", (name, finding))

    def test_the_checks_that_always_pass_there_can_fail(self):
        lax = {"agent-signs-in": {"mode": "exchange"}, "other-workload": {"overlooks": {"client"}}, "forged": {"overlooks": {"signature"}},
               "distrusted-sign-in": {"overlooks": {"trust"}}, "other-audience": {"overlooks": {"audience"}},
               "workload-logged": {"overlooks": {"sign-in-log"}}, "refusal-logged": {"overlooks": {"sign-in-log"}},
               "credential-logged": {"overlooks": {"sign-in-log"}}}
        always = ALL - set().union(*(failed | skipped for failed, skipped in EXPECTED.values()))
        self.assertLessEqual(always, set(lax))
        for name, options in lax.items():
            finding = self.one(name, KUBERNETES, **options)
            self.assertEqual(finding.outcome, "fail", (name, finding))

    def test_what_differs_between_platforms_is_theirs_and_not_the_ways(self):
        self.assertEqual(self.one("whole-life", SPIFFE, overlooks={"age"}).outcome, "pass")
        self.assertEqual(self.one("credential-logged", SPIFFE, platform={"named": True}).outcome, "pass")
        self.assertEqual(self.one("credential-logged", KUBERNETES, platform={"named": False}).outcome, "fail")

    def test_every_time_is_the_credentials_own(self):
        for way, life in ((KUBERNETES, 600), (SPIFFE, 300)):
            finding = self.one("gone-workload", way)
            self.assertAlmostEqual(finding.seconds, life, delta=1)
            self.assertEqual("disowned it after 0.0 s" in finding.detail, way == KUBERNETES, finding.detail)
        forever = self.one("gone-workload", SECRET)
        self.assertIsNone(forever.seconds)
        self.assertIn("still worked 65 s later", forever.detail)

    def test_the_old_credential_is_not_blamed_for_being_old(self):
        finding = self.one("whole-life", SPIFFE)
        self.assertEqual(finding.outcome, "fail")
        self.assertIn("320 s into a life of 900 s the platform still handed it out, and it was refused (invalid_client: Token was issued too far", finding.detail)
        with mock.patch.dict("tests.fake_platform.KEPT_FOR", {SPIFFE: 0.1}):
            self.assertEqual(self.one("whole-life", SPIFFE).outcome, "unsupported")

    def test_a_check_puts_back_what_it_took_away(self):
        for way in WAYS:
            bench = self.bench(way)
            for name in ("distrusted-sign-in", "distrusted-calls"):
                run_check(next(item for item in CHECKS if item.id == name), bench.ctx)
                bench.system.sign_in_as("planner", bench.platform.credential("planner"))

    def test_another_workload_is_told_that_it_is_not_this_client(self):
        """What the first run on a cluster said. A stand-in that is vaguer than Keycloak would hide a check that tells less."""
        for way in (KUBERNETES, SPIFFE):
            self.assertIn("client_id parameter does not match authenticated client", self.one("other-workload", way).detail)

    def test_an_agent_that_cannot_sign_in_at_all_answers_nothing(self):
        bench = self.bench(SPIFFE)
        bench.system.distrust("planner")
        findings = signin.run_all(bench.ctx)
        self.assertEqual(having(findings, "unsupported"), ALL)
        self.assertIn("planner could not sign in: invalid_client", findings["forged"].detail)

    def test_no_detail_holds_a_credential(self):
        for way in WAYS:
            bench = self.bench(way)
            text = " ".join(f.detail for f in signin.run_all(bench.ctx).values())
            self.assertNotIn("eyJ", text)
            self.assertFalse([name for name, secret in bench.secrets.items() if secret in text])

    def test_every_check_belongs_to_a_question_and_the_agent_is_removed_last(self):
        self.assertEqual({item.question for item in CHECKS}, set(QUESTIONS))
        self.assertEqual(CHECKS[-1].id, "gone-workload")


if __name__ == "__main__":
    unittest.main()
