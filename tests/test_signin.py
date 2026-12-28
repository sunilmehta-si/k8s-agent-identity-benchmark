import unittest
from unittest import mock

from agent_identity_bench import signin
from agent_identity_bench.checks import run_check
from agent_identity_bench.credentials import CERTIFICATES, KUBERNETES, NAMED, SECRET, SPIFFE, X509
from agent_identity_bench.signin import CHECKS, QUESTIONS, Workloads
from tests.test_checks import having
from tests.test_keycloak import Bench

ALL = {item.id for item in CHECKS}
# What docs/facts.md expects of Keycloak, and the stand-in therefore does.
SHORT = {"copied-credential", "gone-workload", "distrusted-calls"}
UNNAMED = {"workload-logged", "credential-logged"}  # Keycloak's event has room for a token's subject and number alone
EXPECTED = {
    SECRET: (SHORT | UNNAMED | {"seen-credential", "expires-by-itself", "refusal-logged"}, {"other-audience", "whole-life"}),
    KUBERNETES: (SHORT | {"seen-credential"}, set()),
    SPIFFE: (SHORT | {"seen-credential", "whole-life", "credential-logged"}, set()),
    X509: (SHORT | UNNAMED | {"other-workload"}, {"other-audience", "refusal-logged"}),
    NAMED: (SHORT | UNNAMED | {"refusal-logged"}, {"other-audience"}),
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
                self.assertEqual((having(findings, "fail"), having(findings, "skipped") | having(findings, "unsupported")), (failed, skipped), findings)
                self.assertEqual(having(findings, "pass"), ALL - failed - skipped)

    def test_the_checks_that_always_fail_there_can_pass(self):
        strict = {**dict.fromkeys(("copied-credential", "seen-credential"), {"also": {"once"}, "platform": {"once": True}}), "gone-workload": {"also": {"ask-the-platform"}},
                  "distrusted-calls": {"also": {"end-tokens-with-trust"}}}
        self.assertEqual(set(strict), SHORT | {"seen-credential"})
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
        for way, life in ((KUBERNETES, 600), (SPIFFE, 300), (NAMED, 300)):
            finding = self.one("gone-workload", way)
            self.assertAlmostEqual(finding.seconds, life, delta=1)
            self.assertEqual("disowned it after 0.0 s" in finding.detail, way == KUBERNETES, finding.detail)
        forever = self.one("gone-workload", SECRET)
        self.assertIsNone(forever.seconds)
        self.assertIn("still worked 65 s later", forever.detail)

    def test_a_certificate_is_worth_nothing_without_its_key_and_everything_with_it(self):
        for way in CERTIFICATES:
            seen, copied, forgery = (self.one(name, way) for name in ("seen-credential", "copied-credential", "forged"))
            self.assertEqual((seen.outcome, copied.outcome, forgery.outcome), ("pass", "fail", "pass"))
            self.assertRegex(seen.detail, r"by somebody without its key: refused \(tls: decrypt error\)")
            self.assertRegex(forgery.detail, r"signed with another key: refused \(tls: [a-z ]+\)")
            self.assertIn("the certificate and key of planner's pod, used once more from another pod with 300 s left: accepted", copied.detail)

    def test_without_a_dns_name_any_workload_is_the_agent(self):
        finding = self.one("other-workload", X509)
        self.assertEqual((finding.outcome, finding.detail), ("fail", "outsider signed in as planner with its own credential: accepted"))
        self.assertIn("outsider was let in as planner, so there was no refusal to log", self.one("refusal-logged", X509).detail)

    def test_the_old_credential_is_not_blamed_for_being_old(self):
        finding = self.one("whole-life", SPIFFE)
        self.assertEqual(finding.outcome, "fail")
        self.assertIn("320 s into a life of 900 s the platform still handed it out, and it was refused (invalid_client: Token was issued too far", finding.detail)
        with mock.patch.dict("tests.fake_platform.KEPT_FOR", {SPIFFE: 0.1}):
            self.assertEqual(self.one("whole-life", SPIFFE).outcome, "unsupported")

    def test_a_check_puts_back_what_it_took_away(self):
        for way in EXPECTED:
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
        for way in EXPECTED:
            bench = self.bench(way)
            text = " ".join(f.detail for f in signin.run_all(bench.ctx).values())
            self.assertNotIn("eyJ", text)
            self.assertNotIn("BEGIN", text)
            self.assertFalse([name for name, secret in bench.secrets.items() if secret in text])

    def test_every_check_belongs_to_a_question_and_the_agent_is_removed_last(self):
        self.assertEqual({item.question for item in CHECKS}, set(QUESTIONS))
        self.assertEqual(CHECKS[-1].id, "gone-workload")


if __name__ == "__main__":
    unittest.main()
