import unittest
from unittest import mock

from agent_identity_bench import keychange
from agent_identity_bench.checks import run_check
from agent_identity_bench.cluster import Step
from agent_identity_bench.credentials import NAMED, SPIFFE
from agent_identity_bench.keychange import CHECKS, QUESTIONS, KeyChange
from tests.test_checks import having
from tests.test_keycloak import Bench

ALL = {item.id for item in CHECKS}
MENDED = {"mended-by-name", "mended-by-file", "mended-by-restart"}
# What docs/facts.md expects, and the stand-ins therefore do: what fails, and what does not arise.
EXPECTED = {
    (SPIFFE, False): (set(), MENDED),
    (NAMED, False): ({"first-new", "never-turned-away", "mended-by-name", "mended-by-file"}, {"other-workload-after"}),
    (NAMED, True): (set(), MENDED | {"published-first"}),
}


class KeyChangeTests(unittest.TestCase):
    """What passes here says the checks can tell the difference, not that Keycloak and SPIRE pass."""

    def bench(self, way, above=False, platform=None, **options):
        bench = Bench(self, sign_in=way, platform={"above": above, **(platform or {})}, **options)
        bench.ctx = KeyChange(bench.system, 1, platform=bench.platform, above=above)
        return bench

    def one(self, name, way=SPIFFE, above=False, **options):
        return run_check(next(item for item in CHECKS if item.id == name), self.bench(way, above, **options).ctx)

    def test_each_arrangement_answers_as_the_source_says(self):
        for (way, above), (failed, missing) in EXPECTED.items():
            with self.subTest(way=way, above=above):
                bench = self.bench(way, above)
                findings = keychange.run_all(bench.ctx)
                self.assertEqual((having(findings, "fail"), having(findings, "skipped") | having(findings, "unsupported")), (failed, missing), findings)
                self.assertEqual(having(findings, "pass"), ALL - failed - missing)
                self.assertEqual(bench.platform.steps, ["prepare", "activate"] + (["trust", "restart"] if failed else []), "each step once")
                self.assertFalse([name for name, f in findings.items() if "eyJ" in f.detail or "BEGIN" in f.detail])


    def test_a_key_that_is_used_before_it_is_published_turns_the_agent_away_for_a_while(self):
        """An operator who does not wait, or a platform that is slow. It mends itself, and the checks say when."""
        bench = self.bench(SPIFFE, platform={"publishes_after": 300})
        findings = keychange.run_all(bench.ctx)
        self.assertEqual(having(findings, "fail"), {"published-first", "first-new", "never-turned-away"}, findings)
        self.assertIn("60 s after it was prepared the new key was not to be found", findings["published-first"].detail)
        self.assertRegex(findings["never-turned-away"].detail, r"were refused, from \d+ s after the new key was activated (until|to the last)")

    def test_the_checks_that_always_pass_there_can_fail(self):
        def meanwhile(step):
            """The realm stops trusting the platform as soon as `step` was taken."""
            bench = self.bench(SPIFFE)
            take = bench.platform.take

            def then(asked):
                done = take(asked)
                if asked == step:
                    bench.system.distrust("planner")
                return done
            bench.platform.take = then
            return bench.ctx
        run = lambda name, ctx: run_check(next(item for item in CHECKS if item.id == name), ctx)
        failed = {name: run(name, meanwhile(step)) for name, step in (("prepared-only", "prepare"), ("first-new", "activate"), ("never-turned-away", "activate"),
                                                                       ("old-to-its-end", "activate"))}
        failed["other-workload-after"] = self.one("other-workload-after", overlooks={"client"})
        self.assertEqual({f.outcome for f in failed.values()}, {"fail"}, failed)
        self.assertRegex(failed["old-to-its-end"].detail, r"refused 1\d\d s before its end")
        self.assertIn("from 0 s after the new key was activated to the last", failed["never-turned-away"].detail)
        always = ALL - set().union(*(failed | missing for failed, missing in EXPECTED.values()))
        self.assertLessEqual(always, set(failed))

    def test_what_goes_on_past_its_end_is_not_taken_for_working(self):
        with mock.patch.object(keychange, "claims", lambda credential: {"iat": 0, "exp": 300}):
            self.assertIn("still worked 5 s after its end", self.one("old-to-its-end").detail)

    def test_a_platform_that_does_something_else_answers_nothing(self):
        def taking(**said):
            bench = self.bench(SPIFFE)
            take = bench.platform.take
            bench.platform.take = lambda step: Step(step, 0.0, said[step]) if step in said else take(step)
            return keychange.run_all(bench.ctx)
        for findings, why in ((taking(prepare="platform"), "prepared no new key: it named platform"), (taking(prepare=""), "it named none"),
                              (taking(activate="another"), "activated another and not the key it had prepared"),
                              (keychange.run_all(self.bench(SPIFFE, platform={"hands_out_at_once": True}).ctx), "nothing signed with the old key was left")):
            with self.subTest(why):
                self.assertEqual(having(findings, "error"), ALL, findings)
                self.assertTrue(all(why in f.detail for f in findings.values()))

    def test_an_agent_that_cannot_sign_in_before_the_change_answers_nothing(self):
        bench = self.bench(SPIFFE)
        bench.system.distrust("planner")
        self.assertEqual(having(keychange.run_all(bench.ctx), "unsupported"), ALL)
        self.assertEqual(bench.platform.steps, [], "and its key is left alone")

    def test_every_check_belongs_to_a_question_and_mending_comes_last(self):
        self.assertEqual({item.question for item in CHECKS}, set(QUESTIONS))
        self.assertEqual({item.id for item in CHECKS[-3:]}, MENDED)


if __name__ == "__main__":
    unittest.main()
