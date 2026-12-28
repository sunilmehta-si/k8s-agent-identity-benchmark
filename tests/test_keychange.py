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


if __name__ == "__main__":
    unittest.main()
