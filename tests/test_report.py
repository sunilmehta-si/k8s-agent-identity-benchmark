import copy
import unittest

from agent_identity_bench import report
from agent_identity_bench.results import REFERENCE_NOTE, ResultError
from tests.test_results import reference_result


def measured(base, **changes):
    """A made-up measured result: the numbers are invented here to test the report and appear nowhere else."""
    out = {**copy.deepcopy(base), "evidence": "measured", "system": "example", "components": {"example": "1.0"}, **changes}
    del out["note"], out["faults"]
    return out


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.one = reference_result("exchange", 1)
        cls.other = reference_result("passthrough", 1)

    def test_a_reference_report_says_so_before_anything_else(self):
        text = report.markdown([self.one])
        self.assertTrue(text.startswith(f"# Reference run\n\n> **{REFERENCE_NOTE}**\n"))

    def test_a_measured_report_does_not_carry_the_reference_note(self):
        text = report.markdown([measured(self.one)])
        self.assertNotIn("eference", text)
        self.assertIn("- example, exchange, 1 agent: example: 1.0", text)

    def test_reference_and_measured_runs_are_never_in_one_table(self):
        with self.assertRaisesRegex(ResultError, "not comparable: evidence is measured and reference"):
            report.markdown([self.one, measured(self.one)])

    def test_runs_that_differ_in_what_they_measured_are_refused(self):
        for key in ("token_lifetime_seconds", "objective_seconds", "resolution_seconds"):
            with self.subTest(key=key), self.assertRaisesRegex(ResultError, key):
                report.markdown([self.one, {**self.one, key: 7}])
        with self.assertRaisesRegex(ResultError, "different releases"):
            report.markdown([measured(self.one), measured(self.one, components={"example": "1.1"})])
        with self.assertRaisesRegex(ResultError, "no results"):
            report.markdown([])

    def test_each_configuration_is_a_column_and_each_check_a_row(self):
        text = report.markdown([self.one, self.other])
        self.assertIn("| Check | reference, exchange, 1 agent | reference, passthrough, 1 agent |", text)
        self.assertIn("| A stolen tool token does not work for another workload | pass | **fail** |", text)
        self.assertEqual(text.count("\n| ") - text.count("| Check |"), 18)

    def test_bearer_and_bound_tokens_are_two_configurations(self):
        text = report.markdown([self.one, {**self.one, "tokens": "bearer"}])
        self.assertIn("| Check | reference, exchange, 1 agent | reference, exchange, 1 agent, bearer tokens |", text)

    def test_the_reason_a_check_did_not_pass_is_given(self):
        self.assertIn("- `chain-complete` fail: the token says alice; it was alice via planner", report.markdown([self.other]))

    def test_repeats_that_disagree_are_counted(self):
        self.assertEqual(report.cell([{"outcome": "pass"}] * 3), "pass")
        self.assertEqual(report.cell([{"outcome": "pass"}, {"outcome": "fail"}, {"outcome": "pass"}]), "**2 pass, 1 fail**")

    def test_times_are_a_median_and_a_range_and_missing_ones_are_counted(self):
        def timed(*seconds):
            return report.cell([{"outcome": "fail"} | ({} if s is None else {"seconds": s}) for s in seconds])
        self.assertEqual(timed(10, 30, 12), "**fail (12 s, 10–30)**")
        self.assertEqual(timed(4, 4), "**fail (4 s)**")
        self.assertEqual(timed(4, None), "**fail (4 s in 1 of 2 runs)**")

    def test_text_from_a_server_cannot_become_markup(self):
        bad = copy.deepcopy(self.other)
        bad["checks"]["caller-named"]["detail"] = "a | b\n## [x](http://y) <img>"
        text = report.markdown([bad])
        self.assertIn(r"a \| b ## \[x\](http://y) \<img\>", text)
