import tempfile
import unittest
from pathlib import Path

from agent_identity_bench import report, results
from tests.test_cli import aib

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples" / "reference"
IN_THE_REPORT = ("passthrough-2", "exchange-2", "delegation-2")


class ExampleTests(unittest.TestCase):
    def test_every_example_is_what_the_reference_produces_today(self):
        paths = sorted(EXAMPLES.glob("*.json"))
        self.assertEqual(len(paths), 6)
        for path in paths:
            mode, hops = path.stem.split("-")
            with self.subTest(example=path.stem), tempfile.TemporaryDirectory() as tmp:
                again = Path(tmp) / "again.json"
                self.assertEqual(aib("run", "--mode", mode, "--hops", hops, "-o", again)[0], 0)
                self.assertEqual(again.read_text(encoding="utf-8"), path.read_text(encoding="utf-8"))

    def test_the_example_report_is_generated_from_the_examples(self):
        runs = [results.load(EXAMPLES / f"{name}.json") for name in IN_THE_REPORT]
        self.assertEqual((EXAMPLES / "README.md").read_text(encoding="utf-8"), report.markdown(runs))

    def test_nothing_under_results_is_a_reference_run(self):
        for path in (ROOT / "results").rglob("*.json"):
            with self.subTest(path=path.name):
                result = results.load(path)
                self.assertEqual(result["evidence"], "measured")
                self.assertTrue(result["run_url"], "a committed result links the CI run it came from")
