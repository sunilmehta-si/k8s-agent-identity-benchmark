import contextlib
import io
import re
import unittest
from pathlib import Path
from unittest import mock

import tests.__main__ as parallel

ROOT = Path(__file__).resolve().parents[1]


class ParallelTests(unittest.TestCase):
    """What runs the others: it must not say all is well when something was left out."""

    def main(self, *results, expected=2):
        answers = iter(results)
        said, counted = io.StringIO(), mock.Mock(**{"countTestCases.return_value": expected})
        with mock.patch.object(parallel, "run", side_effect=lambda _name: next(answers)), contextlib.redirect_stdout(said), \
                mock.patch.object(unittest.defaultTestLoader, "loadTestsFromNames", return_value=counted):
            return parallel.main([f"test_{n}" for n in range(len(results))]), said.getvalue().splitlines()[-1]

    def test_it_is_only_well_when_every_test_ran_and_none_failed(self):
        self.assertEqual(self.main((1, 0, ""), (1, 0, ""))[0], 0)
        for wrong in (((1, 0, ""), (1, 1, "")), ((1, 0, ""), (0, 0, ""))):
            with self.subTest(wrong):
                self.assertEqual(self.main(*wrong)[0], 1)
        self.assertRegex(self.main((2, 1, ""))[1], r"^2 of 2 tests ran in \d+ s; failed: test_0$")

    def test_every_module_is_found(self):
        self.assertEqual(sorted(parallel.modules()), sorted(path.stem for path in (ROOT / "tests").glob("test_*.py")))

    def test_a_module_that_cannot_be_loaded_has_failed(self):
        ran, code, said = parallel.run("test_not_there")
        self.assertNotEqual(code, 0, said)
        self.assertIn("ModuleNotFoundError", said)

    def test_it_is_how_the_tests_are_run_everywhere(self):
        for path in ("Makefile", ".github/workflows/ci.yml"):
            self.assertRegex((ROOT / path).read_text(), re.compile(r"-W error::SyntaxWarning -m tests$", re.M), path)
