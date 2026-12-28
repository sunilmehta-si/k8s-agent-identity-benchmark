import contextlib
import io
import itertools
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from agent_identity_bench import __version__, cli, results
from agent_identity_bench.certificate import private_key, public_key
from agent_identity_bench.checks import CHECKS
from agent_identity_bench.jose import sign_jwt
from agent_identity_bench.reference import FAULTS, PrivateKey
from tests.certificates import ROOT, ROOT_NAME, authority, issue, name
from tests.keys import key
from tests.test_report import withdrawals


def aib(*argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    # Four fresh RSA keys per run would be most of the time these tests take.
    ready = itertools.cycle([key(f"cli-{n}") for n in range(4)])
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), mock.patch("sys.stdin", io.StringIO(stdin)), \
            mock.patch.object(PrivateKey, "generate", lambda: next(ready)):
        try:
            code = cli.main([str(a) for a in argv])
        except SystemExit as exit_:
            code = exit_.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)

    def test_run_writes_a_labelled_result_and_report_reads_it(self):
        path = self.tmp / "r.json"
        code, out, _ = aib("run", "--hops", 1, "-o", path)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith(results.REFERENCE_NOTE))
        self.assertEqual({f["outcome"] for f in results.load(path)["checks"].values()}, {"pass"})
        code, out, _ = aib("report", path)
        self.assertEqual((code, out.splitlines()[0]), (0, "# Reference run"))
        self.assertEqual(aib("report", path, "-o", self.tmp / "deep" / "r.md")[0], 0)
        self.assertEqual((self.tmp / "deep" / "r.md").read_text(encoding="utf-8"), out)

    def test_two_directories_of_results_are_compared(self):
        for side, fault in (("before", ("--fault", "widen-scope")), ("after", ())):
            (self.tmp / side).mkdir()
            aib("run", "--hops", 1, *fault, "-o", self.tmp / side / "r.json")
        code, out, err = aib("compare", self.tmp / "before", self.tmp / "after")
        self.assertEqual((code, err), (0, ""))
        self.assertIn(", 1 agent, introspection | ", out)
        code, _, err = aib("compare", self.tmp / "before", self.tmp / "nowhere")
        self.assertEqual((code, err.count("\n")), (2, 1))

    def test_a_comparison_goes_kind_by_kind_and_names_what_it_leaves_out(self):
        aib("run", "--hops", 1, "-o", self.tmp / "r.json")
        results.save(withdrawals(), self.tmp / "withdrawals.json")
        same = "1 configuration on both sides, 0 checks changed.\n"
        self.assertEqual(aib("compare", self.tmp, self.tmp), (0, same, "not compared: withdrawals\n"))
        gateway = "results/agentgateway-1.8.1/gateway-off-introspection-r1.json"
        (self.tmp / "gateway.json").write_text((Path(__file__).resolve().parents[1] / gateway).read_text())
        self.assertEqual(aib("compare", self.tmp, self.tmp)[:2], (0, f"## checks\n\n{same}\n## gateway\n\n{same}"))
        (self.tmp / "only").mkdir()
        results.save(withdrawals(), self.tmp / "only/withdrawals.json")
        self.assertEqual(aib("compare", self.tmp, self.tmp / "only")[0], 2)

    def test_a_dash_prints_the_result_and_nothing_else(self):
        _, out, _ = aib("run", "--hops", 1, "-o", "-")
        self.assertEqual(results.validate(json.loads(out))["hops"], 1)

    def test_a_fault_shows_up_in_the_output_and_in_the_file(self):
        path = self.tmp / "r.json"
        _, out, _ = aib("run", "--hops", 1, "--fault", "drop-actor", "-o", path)
        self.assertIn("  fail        caller-named: the current actor is not given; planner called", out)
        self.assertEqual(json.loads(path.read_text())["faults"], ["drop-actor"])

    def test_bad_arguments_are_refused_before_anything_runs(self):
        for argv in (["run", "--fault", "typo"], ["run", "--mode", "typo"], ["run", "--hops", "3"], ["run", "--lifetime", "0"],
                     ["run", "--every", "nan"], ["run", "--objective", "inf"], [], ["report"]):
            with self.subTest(argv=argv):
                code, out, _ = aib(*argv)
                self.assertEqual((code, out), (2, ""))

    def test_a_file_that_is_not_a_result_is_one_line_on_stderr(self):
        bad = self.tmp / "bad.json"
        bad.write_text("{}")
        for path in (bad, self.tmp / "missing.json"):
            code, _, err = aib("report", path)
            self.assertEqual((code, err.count("\n")), (2, 1), err)

    def test_the_lists_name_every_check_and_every_fault(self):
        _, checks, _ = aib("checks")
        _, faults, _ = aib("faults")
        for item in CHECKS:
            self.assertIn(f"{item.id} ", checks)
        for kind, asked in results.ASKED.items():
            named = [line.split()[0] for line in aib("checks", "--of", kind)[1].splitlines() if line.startswith("  ")]
            self.assertEqual(sorted(named), sorted(item.id for item in asked))
        self.assertEqual([line.split()[0] for line in faults.splitlines()], list(FAULTS))
        self.assertEqual(aib("--version")[1].strip(), f"aib {__version__}")

    def test_inspect_shows_whose_a_certificate_is_and_not_its_key(self):
        made = issue(name(("O", "SPIRE")), public_key(key("leaf")), ROOT, key("root"), 1000, 1310, uris=["spiffe://aib.local/x"])
        code, out, _ = aib("inspect", stdin=made + private_key(key("leaf")))
        shown = json.loads(out.partition("\n\n")[0])
        self.assertEqual((code, shown["subject"], shown["issuer"], shown["uris"]), (0, "O=SPIRE", ROOT_NAME, ["spiffe://aib.local/x"]))
        self.assertEqual((shown["not_before"], shown["not_after"]), ("1970-01-01T00:16:40+00:00", "1970-01-01T00:21:50+00:00"))
        self.assertNotIn("BEGIN", out)
        self.assertIn("the subject has no common name", out)
        named = issue(name(("O", "SPIRE"), ("CN", "planner.aib.svc")), public_key(key("leaf")), ROOT, key("root"), 1000, 1310, uris=["spiffe://aib.local/x"])
        self.assertNotIn("no common name", aib("inspect", stdin=named)[1])
        self.assertEqual(aib("inspect", stdin="-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n")[0], 2)

    def test_inspect_says_whether_the_authority_will_have_another_name(self):
        leaf = issue(name(("O", "SPIRE"), ("CN", "planner.aib.svc")), public_key(key("leaf")), ROOT, key("root"), 1000, 1310)
        said = "with its next key it has another name"
        code, out, _ = aib("inspect", stdin=leaf)
        self.assertEqual((code, json.loads(out.partition("\n\n")[0])["authority"], said in out), (0, ROOT_NAME, True))
        between = authority(ROOT, "root", 1000, 9000, above=(name(("O", "aib"), ("CN", "workloads")), "leaf"))
        _, out, _ = aib("inspect", stdin=leaf + between)
        self.assertEqual((json.loads(out.partition("\n\n")[0])["authority"], said in out), ("CN=workloads,O=aib", False))

    def test_inspect_shows_the_chain_and_not_the_signature(self):
        token = sign_jwt({"sub": "alice", "act": {"sub": "researcher", "act": {"sub": "planner"}}}, key("issuer"))
        code, out, _ = aib("inspect", stdin=token + "\n")
        self.assertEqual(code, 0)
        self.assertIn("not verified; it says: alice via planner, researcher", out)
        self.assertNotIn(token.split(".")[2], out)
        svid = sign_jwt({"sub": "spiffe://aib.test/ns/aib/sa/planner", "aud": "records"}, key("issuer"))
        self.assertIn("no act claim", aib("inspect", stdin=svid)[1])
        code, _, err = aib("inspect", stdin="not a token")
        self.assertEqual((code, err), (2, "aib: not a signed JWT: expected three dot-separated parts\n"))


if __name__ == "__main__":
    unittest.main()
