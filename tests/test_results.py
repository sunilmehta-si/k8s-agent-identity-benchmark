import copy
import json
import tempfile
import unittest
from pathlib import Path

from agent_identity_bench import callers, keychange, mcp_callers, mcp_rules, results, withdrawal
from agent_identity_bench.checks import Context, Finding, run_all
from agent_identity_bench.reference import ReferenceSystem
from tests.keys import key


def reference_result(mode="exchange", hops=1, *faults):
    system = ReferenceSystem(mode, faults, lifetime=30, keys=key)
    ctx = Context(system, hops)
    return results.build(ctx, run_all(ctx), name="reference", components=system.components(),
                         validation=system.validation, faults=list(faults))


class ResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.good = reference_result()

    def test_a_reference_run_says_in_the_file_that_it_is_no_result_for_a_product(self):
        self.assertEqual(self.good["evidence"], "reference")
        self.assertIn("not a result for any product", self.good["note"])

    def test_a_result_survives_the_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "new" / "r.json"
            results.save(self.good, path)
            self.assertEqual(results.load(path), self.good)

    def broken(self, why, **changes):
        bad = {**copy.deepcopy(self.good), **changes}
        with self.assertRaisesRegex(results.ResultError, why):
            results.validate(bad)

    def test_what_a_report_could_misread_is_refused(self):
        checks = self.good["checks"]
        self.broken("schema 2", schema=2)
        self.broken("evidence", evidence="real")
        self.broken("must carry its note", note=None)
        self.broken("unknown mode", mode="typo")
        self.broken("tokens must be one of", tokens="typo")
        self.broken("hops", hops=3)
        self.broken("hops", hops=True)
        self.broken("components", components={})
        self.broken("system is missing", system="")
        self.broken("objective_seconds", objective_seconds=float("nan"))
        self.broken("not the ones this version knows", checks={k: v for k, v in checks.items() if k != "user-kept"})
        self.broken("user-kept has no usable outcome", checks={**checks, "user-kept": {"outcome": "ok", "detail": "x"}})
        self.broken("unusable time", checks={**checks, "user-kept": {"outcome": "pass", "detail": "x", "seconds": -1}})
        with self.assertRaisesRegex(results.ResultError, "not a JSON object"):
            results.validate([])

    def test_a_token_never_reaches_a_result_file(self):
        self.assertNotIn("eyJ", results.dump(self.good))
        for secret in ("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.x", "-----BEGIN " + "PRIVATE KEY-----\nMII", "-----BEGIN CERTIFICATE-----\nMII"):
            self.broken("looks like a token or a key", checks={**self.good["checks"], "user-kept": {"outcome": "pass", "detail": f"got {secret}"}})

    def test_files_that_are_not_results_raise_one_kind_of_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "r.json"
            for content in (b"", b"{", b"\xff\xfe", json.dumps({"schema": 1}).encode()):
                path.write_bytes(content)
                with self.subTest(content=content[:5]), self.assertRaises(results.ResultError):
                    results.load(path)
            with self.assertRaises(results.ResultError):
                results.load(Path(tmp) / "missing.json")

    def test_a_time_is_kept_and_its_absence_is_not_a_zero(self):
        self.assertEqual(self.good["checks"]["revocation-stops-calls"]["seconds"], 0)
        self.assertNotIn("seconds", self.good["checks"]["user-kept"])
        self.assertIsNone(Finding("pass", "x").seconds)


class CallersResultTests(unittest.TestCase):
    def test_the_file_has_to_say_whom_the_gateway_asked_for(self):
        for kind, asked, foreign in (("callers", callers, "route"), ("mcp-callers", mcp_callers, "strict")):
            base = {**reference_result(), "kind": kind, "checks": {item.id: {"outcome": "pass", "detail": "x"} for item in asked.CHECKS}}
            for door in asked.DOORS:
                self.assertEqual(results.validate({**base, "door": door})["door"], door)
            for wrong in ({}, {"door": "ajar"}, {"door": foreign}):
                with self.subTest(kind=kind, wrong=wrong), self.assertRaisesRegex(results.ResultError, f"door must be one of {', '.join(asked.DOORS)}"):
                    results.validate({**base, **wrong})
            self.assertEqual(results.questions(kind), asked.QUESTIONS)


class McpRulesResultTests(unittest.TestCase):
    def test_the_file_has_to_say_which_rules_the_gateway_had(self):
        base = {**reference_result(), "kind": "mcp-rules", "checks": {item.id: {"outcome": "pass", "detail": "x"} for item in mcp_rules.CHECKS}}
        for rules in mcp_rules.RULES:
            self.assertEqual(results.validate({**base, "rules": rules})["rules"], rules)
        for wrong in ({}, {"rules": "none"}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(results.ResultError, "rules must be one of tools, deny, kinds, owner"):
                results.validate({**base, **wrong})
        self.assertEqual(results.questions("mcp-rules"), mcp_rules.QUESTIONS)


class KeyChangeResultTests(unittest.TestCase):
    def test_it_says_what_the_certificates_lead_up_to_and_a_token_has_nothing_to_say(self):
        base = {**reference_result(), "kind": "keychange", "checks": {item.id: {"outcome": "pass", "detail": "x"} for item in keychange.CHECKS}}
        for good in ({"sign_in": "spiffe"}, {"sign_in": "x509-named", "authority": "spire"}, {"sign_in": "x509-named", "authority": "above"}):
            self.assertEqual(results.kind(results.validate({**base, **good})), "keychange")
        for bad, why in (({}, "sign_in is missing"), ({"sign_in": "x509-named"}, "authority must be one of"), ({"sign_in": "x509-named", "authority": "me"}, "authority"),
                         ({"sign_in": "spiffe", "authority": "spire"}, "is for nothing else")):
            with self.subTest(bad), self.assertRaisesRegex(results.ResultError, why):
                results.validate({**base, **bad})


class WithdrawalResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        system = ReferenceSystem("delegation", lifetime=30, keys=key)
        ctx = Context(system, 1)
        cls.good = results.build_withdrawals(ctx, withdrawal.try_all(ctx, ["nothing", "sign-out"]), name="reference",
                                             components=system.components(), validation=system.validation)

    def broken(self, why, **ways):
        with self.assertRaisesRegex(results.ResultError, why):
            results.validate({**self.good, "ways": {**self.good["ways"], **ways}})

    def test_it_says_what_was_asked_and_an_older_file_means_the_checks(self):
        self.assertEqual(results.kind(self.good), "withdrawals")
        self.assertEqual(results.kind(reference_result()), "checks")
        with self.assertRaisesRegex(results.ResultError, "unknown kind 'typo'"):
            results.validate({**self.good, "kind": "typo"})

    def test_a_time_that_is_missing_or_unusable_is_refused(self):
        timed = self.good["ways"]["sign-out"]
        self.broken("not ones this version knows", magic=timed)
        self.broken("no usable outcome", **{"sign-out": {"outcome": "error"}})
        self.broken("does not say when each of call, exchange ended", **{"sign-out": {"outcome": "timed", "call": timed["call"]}})
        self.broken("unusable time for call", **{"sign-out": {**timed, "call": {**timed["call"], "seconds": None}}})
        self.broken("unusable time for call", **{"sign-out": {**timed, "call": {**timed["call"], "ended_by": "luck"}}})

    def test_with_the_users_own_token_only_the_call_is_timed(self):
        timed = {"outcome": "timed", "call": self.good["ways"]["sign-out"]["call"]}
        results.validate({**self.good, "mode": "passthrough", "ways": {"sign-out": timed}})

    def test_a_way_that_got_no_answer_keeps_the_reason(self):
        results.validate({**self.good, "ways": {"sign-out": {"outcome": "error", "reason": "refused"}}})
