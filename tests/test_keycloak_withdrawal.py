import unittest
from unittest import mock

from agent_identity_bench import keycloak_withdrawal, withdrawal
from agent_identity_bench.checks import Context
from agent_identity_bench.jose import claims_unverified
from agent_identity_bench.system import SystemFailure
from tests.test_keycloak import Bench
from tests.test_withdrawal import endings


class WithdrawalTests(unittest.TestCase):
    """Each way against the stand-in, which does what docs/facts.md says Keycloak's source does."""

    def tried(self, way, mode="delegation", **options):
        self.bench = Bench(self, mode, own_session=True, **options)
        found = withdrawal.try_all(Context(self.bench.system, 1), ["nothing", way])
        self.assertEqual({name: end["outcome"] for name, end in found.items()}, {"nothing": "timed", way: "timed"}, found)
        self.assertEqual(set(endings(found["nothing"]).values()), {"expiry"})
        return endings(found[way])

    def test_signing_out_leaves_a_delegated_token_working(self):
        self.assertEqual(self.tried("sign-out"), {"exchange": "withdrawal", "call": "expiry"})

    def test_signing_out_ends_a_plainly_exchanged_one(self):
        self.assertEqual(self.tried("sign-out", "exchange"), {"exchange": "withdrawal", "call": "withdrawal"})

    def test_signing_out_everywhere_ends_both(self):
        for mode in ("delegation", "exchange"):
            with self.subTest(mode=mode):
                self.assertEqual(self.tried("sign-out-everywhere", mode), {"exchange": "withdrawal", "call": "withdrawal"})

    def test_taking_back_the_consent_signs_out_of_the_portal_and_no_more(self):
        self.assertEqual(self.tried("consent"), {"exchange": "withdrawal", "call": "expiry"})

    def test_revoking_the_token_of_the_sign_in_stops_new_ones_only(self):
        for mode in ("delegation", "exchange"):
            with self.subTest(mode=mode):
                self.assertEqual(self.tried("login-token", mode), {"exchange": "withdrawal", "call": "expiry"})

    def test_an_agent_can_give_up_its_own_token_and_ask_for_another(self):
        self.assertEqual(self.tried("tool-token"), {"exchange": "expiry", "call": "withdrawal"})

    def test_taking_away_the_permission_stops_nothing_that_has_begun_and_it_is_given_back(self):
        self.assertEqual(self.tried("permission"), {"exchange": "expiry", "call": "expiry"})
        self.assertTrue(self.bench.fake.permission)

    def test_while_the_permission_is_gone_nobody_new_can_be_acted_for(self):
        bench = Bench(self)
        withdrawn = bench.system.withdraw("permission", Context(bench.system, 1).walk())
        self.assertNotIn("may_act", claims_unverified(bench.system.login("bob", "planner", ["records.read"], True)))
        withdrawn.undo()
        self.assertIn("may_act", claims_unverified(bench.system.login("bob", "planner", ["records.read"], True)))

    def test_a_permission_that_is_not_there_is_no_withdrawal(self):
        bench = Bench(self)
        bench.fake.permission = False
        with self.assertRaises(SystemFailure):
            bench.system.admin.forbid_delegation()

    def test_disabling_the_user_ends_both_and_the_user_is_enabled_again(self):
        self.assertEqual(self.tried("disable-user"), {"exchange": "withdrawal", "call": "withdrawal"})
        self.assertEqual(self.bench.fake.issuer.disabled, set())

    def test_disabling_the_agent_ends_both_and_is_a_refusal_only_while_it_lasts(self):
        self.assertEqual(self.tried("disable-agent"), {"exchange": "withdrawal", "call": "withdrawal"})
        self.assertEqual((self.bench.system.disabled, self.bench.fake.issuer.disabled), (set(), set()))
        self.bench.system._secret = {**self.bench.secrets, "planner": "wrong"}
        with self.assertRaisesRegex(SystemFailure, "unauthorized_client"):
            self.bench.system.own_token("planner")

    def test_a_token_that_keycloak_did_not_take_is_not_taken_for_revoked(self):
        bench = Bench(self)
        journey = Context(bench.system, 1).walk()
        bench.system.revoke_token(journey.login)
        with self.assertRaisesRegex(SystemFailure, "answered 200 to portal: .*Invalid token"):
            bench.system.revoke_token(journey.login)

    def test_signing_out_everywhere_misses_a_token_of_the_same_second(self):
        self.assertEqual(self.tried("everywhere-same-second"), {"exchange": "withdrawal", "call": "expiry"})

    def test_every_way_can_be_tried_on_every_mode(self):
        for mode in ("passthrough", "exchange", "delegation"):
            with self.subTest(mode=mode):
                found = withdrawal.try_all(Context(Bench(self, mode, own_session=True).system, 1))
                self.assertEqual({way: end["outcome"] for way, end in found.items()}, dict.fromkeys(withdrawal.WAYS, "timed"), found)

    def test_a_same_second_that_is_never_hit_is_no_answer(self):
        bench = Bench(self)
        with mock.patch.object(bench.system.admin, "get", return_value={"notBefore": 0}), self.assertRaisesRegex(SystemFailure, "in 20 tries"):
            bench.system.withdraw("everywhere-same-second", Context(bench.system, 1).walk())

    def test_a_withdrawal_waits_for_the_next_second(self):
        bench = Bench(self)
        journey = Context(bench.system, 1).walk()
        bench.system.withdraw("sign-out", journey)
        self.assertGreater(int(bench.fake.clock.now()), claims_unverified(journey.final)["iat"])


class WayTests(unittest.TestCase):
    def test_every_way_there_is_can_be_tried_on_keycloak(self):
        self.assertEqual(list(keycloak_withdrawal._WAYS), list(withdrawal.WAYS))
