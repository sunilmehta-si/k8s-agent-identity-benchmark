import unittest

from agent_identity_bench.chain import actors
from agent_identity_bench.jose import claims_unverified
from agent_identity_bench.reference import FAULTS, ReferenceSystem
from agent_identity_bench.system import MODES, Refused
from tests.keys import key

READ, WRITE = "records.read", "records.write"


def system(mode="delegation", *faults, **options):
    return ReferenceSystem(mode, faults, keys=key, **options)


class ReferenceTests(unittest.TestCase):
    def two_hops(self, s):
        login = s.login("alice", "planner", [READ, WRITE], True)
        handed = s.exchange("planner", login, s.own_token("planner"), "researcher", [READ])
        return login, handed, s.exchange("researcher", handed, s.own_token("researcher"), "records", [READ])

    def test_without_sender_constraint_the_tokens_are_bearer_tokens_the_tool_still_accepts(self):
        for constrained in (True, False):
            s = system(sender_constrained=constrained)
            login = s.login("alice", "planner", [READ], True)
            token = s.exchange("planner", login, s.own_token("planner"), "records", [READ])
            self.assertEqual("cnf" in claims_unverified(token), constrained)
            self.assertTrue(s.send(s.prepare("planner", "records", "read", token)).accepted)

    def test_two_hops_name_the_user_and_both_agents_newest_first(self):
        s = system()
        _, handed, final = self.two_hops(s)
        self.assertEqual((claims_unverified(handed)["sub"], actors(claims_unverified(handed))), ("alice", ["planner"]))
        claims = claims_unverified(final)
        self.assertEqual((claims["sub"], actors(claims), claims["aud"], claims["scope"]),
                         ("alice", ["researcher", "planner"], "records", READ))
        self.assertTrue(s.send(s.prepare("researcher", "records", "read", final)).accepted)

    def refused(self, code, why, call, *args):
        with self.assertRaises(Refused) as caught:
            call(*args)
        self.assertEqual(caught.exception.code, code)
        self.assertRegex(caught.exception.reason, why)

    def test_what_the_issuer_refuses_and_why(self):
        s = system()
        login, handed, _ = self.two_hops(s)
        planner, researcher, outsider = (s.own_token(a) for a in ("planner", "researcher", "outsider"))
        self.refused("access_denied", "not handed to outsider", s.exchange, "outsider", handed, outsider, "records", [READ])
        self.refused("access_denied", "belongs to planner", s.exchange, "researcher", handed, planner, "records", [READ])
        self.refused("invalid_scope", "records.write", s.exchange, "researcher", handed, researcher, "records", [WRITE])
        self.refused("invalid_scope", "billing.read", s.exchange, "researcher", handed, researcher, "billing", ["billing.read"])
        self.refused("invalid_target", "not for billing", s.exchange, "researcher", handed, researcher, "billing", [READ])
        self.refused("invalid_request", "needs an actor token", s.exchange, "planner", login, None, "records", [READ])
        self.refused("invalid_request", "subject_token: not a signed JWT", s.exchange, "planner", "x", planner, "records", [READ])
        s.clock.sleep(300)
        self.refused("invalid_request", "expired", s.exchange, "planner", login, planner, "records", [READ])

    def test_an_exchanged_token_ends_with_the_login_it_came_from(self):
        s = system()
        login = s.login("alice", "planner", [READ], True)
        s.clock.sleep(100)
        final = s.exchange("planner", login, s.own_token("planner"), "records", [READ])
        self.assertEqual(claims_unverified(final)["exp"], claims_unverified(login)["exp"])

    def test_revoking_the_login_ends_every_token_below_it_and_no_other(self):
        s = system()
        login, handed, final = self.two_hops(s)
        _, _, unrelated = self.two_hops(s)
        s.revoke("alice", login)
        self.assertEqual([s.issuer.active(t) for t in (login, handed, final, unrelated)], [False, False, False, True])

    def test_an_exchange_without_an_actor_token_names_no_agent(self):
        s = system("exchange")
        login = s.login("alice", "planner", [READ], False)
        self.assertEqual(actors(claims_unverified(s.exchange("planner", login, None, "records", [READ]))), [])

    def test_events_link_each_token_to_the_one_before(self):
        s = system()
        self.two_hops(s)
        exchanges = [e for e in s.issuer_log() if e["type"] == "exchange"]
        logins = [e for e in s.issuer_log() if e["type"] == "login"]
        self.assertEqual(exchanges[0]["parent_id"], logins[0]["token_id"])
        self.assertEqual(exchanges[1]["parent_id"], exchanges[0]["token_id"])
        self.assertEqual([e["actor"] for e in exchanges], ["planner", "researcher"])

    def test_unknown_faults_and_modes_are_refused(self):
        with self.assertRaisesRegex(ValueError, "no such fault: typo"):
            system("delegation", "typo")
        with self.assertRaisesRegex(ValueError, "no such mode"):
            system("typo")
        self.assertTrue(all(FAULTS.values()) and all(MODES.values()))
