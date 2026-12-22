import unittest

from agent_identity_bench.chain import actors
from agent_identity_bench.jose import claims_unverified
from agent_identity_bench.reference import ReferenceSystem
from agent_identity_bench.scenario import READ, WRITE, Blocked, legitimate_call, walk
from agent_identity_bench.system import MODES
from tests.keys import key


class WalkTests(unittest.TestCase):
    def test_every_mode_reaches_the_tool_through_one_and_two_agents(self):
        for mode in MODES:
            for hops in (1, 2):
                with self.subTest(mode=mode, hops=hops):
                    system = ReferenceSystem(mode, keys=key)
                    journey = walk(system, hops)
                    self.assertTrue(legitimate_call(system, journey).accepted)
                    self.assertEqual(journey.agents, ("planner", "researcher")[:hops])

    def test_the_second_agent_is_handed_less_than_the_first_had(self):
        journey = walk(ReferenceSystem(keys=key), 2)
        self.assertEqual(claims_unverified(journey.login)["scope"].split(), [READ, WRITE])
        self.assertEqual(claims_unverified(journey.handed)["scope"].split(), [READ])
        self.assertEqual(actors(claims_unverified(journey.handed)), ["planner"])

    def test_passthrough_hands_the_same_token_all_the_way(self):
        journey = walk(ReferenceSystem("passthrough", keys=key), 2)
        self.assertEqual(journey.login, journey.final)

    def test_a_refused_step_says_which_step_it_was(self):
        system = ReferenceSystem(keys=key)
        exchange = system.exchange

        def one_hop_only(client, subject, actor, audience, scope):
            if "act" in claims_unverified(subject):             # what Keycloak 26.8.4 does with a delegated token
                subject = "not accepted"
            return exchange(client, subject, actor, audience, scope)
        system.exchange = one_hop_only
        self.assertEqual(walk(system, 1).agents, ("planner",))
        with self.assertRaisesRegex(Blocked, "researcher exchanges its token for one records accepts: invalid_request"):
            walk(system, 2)

    def test_a_tool_that_refuses_the_legitimate_call_blocks_the_check(self):
        system = ReferenceSystem(keys=key)
        journey = walk(system, 1)
        system.revoke("alice", journey.login)
        with self.assertRaisesRegex(Blocked, "records refused the legitimate call: revoked"):
            legitimate_call(system, journey)
