import unittest

from agent_identity_bench import withdrawal
from agent_identity_bench.checks import Context
from agent_identity_bench.reference import ReferenceSystem
from agent_identity_bench.system import SystemFailure, Withdrawn
from tests.keys import key


def tried(mode="delegation", faults=(), ways=None, **context):
    return withdrawal.try_all(Context(ReferenceSystem(mode, faults, lifetime=30, keys=key), 1, **context), ways or ["nothing", "sign-out"])


def endings(found):
    return {name: found[name]["ended_by"] for name in withdrawal.PROBES if name in found}


class TimingTests(unittest.TestCase):
    """Against the reference, where what is withdrawn is known."""

    def test_with_nothing_withdrawn_both_go_on_until_the_token_expires(self):
        control = tried()["nothing"]
        self.assertEqual(endings(control), {"exchange": "expiry", "call": "expiry"})
        self.assertEqual((control["exchange"]["seconds"], control["call"]["seconds"]), (30, 30))

    def test_a_withdrawal_that_works_ends_both_at_once(self):
        found = tried()["sign-out"]
        self.assertEqual(endings(found), {"exchange": "withdrawal", "call": "withdrawal"})
        self.assertEqual((found["exchange"]["seconds"], found["call"]["seconds"]), (0, 0))

    def test_a_withdrawal_that_reaches_one_of_the_two_says_which(self):
        self.assertEqual(endings(tried(faults=["exchange-after-revocation"])["sign-out"]), {"exchange": "expiry", "call": "withdrawal"})
        self.assertEqual(endings(tried(faults=["tool-checks-offline"])["sign-out"]), {"exchange": "withdrawal", "call": "expiry"})

    def test_a_token_that_outlives_its_own_expiry_is_ended_by_neither(self):
        system = ReferenceSystem(lifetime=30, keys=key)
        system.tools["records"].clock = type("Stopped", (), {"now": staticmethod(lambda start=system.clock.now(): start)})()
        system.tools["records"].introspect = None
        self.assertEqual(withdrawal.time_out(Context(system, 1), "nothing")["call"]["ended_by"], "neither")

    def test_with_the_users_own_token_there_is_nothing_to_exchange(self):
        self.assertEqual(set(tried("passthrough")["sign-out"]), {"outcome", "call"})

    def test_a_way_the_system_does_not_have_is_unsupported(self):
        found = tried(ways=["carrier-pigeon"])["carrier-pigeon"]
        self.assertEqual(found["outcome"], "unsupported")
        self.assertIn("cannot withdraw by carrier-pigeon", found["reason"])


class OrderTests(unittest.TestCase):
    def test_the_system_is_put_back_even_when_a_probe_gets_no_answer(self):
        system, undone = ReferenceSystem(lifetime=30, keys=key), []
        system.withdraw = lambda way, journey: Withdrawn(journey, lambda: undone.append(way))

        def down(*_args):
            raise SystemFailure("connection refused")
        real = system.withdraw

        def then_down(way, journey):
            system.send = down
            return real(way, journey)
        system.withdraw = then_down
        self.assertEqual(withdrawal.try_all(Context(system, 1), ["sign-out"])["sign-out"], {"outcome": "error", "reason": "connection refused"})
        self.assertEqual(undone, ["sign-out"])

    def test_the_control_is_the_first_way(self):
        self.assertEqual(next(iter(withdrawal.WAYS)), "nothing")
