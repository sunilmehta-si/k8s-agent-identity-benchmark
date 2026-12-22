import unittest

from agent_identity_bench.clock import RealClock, SimulatedClock
from agent_identity_bench.dpop import WINDOW_SECONDS, ProofVerifier, make_proof, token_hash
from agent_identity_bench.jose import TokenError, sign_jwt
from tests.keys import key

URL = "http://records/read"
NOW = 1_800_000_000


class ProofTests(unittest.TestCase):
    def setUp(self):
        self.key = key("agent")
        self.verifier = ProofVerifier()

    def refused(self, why, proof, method="POST", url=URL, now=NOW, token="t"):
        with self.assertRaisesRegex(TokenError, why):
            self.verifier.verify(proof, method, url, now, token)

    def test_a_proof_names_the_key_that_made_it(self):
        self.assertEqual(self.verifier.verify(make_proof(self.key, "POST", URL, NOW, "t"), "POST", URL, NOW, "t"),
                         self.key.public.thumbprint)

    def test_a_proof_works_once(self):
        proof = make_proof(self.key, "POST", URL, NOW, "t")
        self.verifier.verify(proof, "POST", URL, NOW, "t")
        self.refused("used before", proof)
        # Still remembered at the last moment the proof would otherwise be accepted.
        self.refused("used before", proof, now=NOW + WINDOW_SECONDS)

    def test_a_proof_from_a_fast_clock_is_remembered_until_it_is_stale(self):
        proof = make_proof(self.key, "POST", URL, NOW + WINDOW_SECONDS, "t")
        self.verifier.verify(proof, "POST", URL, NOW, "t")
        self.refused("used before", proof, now=NOW + 2 * WINDOW_SECONDS)

    def test_a_proof_for_something_else_is_refused(self):
        proof = make_proof(self.key, "POST", URL, NOW, "t")
        self.refused("another request", proof, method="GET")
        self.refused("another request", proof, url="http://billing/read")
        self.refused("another token", proof, token="other")
        self.refused("not fresh", proof, now=NOW + WINDOW_SECONDS + 1)
        self.refused("not fresh", proof, now=NOW - WINDOW_SECONDS - 1)

    def test_a_token_that_is_not_a_proof_is_refused(self):
        claims = {"jti": "1", "htm": "POST", "htu": URL, "iat": NOW, "ath": token_hash("t")}
        jwk = self.key.public.jwk()
        for why, header, body in (("not a DPoP proof", {"jwk": jwk}, claims),
                                  ("no public key", {"typ": "dpop+jwt"}, claims),
                                  ("no public key", {"typ": "dpop+jwt", "jwk": {**jwk, "d": "AQAB"}}, claims),
                                  ("does not verify", {"typ": "dpop+jwt", "jwk": key("other").public.jwk()}, claims),
                                  ("no jti", {"typ": "dpop+jwt", "jwk": jwk}, {**claims, "jti": ""}),
                                  ("not fresh", {"typ": "dpop+jwt", "jwk": jwk}, {**claims, "iat": True})):
            with self.subTest(why=why):
                self.refused(why, sign_jwt(body, self.key, header))


class ClockTests(unittest.TestCase):
    def test_the_simulated_clock_moves_only_when_told(self):
        clock = SimulatedClock(10)
        clock.sleep(2.5)
        self.assertEqual(clock.now(), 12.5)
        with self.assertRaises(ValueError):
            clock.sleep(-1)

    def test_the_real_clock_does_not_run_backwards(self):
        clock = RealClock()
        first = clock.now()
        clock.sleep(0)
        self.assertGreaterEqual(clock.now(), first)
