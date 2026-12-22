import unittest

from agent_identity_bench.chain import MAX_DEPTH, ChainError, actors, describe, nest

# RFC 8693, figure 6: service16 is the current actor, service77 acted before it.
RFC8693_FIGURE_6 = {
    "aud": "https://service26.example.com", "iss": "https://issuer.example.com", "exp": 1443904100, "nbf": 1443904000,
    "sub": "user@example.com",
    "act": {"sub": "https://service16.example.com", "act": {"sub": "https://service77.example.com"}},
}


class ChainTests(unittest.TestCase):
    def test_the_rfc_example_reads_current_actor_first(self):
        self.assertEqual(actors(RFC8693_FIGURE_6), ["https://service16.example.com", "https://service77.example.com"])

    def test_a_token_without_act_has_no_actors(self):
        self.assertEqual(actors({"sub": "alice"}), [])

    def test_nesting_puts_the_newest_actor_outermost(self):
        self.assertEqual(actors({"act": nest("researcher", nest("planner"))}), ["researcher", "planner"])

    def test_malformed_chains_are_an_error_not_a_shorter_chain(self):
        for act in ("planner", [], {}, {"sub": ""}, {"sub": 5}, {"sub": "a", "act": "b"}, {"sub": "a", "act": {"act": None}}):
            with self.subTest(act=act), self.assertRaises(ChainError):
                actors({"act": act})

    def test_an_endless_chain_is_refused(self):
        act = None
        for n in range(MAX_DEPTH + 1):
            act = nest(f"a{n}", act)
        with self.assertRaisesRegex(ChainError, "more than"):
            actors({"act": act})

    def test_the_description_follows_the_request_and_uses_names(self):
        self.assertEqual(describe("u1", ["s2", "s1"], {"u1": "alice", "s1": "planner", "s2": "researcher"}),
                         "alice via planner, researcher")
        self.assertEqual(describe("alice", []), "alice")
        self.assertEqual(describe(None, []), "nobody")


if __name__ == "__main__":
    unittest.main()
