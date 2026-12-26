import unittest

from agent_identity_bench import credentials
from agent_identity_bench.credentials import KUBERNETES, SECRET, SPIFFE, WAYS
from agent_identity_bench.jose import sign_jwt
from tests.keys import key


class CredentialTests(unittest.TestCase):
    def test_a_secret_is_sent_as_one_and_a_platforms_word_as_an_assertion(self):
        self.assertEqual(credentials.parameters(SECRET, "s"), {"client_secret": "s"})
        kinds = set()
        for way in (KUBERNETES, SPIFFE):
            sent = credentials.parameters(way, "jwt")
            self.assertEqual(sent.pop("client_assertion"), "jwt")
            kinds.add(sent.pop("client_assertion_type"))
            self.assertEqual(sent, {})
        self.assertEqual(kinds, {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe"})

    def test_the_platform_names_a_workload_by_its_namespace_and_account(self):
        self.assertEqual(credentials.subject(KUBERNETES, "planner"), "system:serviceaccount:aib:planner")
        self.assertEqual(credentials.subject(SPIFFE, "planner"), "spiffe://aib.local/ns/aib/sa/planner")
        with self.assertRaises(KeyError):
            credentials.subject(SECRET, "planner")

    def test_a_secret_says_nothing_of_itself(self):
        self.assertEqual(credentials.claims("s3cret"), {})
        self.assertEqual(credentials.claims(sign_jwt({"sub": "x"}, key("platform"), {})), {"sub": "x"})

    def test_every_platform_has_an_assertion_type_and_a_secret_has_none(self):
        self.assertEqual(set(credentials.ASSERTION), set(WAYS) - {SECRET})


if __name__ == "__main__":
    unittest.main()
