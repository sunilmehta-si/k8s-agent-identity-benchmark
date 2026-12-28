import unittest

from agent_identity_bench import credentials
from agent_identity_bench.credentials import CERTIFICATES, KUBERNETES, NAMED, SECRET, SPIFFE, WAYS, X509
from agent_identity_bench.certificate import private_key, public_key, read
from agent_identity_bench.jose import sign_jwt
from tests.certificates import ROOT, issue, name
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
        self.assertEqual(set(credentials.ASSERTION), set(WAYS) - {SECRET, *CERTIFICATES})

    def test_a_certificate_is_not_in_the_request(self):
        for way in CERTIFICATES:
            self.assertEqual(credentials.parameters(way, "pem"), {})

    def test_a_certificate_says_what_a_token_would(self):
        made = issue(name(("C", "US"), ("O", "SPIRE"), ("CN", "planner.aib.svc")), public_key(key("leaf")), ROOT, key("root"), 1000, 1310,
                     uris=[credentials.subject(X509, "planner")])
        said = credentials.claims(made + private_key(key("leaf")))
        self.assertEqual({**said, "jti": int(said["jti"], 16)}, {"iat": 1000, "exp": 1310, "sub": "spiffe://aib.local/ns/aib/sa/planner", "jti": read(made).serial})
        self.assertEqual(read(made).subject, credentials.distinguished_name(NAMED, "planner"))

    def test_a_token_and_a_certificate_say_which_key_signed_them_and_a_secret_does_not(self):
        made = issue(name(("O", "SPIRE")), public_key(key("leaf")), ROOT, key("root"), 1000, 1310)
        self.assertEqual(credentials.signer(made + private_key(key("leaf"))), read(made).signer_id)
        self.assertEqual(credentials.signer(sign_jwt({}, key("platform"), {"kid": "one"})), "one")
        self.assertEqual((credentials.signer("s3cret"), credentials.signer(sign_jwt({}, key("platform"), {}))), ("", ""))

    def test_without_a_dns_name_every_workload_has_the_same_subject(self):
        subjects = lambda way: {credentials.distinguished_name(way, agent) for agent in ("planner", "researcher", "outsider")}
        self.assertEqual((len(subjects(X509)), len(subjects(NAMED))), (1, 3))


if __name__ == "__main__":
    unittest.main()
