import unittest

from agent_identity_bench.clock import SimulatedClock
from agent_identity_bench.dpop import make_proof
from agent_identity_bench.jose import sign_jwt
from agent_identity_bench.tool import Tool, audiences, scopes
from tests.keys import key

ISSUER = "http://issuer"


class ToolTests(unittest.TestCase):
    def setUp(self):
        self.clock = SimulatedClock(1000)
        self.revoked = set()
        self.tool = self.make()

    def make(self, **options):
        return Tool("records", ISSUER, lambda: {"k": key("issuer").public}, self.clock,
                    lambda token: token not in self.revoked, **options)

    def token(self, signer="issuer", **changes):
        claims = {"iss": ISSUER, "sub": "alice", "aud": "records", "scope": "records.read", "exp": 1300, "jti": "t1",
                  "azp": "researcher", "act": {"sub": "researcher", "act": {"sub": "planner"}}, **changes}
        return sign_jwt({k: v for k, v in claims.items() if v is not None}, key(signer), {"kid": "k"})

    def refused(self, status, why, token, action="read", proof=None, tool=None):
        reply = (tool or self.tool).call(action, token, proof)
        self.assertEqual(reply.status, status, reply.reason)
        self.assertRegex(reply.reason, why)
        return reply

    def test_an_accepted_call_is_logged_with_the_user_and_every_agent(self):
        reply = self.tool.call("read", self.token())
        self.assertTrue(reply.accepted, reply.reason)
        self.assertEqual(self.tool.log, [{"at": 1000, "tool": "records", "action": "read", "token_id": "t1", "subject": "alice",
                                          "actors": ["researcher", "planner"], "client": "researcher", "status": 200, "reason": "accepted"}])

    def test_a_tool_that_trusts_what_is_in_front_of_it_takes_a_call_from_nobody_and_logs_nobody(self):
        tool = self.make(trusting=True)
        self.assertTrue(tool.call("write", "").accepted)
        self.assertEqual((tool.log[0]["subject"], tool.log[0]["actors"], tool.log[0]["token_id"]), (None, [], None))
        self.refused(401, "not a signed JWT", "rubbish", tool=tool)     # a token that does come is still read
        self.refused(401, "not a signed JWT", "")                      # and without the option nothing gets in

    def test_whether_a_token_still_stands_is_asked_without_a_trace_in_the_log(self):
        token = self.token(scope=None)
        self.assertTrue(self.tool.stands(token))
        self.revoked.add(token)
        self.assertFalse(self.tool.stands(token))
        self.assertEqual(self.tool.log, [])

    def test_what_the_token_does_not_allow_is_refused(self):
        self.refused(403, "needs records.write, has records.read", self.token(), action="write")
        self.refused(403, "has nothing", self.token(scope=None))
        self.refused(404, "no such action", self.token(), action="delete")

    def test_listing_needs_a_token_for_this_tool_and_no_scope(self):
        self.assertTrue(self.tool.call("list", self.token(scope=None)).accepted)
        self.refused(401, "made for billing", self.token(aud="billing"), action="list")

    def test_tokens_for_others_from_others_or_out_of_date_are_refused(self):
        self.refused(401, "made for billing, not for records", self.token(aud=["billing"]))
        self.refused(401, "made for nobody", self.token(aud=None))
        self.refused(401, "issued by 'http://evil'", self.token(iss="http://evil"))
        self.refused(401, "does not verify", self.token(signer="other"))
        self.refused(401, "not valid yet", self.token(nbf=1001))
        self.refused(401, "act at depth 1", self.token(act="planner"))
        for exp in (1000, 999, None, True, "2000"):
            with self.subTest(exp=exp):
                self.refused(401, "expired", self.token(exp=exp))

    def test_a_revoked_token_is_refused_only_when_the_issuer_is_asked(self):
        token = self.token()
        self.revoked.add(token)
        self.refused(401, "revoked", token)
        offline = Tool("records", ISSUER, lambda: {"k": key("issuer").public}, self.clock)
        self.assertTrue(offline.call("read", token).accepted)

    def test_a_bound_token_needs_a_fresh_proof_from_its_key(self):
        agent, thief = key("agent"), key("other")
        token = self.token(cnf={"jkt": agent.public.thumbprint})

        def proof(k, action="read"):
            return make_proof(k, "POST", self.tool.url(action), self.clock.now(), token)
        good = proof(agent)
        self.refused(401, "no proof was sent", token)
        self.refused(401, "another key", token, proof=proof(thief))
        self.refused(401, "another request", token, proof=proof(agent, "write"))
        self.assertTrue(self.tool.call("read", token, good).accepted)
        self.refused(401, "used before", token, proof=good)
        self.refused(401, "does not know", self.token(cnf={"x5t#S256": "abc"}))
        self.refused(401, "does not know", self.token(cnf="abc"))

    def test_refusals_are_logged_with_what_the_token_said_once_its_signature_held(self):
        self.refused(401, "made for", self.token(aud="billing"))
        self.refused(401, "does not verify", self.token(signer="other"))
        self.assertEqual([(e["status"], e["subject"], e["client"]) for e in self.tool.log],
                         [(401, "alice", "researcher"), (401, None, None)])

    def test_each_check_can_be_switched_off_to_show_what_it_was_holding_back(self):
        self.assertTrue(self.make(check_audience=False).call("read", self.token(aud="billing")).accepted)
        self.assertTrue(self.make(check_scope=False).call("write", self.token()).accepted)
        silent = self.make(log_refusals=False)
        self.refused(401, "expired", self.token(exp=1), tool=silent)
        self.assertEqual(silent.log, [])

    def test_audience_and_scope_are_read_in_every_shape_a_token_may_have(self):
        self.assertEqual(audiences({"aud": "a"}), ["a"])
        self.assertEqual(audiences({"aud": ["a", 5, "b"]}), ["a", "b"])
        self.assertEqual(audiences({"aud": 5}), [])
        self.assertEqual(scopes({"scope": "a  b"}), ["a", "b"])
        self.assertEqual(scopes({"scope": ["a"]}), [])
