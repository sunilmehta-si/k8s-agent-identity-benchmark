"""A stand-in for what gives the agents their credentials: the kubelet with its projected tokens, or SPIRE's agent.

Tokens are kept and replaced as those two do it. `handover` can be made to forget or to misremember, so that every check
on signing in can be shown to pass and to fail.
"""
import itertools

from agent_identity_bench import certificate, credentials
from agent_identity_bench.credentials import CERTIFICATES, ELSEWHERE, KEYCLOAK, KUBERNETES, NAMED, SECRET, SPIFFE
from agent_identity_bench.jose import TokenError, claims_unverified, sign_jwt, verify_jwt
from agent_identity_bench.system import SystemFailure
from tests.certificates import ROOT, issue, name
from tests.keys import key

SPIRES = {"planner": 300, "researcher": 900, "outsider": 300}
LIFE = {KUBERNETES: {"planner": 600, "researcher": 900, "outsider": 600}, **dict.fromkeys((SPIFFE, *CERTIFICATES), SPIRES)}
KEPT_FOR = {KUBERNETES: 0.8, **dict.fromkeys((SPIFFE, *CERTIFICATES), 0.5)}         # the part of its life after which one is replaced


class FakePlatform:
    def __init__(self, way, clock, secrets, audience, *, named=None, once=False):
        self.way, self.clock, self.secrets = way, clock, secrets
        self.audience = {KEYCLOAK: audience, ELSEWHERE: "http://elsewhere.invalid"}
        self.named = way == KUBERNETES if named is None else named        # whether a token has an identifier of its own
        self.once = once                            # a new token every time it is asked
        self.gone, self._kept, self._numbers = set(), {}, itertools.count()

    def credential(self, agent, purpose=KEYCLOAK):
        if agent in self.gone:
            raise SystemFailure(f"nothing answers for {agent}")
        if self.way == SECRET:
            return self.secrets[agent]
        now, life = int(self.clock.now()), LIFE[self.way][agent]
        if self.way in CERTIFICATES:
            purpose = KEYCLOAK                      # there is one, whoever it is for
        kept = self._kept.get((agent, purpose))
        if self.once or kept is None or now >= kept[0] + life * KEPT_FOR[self.way]:
            if self.way in CERTIFICATES:
                kept = self._kept[agent, purpose] = now, self._certificate(agent, now, life)
                return kept[1]
            number = next(self._numbers)
            claims = {"iss": credentials.CLUSTER_ISSUER, "sub": credentials.subject(self.way, agent), "aud": [self.audience[purpose]],
                      "iat": now, "exp": now + life, **({"jti": f"credential-{number}"} if self.named else {})}
            kept = self._kept[agent, purpose] = now, sign_jwt(claims, key("platform"), {"kid": "platform"})
        return kept[1]

    def _certificate(self, agent, now, life):
        """As SPIRE's builder.go makes one: the workload is in the address, and in the subject only what a DNS name puts there."""
        dns = [credentials.dns_name(agent)] if self.way == NAMED else []
        subject = name(("C", "US"), ("O", "SPIRE"), *(("CN", one) for one in dns))
        return issue(subject, certificate.public_key(key(agent)), ROOT, key("root"), now - 10, now + life,
                     uris=[credentials.subject(self.way, agent)], dns_names=dns) + certificate.private_key(key(agent))

    def remove(self, agent):
        self.gone.add(agent)

    def vouches(self, credential):
        """What a TokenReview says. SPIRE has nothing that could be asked."""
        if self.way != KUBERNETES:
            return None
        return self.verified(credential) and claims_unverified(credential)["sub"].rpartition(":")[2] not in self.gone

    @staticmethod
    def verified(credential):
        try:
            verify_jwt(credential, {"platform": key("platform").public})
        except TokenError:
            return False
        return True
