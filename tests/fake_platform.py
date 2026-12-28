"""A stand-in for what gives the agents their credentials: the kubelet with its projected tokens, or SPIRE's agent.

Tokens are kept and replaced as those two do it, and the key they are signed with is changed in SPIRE's two steps. What it does
can be made to differ, so that every check on signing in can be shown to pass and to fail.
"""
import itertools
import time

from agent_identity_bench import certificate, credentials
from agent_identity_bench.cluster import Step
from agent_identity_bench.credentials import CERTIFICATES, ELSEWHERE, KEYCLOAK, KUBERNETES, NAMED, SECRET, SPIFFE
from agent_identity_bench.jose import TokenError, claims_unverified, sign_jwt, verify_jwt
from agent_identity_bench.system import SystemFailure
from tests.certificates import ROOT, ROOT_NAME, authority, authority_name, issue, name
from tests.keys import key

SPIRES = {"planner": 300, "researcher": 900, "outsider": 300}
LIFE = {KUBERNETES: {"planner": 600, "researcher": 900, "outsider": 600}, **dict.fromkeys((SPIFFE, *CERTIFICATES), SPIRES)}
KEPT_FOR = {KUBERNETES: 0.8, **dict.fromkeys((SPIFFE, *CERTIFICATES), 0.5)}         # the part of its life after which one is replaced


class Authority:
    """A key a platform signs with, under the name SPIRE's commands would have for it. For certificates it is one of SPIRE's,
    which has another name each time, and stands by itself or under the root that Keycloak was told of."""

    def __init__(self, way, number, above):
        self.its = "platform" if way not in CERTIFICATES else "root" if number == 0 and not above else f"spire-{number}"
        self.kid = self.its if number == 0 else f"{self.its}-{number}"
        self.certificate = None
        if way in CERTIFICATES:
            self.name = authority_name(77 + number + above)
            self.certificate = authority(self.name, self.its, time.time() - 10, time.time() + 3600, (ROOT, "root") if above else None)
            self.kid = certificate.read(self.certificate).key_id
        else:
            self.its = self.kid


class FakePlatform:
    def __init__(self, way, clock, secrets, audience, *, named=None, once=False, above=False, publishes_after=5, hands_out_at_once=False):
        self.way, self.clock, self.secrets = way, clock, secrets
        self.audience = {KEYCLOAK: audience, ELSEWHERE: "http://elsewhere.invalid"}
        self.named = way == KUBERNETES if named is None else named        # whether a token has an identifier of its own
        self.once = once                            # a new token every time it is asked
        self.gone, self._kept, self._numbers = set(), {}, itertools.count()
        self.above, self.publishes_after, self.hands_out_at_once = above, publishes_after, hands_out_at_once
        self.signs, self.next = Authority(way, 0, above), None
        self._published = [(0, self.signs)]         # from when each key can be found
        self.steps = []                             # taken, in order
        self.keycloak = None                        # what the steps that are not the platform's are done to

    def take(self, step):
        self.steps.append(step)
        if step == "prepare":
            self.next = Authority(self.way, 1, self.above)
            self._published.append((self.clock.now() + self.publishes_after, self.next))
            return Step(step, self.clock.now(), self.next.kid)
        if step == "activate":
            self.signs, self.next = self.next, self.signs
            if self.hands_out_at_once:
                self._kept.clear()
            return Step(step, self.clock.now(), self.signs.kid)
        self.keycloak(step, "".join(one.certificate for _, one in self._published))
        self.clock.sleep(20)
        return Step(step, self.clock.now())

    def published(self):
        return {one.kid for since, one in self._published if self.clock.now() >= since}

    def top(self, issuer):
        """The name at the end of the chain that `issuer` is in."""
        return ROOT_NAME if self.above else issuer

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
            kept = self._kept[agent, purpose] = now, sign_jwt(claims, key(self.signs.its), {"kid": self.signs.kid})
        return kept[1]

    def _certificate(self, agent, now, life):
        """As SPIRE's builder.go makes one: the workload is in the address, and in the subject only what a DNS name puts there."""
        dns = [credentials.dns_name(agent)] if self.way == NAMED else []
        subject = name(("C", "US"), ("O", "SPIRE"), *(("CN", one) for one in dns))
        made = issue(subject, certificate.public_key(key(agent)), self.signs.name, key(self.signs.its), now - 10, now + life,
                     uris=[credentials.subject(self.way, agent)], dns_names=dns)
        return made + (self.signs.certificate if self.above else "") + certificate.private_key(key(agent))

    def remove(self, agent):
        self.gone.add(agent)

    def vouches(self, credential):
        """What a TokenReview says. SPIRE has nothing that could be asked."""
        if self.way != KUBERNETES:
            return None
        return self.verified(credential) and claims_unverified(credential)["sub"].rpartition(":")[2] not in self.gone

    def verified(self, credential):
        try:
            verify_jwt(credential, {one.kid: key(one.its).public for _, one in self._published})
        except TokenError:
            return False
        return True
