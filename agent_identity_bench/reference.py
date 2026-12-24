"""A small issuer in this process, so that every check can be seen to pass and to fail.

It is not a product and not a model of one. It does what the checks ask for, and each name in FAULTS takes one of those
things away. What a run against it proves is that the checks notice; it says nothing about Keycloak, SPIRE or
agentgateway, and every result it produces is labelled `reference`.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping

from . import chain
from .clock import Clock, SimulatedClock
from .dpop import make_proof
from .jose import PrivateKey, TokenError, claims_unverified, sign_jwt, verify_jwt
from .scenario import Walk
from .system import AGENTS, MODES, OTHER_TOOL, OUTSIDER, TOOL, USERS, Refused, Request, Withdrawn
from .tool import Reply, Tool, audiences, scopes

ISSUER = "http://reference-issuer.invalid"
FAULTS = {
    "drop-actor": "the exchanged token does not name the agent",
    "forget-earlier-actors": "only the current agent is named, not the ones before it",
    "swap-subject-and-actor": "the agent is written in sub and the user in act, the reverse of RFC 8693",
    "widen-scope": "an exchange may ask for more than the token it presents allows",
    "widen-audience": "an exchange may ask for a tool the token it presents was not meant for",
    "trust-any-client": "whoever holds a token may exchange it, named in it or not",
    "trust-held-actor-token": "a client is taken for whoever its actor token names, without proving it",
    "splice-chains": "the chain is copied from the actor token without checking whose delegation that is",
    "unbound-tokens": "issued tokens are plain bearer tokens",
    "exchange-after-revocation": "a revoked token can still be exchanged",
    "revoke-one-token-only": "revoking a token leaves the tokens exchanged from it alive",
    "outlive-subject-token": "an exchanged token lives longer than the one it came from",
    "unlinked-events": "the log does not say which token an exchanged one came from",
    "unlogged-refusals": "refused requests leave no trace, at the issuer or at the tool",
    "reused-token-ids": "every token carries the same identifier",
    "tool-ignores-scope": "the tool does not look at the scope",
    "tool-ignores-audience": "the tool accepts a token made for another tool",
    "tool-forgets-proofs": "the tool does not remember the proofs it has seen",
    "tool-checks-offline": "the tool never asks the issuer whether a token still stands",
}


class Issuer:
    def __init__(self, key: PrivateKey, clock: Clock, lifetime: float, faults: frozenset[str] = frozenset(),
                 url: str = ISSUER, ids: Mapping[str, str] | None = None) -> None:
        self.key, self.clock, self.lifetime, self.faults, self.url = key, clock, lifetime, faults, url
        self.ids = ids or {}                        # a client's subject, where that is not simply its name
        self.kid = key.public.thumbprint
        self.events: list[dict] = []
        self._parents: dict[str, str | None] = {}
        self._revoked: set[str] = set()
        self._issued = 0

    def keys(self) -> dict:
        return {self.kid: self.key.public}

    def _id(self, client: str) -> str:
        return self.ids.get(client, client)

    def _event(self, kind: str, outcome: str, **fields: str | None) -> None:
        if outcome != "ok" and "unlogged-refusals" in self.faults:
            return
        event = {"at": self.clock.now(), "type": kind, "outcome": outcome, "token_id": None, "parent_id": None,
                 "subject": None, "client": None, "actor": None, **fields}
        if "unlinked-events" in self.faults:
            event["parent_id"] = None
        self.events.append(event)

    def _issue(self, claims: dict, parent: str | None, expires: float | None = None) -> str:
        self._issued += 1
        token_id = "token" if "reused-token-ids" in self.faults else f"token-{self._issued}"
        # The true lineage is kept under a serial number, whatever the token itself is made to say.
        self._parents[str(self._issued)] = parent
        now = self.clock.now()
        body = {"iss": self.url, "iat": int(now), "exp": now + self.lifetime if expires is None else expires,
                "jti": token_id, **claims, "serial": str(self._issued)}
        return sign_jwt({k: v for k, v in body.items() if v is not None}, self.key, {"kid": self.kid})

    def _read(self, token: str, what: str) -> dict:
        try:
            claims = verify_jwt(token, self.keys())
        except TokenError as exc:
            raise Refused("invalid_request", f"{what}: {exc}") from exc
        if self.clock.now() >= claims["exp"]:
            raise Refused("invalid_request", f"{what}: expired")
        if "exchange-after-revocation" not in self.faults and not self.active(token):
            raise Refused("invalid_request", f"{what}: revoked")
        return claims

    def active(self, token: str) -> bool:
        try:
            claims = verify_jwt(token, self.keys())
        except TokenError:
            return False
        if self.clock.now() >= claims["exp"]:
            return False
        serial: str | None = claims["serial"]
        while serial is not None:
            if serial in self._revoked:
                return False
            serial = None if "revoke-one-token-only" in self.faults else self._parents[serial]
        return True

    def login(self, user: str, client: str, audience: str, scope: Iterable[str], delegate: bool) -> str:
        token = self._issue({"sub": user, "azp": client, "aud": audience, "scope": " ".join(scope),
                             "may_act": {"sub": self._id(audience)} if delegate else None}, None)
        self._event("login", "ok", token_id=claims_unverified(token)["jti"], subject=user, client=client)
        return token

    def own_token(self, client: str) -> str:
        token = self._issue({"sub": self._id(client), "azp": client, "aud": self.url}, None)
        self._event("client_login", "ok", token_id=claims_unverified(token)["jti"], subject=self._id(client), client=client)
        return token

    def revoke(self, token: str) -> None:
        claims = verify_jwt(token, self.keys())
        self._revoked.add(claims["serial"])
        self._event("revoke", "ok", token_id=claims["jti"], subject=claims["sub"], client=claims["azp"])

    def exchange(self, client: str, subject_token: str, actor_token: str | None, audience: str, scope: Iterable[str],
                 thumbprint: str | None) -> str:
        seen: dict = {"client": client}
        try:
            token = self._exchange(client, subject_token, actor_token, audience, list(scope), thumbprint, seen)
        except Refused as refusal:
            self._event("exchange", refusal.code, **seen)
            raise
        self._event("exchange", "ok", token_id=claims_unverified(token)["jti"], **seen)
        return token

    def _exchange(self, client: str, subject_token: str, actor_token: str | None, audience: str, scope: list[str],
                  thumbprint: str | None, seen: dict) -> str:
        subject = self._read(subject_token, "subject_token")
        seen |= {"parent_id": subject["jti"], "subject": subject["sub"]}
        holder = client
        if "trust-held-actor-token" in self.faults and actor_token is not None:
            holder = self._read(actor_token, "actor_token")["azp"]      # taken for whoever the actor token names
        if "trust-any-client" not in self.faults and holder not in audiences(subject):
            raise Refused("access_denied", f"the subject token was not handed to {client}")
        act = subject.get("act")
        if actor_token is None:
            if "may_act" in subject:
                raise Refused("invalid_request", "the user consented to delegation, which needs an actor token")
        else:
            act = self._actor(client, subject, actor_token, seen)
        self._limits(subject, audience, scope)
        now = self.clock.now()
        expires = now + self.lifetime * 2 if "outlive-subject-token" in self.faults else min(now + self.lifetime, subject["exp"])
        body = {"sub": subject["sub"], "azp": client, "aud": audience, "scope": " ".join(scope), "act": act,
                "may_act": {"sub": self._id(audience)} if actor_token is not None and audience in AGENTS else None,
                # A token for the next agent has to be usable by it, so only the one presented to a tool is bound.
                "cnf": {"jkt": thumbprint} if thumbprint and audience not in AGENTS and "unbound-tokens" not in self.faults else None}
        if "swap-subject-and-actor" in self.faults and act is not None:
            body |= {"sub": act["sub"], "act": chain.nest(subject["sub"], subject.get("act"))}
        return self._issue(body, subject["serial"], expires)

    def _actor(self, client: str, subject: dict, actor_token: str, seen: dict) -> dict | None:
        """Who is acting, and the `act` claim that says so on top of the chain the subject token already carries."""
        actor = self._read(actor_token, "actor_token")
        seen["actor"] = actor["sub"]
        if "splice-chains" in self.faults:
            return chain.nest(self._id(client), actor.get("act"))
        if "trust-held-actor-token" not in self.faults and (actor["sub"], actor["azp"]) != (self._id(client), client):
            raise Refused("access_denied", f"the actor token belongs to {actor['sub']}, not to {client}")
        allowed = subject.get("may_act") or {}
        if "trust-any-client" not in self.faults and allowed.get("sub") != actor["sub"]:
            raise Refused("access_denied", f"the subject token does not let {actor['sub']} act")
        if "drop-actor" in self.faults:
            return None
        return chain.nest(actor["sub"], None if "forget-earlier-actors" in self.faults else subject.get("act"))

    def _limits(self, subject: dict, audience: str, scope: list[str]) -> None:
        held = set(scopes(subject))
        if "widen-scope" not in self.faults and (extra := set(scope) - held - self._other_tools(scope)):
            raise Refused("invalid_scope", f"the subject token does not have {' '.join(sorted(extra))}")
        if audience in AGENTS or "widen-audience" in self.faults:
            return
        if audience not in {name.split(".")[0] for name in held}:
            raise Refused("invalid_target", f"the subject token is not for {audience}")

    def _other_tools(self, scope: list[str]) -> set[str]:
        """With `widen-audience` the scope of the other tool comes along; it is that fault's business, not the scope's."""
        return {s for s in scope if s.split(".")[0] != TOOL} if "widen-audience" in self.faults else set()


class ReferenceSystem:
    """The reference issuer, two tools and the workloads around them, all in this process and on a simulated clock."""

    evidence = "reference"
    validation = "introspection"

    def __init__(self, mode: str = "delegation", faults: Iterable[str] = (), lifetime: float = 300,
                 clock: Clock | None = None, keys: Callable[[str], PrivateKey] | None = None, sender_constrained: bool = True) -> None:
        self.faults, self.sender_constrained = frozenset(faults), sender_constrained
        if unknown := self.faults - set(FAULTS):
            raise ValueError(f"no such fault: {', '.join(sorted(unknown))}")
        if mode not in MODES:
            raise ValueError(f"no such mode: {mode}")
        self.mode, self.lifetime, self.clock = mode, lifetime, clock or SimulatedClock()
        make = keys or (lambda _name: PrivateKey.generate())
        self._keys = {name: make(name) for name in (*AGENTS, OUTSIDER)}
        self.issuer = Issuer(make("issuer"), self.clock, lifetime, self.faults)
        self.names = {name: name for name in (*USERS, *AGENTS, OUTSIDER)}
        ask = None if "tool-checks-offline" in self.faults else self.issuer.active
        if ask is None:
            self.validation = "offline"
        self.tools = {name: Tool(name, ISSUER, self.issuer.keys, self.clock, ask,
                                 check_audience="tool-ignores-audience" not in self.faults,
                                 check_scope="tool-ignores-scope" not in self.faults,
                                 remember_proofs="tool-forgets-proofs" not in self.faults,
                                 log_refusals="unlogged-refusals" not in self.faults) for name in (TOOL, OTHER_TOOL)}

    def components(self) -> dict[str, str]:
        return {"issuer": "in-process reference, not a product"}

    def login(self, user: str, audience: str, scope: Iterable[str], delegate: bool) -> str:
        return self.issuer.login(user, "portal", audience, scope, delegate)

    def own_token(self, agent: str) -> str:
        return self.issuer.own_token(agent)

    def exchange(self, client: str, subject_token: str, actor_token: str | None, audience: str, scope: Iterable[str]) -> str:
        bound_to = self._keys[client].public.thumbprint if self.sender_constrained else None
        return self.issuer.exchange(client, subject_token, actor_token, audience, scope, bound_to)

    def prepare(self, caller: str, tool: str, action: str, token: str) -> Request:
        proof = None
        if "cnf" in claims_unverified(token):
            proof = make_proof(self._keys[caller], "POST", self.tools[tool].url(action), self.clock.now(), token)
        return Request(tool, action, token, proof)

    def send(self, request: Request) -> Reply:
        return self.tools[request.tool].call(request.action, request.token, request.proof)

    def revoke(self, user: str, login_token: str) -> None:
        self.issuer.revoke(login_token)

    def withdraw(self, way: str, journey: Walk) -> Withdrawn:
        if way == "sign-out":
            self.revoke(journey.user, journey.login)
        elif way != "nothing":
            raise Refused("unsupported_way", f"the reference issuer cannot withdraw by {way}")
        return Withdrawn(journey)

    def tool_log(self) -> list[dict]:
        return [entry for tool in self.tools.values() for entry in tool.log]

    def issuer_log(self) -> list[dict]:
        return list(self.issuer.events)
