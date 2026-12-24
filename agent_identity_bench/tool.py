"""The tool at the end of the chain: checks the token it is handed, does nothing else, and writes down who called.

The same code answers for every system under test, in process for the reference and over HTTP in a cluster, so a
difference between two results comes from the tokens and not from the thing reading them.
"""
from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from . import chain
from .clock import Clock
from .dpop import ProofVerifier
from .jose import PublicKey, TokenError, verify_jwt

ACTIONS = ("read", "write")
OPEN_ACTION = "list"                                # says what the tool offers, like MCP tools/list: any token made for it will do


@dataclass(frozen=True)
class Reply:
    status: int
    reason: str
    entry: dict = field(default_factory=dict)       # what the tool wrote in its log about this call

    @property
    def accepted(self) -> bool:
        return self.status == 200


class Refusal(Exception):
    def __init__(self, status: int, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


def scope_for(tool: str, action: str) -> str:
    return f"{tool}.{action}"


def audiences(claims: dict) -> list[str]:
    aud = claims.get("aud")
    return [aud] if isinstance(aud, str) else [a for a in aud if isinstance(a, str)] if isinstance(aud, list) else []


def scopes(claims: dict) -> list[str]:
    scope = claims.get("scope")
    return scope.split() if isinstance(scope, str) else []


def _number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class Tool:
    """`introspect` asks the issuer whether a token still stands; without it only the token's own expiry ends it."""

    def __init__(self, name: str, issuer: str, keys: Callable[[], dict[str, PublicKey]], clock: Clock,
                 introspect: Callable[[str], bool] | None = None, *, base_url: str | None = None, check_audience: bool = True,
                 check_scope: bool = True, remember_proofs: bool = True, log_refusals: bool = True, trusting: bool = False) -> None:
        self.name, self.issuer, self.keys, self.clock, self.introspect = name, issuer, keys, clock, introspect
        self.base_url = (base_url or f"http://{name}").rstrip("/")      # as callers know it: a proof names the URL it is for
        self.check_audience, self.check_scope, self.log_refusals = check_audience, check_scope, log_refusals
        self.trusting = trusting                    # takes calls without a token: whatever is in front of it did the checking
        self.proofs = ProofVerifier(remember=remember_proofs)
        self.log: list[dict] = []
        self._lock = threading.Lock()

    def url(self, action: str) -> str:
        return f"{self.base_url}/{action}"

    def call(self, action: str, token: str, proof: str | None = None) -> Reply:
        entry = {"at": self.clock.now(), "tool": self.name, "action": action,
                 "token_id": None, "subject": None, "actors": [], "client": None}
        try:
            self._admit(action, token, proof, entry)
            status, reason = 200, "accepted"
        except Refusal as refusal:
            status, reason = refusal.status, refusal.reason
        entry |= {"status": status, "reason": reason}
        if status == 200 or self.log_refusals:
            with self._lock:
                self.log.append(entry)
        return Reply(status, reason, entry)

    def stands(self, token: str) -> bool:
        """Whether a token this tool accepted would still get in. Nobody called, so nothing is logged."""
        try:
            self._admit(OPEN_ACTION, token, None, {})
        except Refusal:
            return False
        return True

    def _admit(self, action: str, token: str, proof: str | None, entry: dict) -> None:
        now = self.clock.now()
        if action not in (*ACTIONS, OPEN_ACTION):
            raise Refusal(404, f"no such action: {action}")
        if self.trusting and not token:
            return
        try:
            claims = verify_jwt(token, self.keys())
        except TokenError as exc:
            raise Refusal(401, str(exc)) from exc
        # The signature holds, so from here on the entry can say what the token says, accepted or not.
        entry |= {"token_id": claims.get("jti"), "subject": claims.get("sub"), "client": claims.get("azp")}
        try:
            entry["actors"] = chain.actors(claims)
        except chain.ChainError as exc:
            raise Refusal(401, str(exc)) from exc
        if claims.get("iss") != self.issuer:
            raise Refusal(401, f"issued by {claims.get('iss')!r}")
        if not _number(claims.get("exp")) or now >= claims["exp"]:
            raise Refusal(401, "expired")
        if "nbf" in claims and (not _number(claims["nbf"]) or now < claims["nbf"]):
            raise Refusal(401, "not valid yet")
        if self.check_audience and self.name not in audiences(claims):
            raise Refusal(401, f"made for {', '.join(audiences(claims)) or 'nobody'}, not for {self.name}")
        self._check_holder(action, token, claims, proof, now)
        if self.introspect is not None and not self.introspect(token):
            raise Refusal(401, "revoked")
        if self.check_scope and action != OPEN_ACTION and scope_for(self.name, action) not in scopes(claims):
            raise Refusal(403, f"needs {scope_for(self.name, action)}, has {' '.join(scopes(claims)) or 'nothing'}")

    def _check_holder(self, action: str, token: str, claims: dict, proof: str | None, now: float) -> None:
        confirmation = claims.get("cnf")
        if confirmation is None:                    # a bearer token: whoever holds it may use it
            return
        bound_to = confirmation.get("jkt") if isinstance(confirmation, dict) else None
        if not isinstance(bound_to, str):
            raise Refusal(401, "bound to a key in a way this tool does not know")
        if proof is None:
            raise Refusal(401, "bound to a key, and no proof was sent")
        try:
            with self._lock:
                holder = self.proofs.verify(proof, "POST", self.url(action), now, token)
        except TokenError as exc:
            raise Refusal(401, str(exc)) from exc
        if holder != bound_to:
            raise Refusal(401, "bound to another key")
