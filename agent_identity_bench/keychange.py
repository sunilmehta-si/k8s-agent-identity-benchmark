"""What becomes of the agents when their platform changes the key it signs with: the change that is planned, and by default happens
every day (docs/facts.md). The new key is prepared, published, and only then used, and the old one goes on counting.

The change is gone through once, with the agent signing in every second, and the checks ask about that one passage. What is
measured is SPIRE and Keycloak together: a token's key Keycloak looks up, a certificate's authority it was told.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from .checks import Check, Finding, Skip, _until_refused, into, run_check, verdict
from .cluster import Step
from .credentials import claims, signer
from .scenario import Blocked
from .signin import AGENT, Platform, Workloads, _attempt, _impostor, signed_in
from .system import OUTSIDER, SystemFailure

QUESTIONS = {
    "told": "Is the new key known before it is used?",
    "through": "Do the agents go on signing in while the key changes?",
    "mend": "Where they do not, what does it take?",
}
STEPS = ("prepare", "activate", "trust", "restart")
PUBLISHED_WITHIN = 60.0                             # seconds to wait for the new key where Keycloak would look for it
AFTERWARDS = 30.0                                   # how long the agent goes on signing in once it has a credential of the new key


class Changing(Platform, Protocol):
    """A platform whose key can be changed while somebody watches."""

    def published(self) -> set[str]:
        """The names of the keys that a credential can be checked with, as Keycloak would find them."""

    def take(self, step: str) -> Step:
        """Have one of STEPS taken. The first two are SPIRE's and say the new key's name; the others are done to Keycloak."""


@dataclass(frozen=True)
class SignIn:
    after: float                                    # seconds since the new key was activated
    new: bool                                       # whether the new key had signed what the agent signed in with
    reason: str | None                              # why it was refused, or None


@dataclass(frozen=True)
class Passage:
    """One change of keys, from before the new one was there until every agent had something signed with it."""
    key: str
    published: float | None                         # seconds from preparing it until it was, or None if it was not in time
    prepared: SignIn                                # the one between the two steps
    tried: list[SignIn]
    last_old: str
    first_new: str


@dataclass
class _Kept:
    """What was done once and is asked about more than once: the passage, or why there is none, and what was mended since."""
    passage: Passage | Exception | None = None
    mended: dict[str, str | None] = field(default_factory=dict)


@dataclass(frozen=True)
class KeyChange(Workloads):
    """`above`: SPIRE's certificates lead up to an authority that is not SPIRE, and that Keycloak was told of."""
    platform: Changing | None = None
    above: bool = False
    kept: _Kept = field(default_factory=_Kept)

    def passage(self) -> Passage:
        if self.kept.passage is None:
            try:
                self.kept.passage = _go_through(self)
            except (Blocked, SystemFailure) as exc:         # and not once more: the key was changed, or half changed, by now
                self.kept.passage = exc
        if isinstance(self.kept.passage, Exception):
            raise self.kept.passage
        return self.kept.passage


# --- the passage ------------------------------------------------------------------------------------------------------

def _go_through(ctx: KeyChange) -> Passage:
    platform, clock = ctx.platform, ctx.system.clock
    old = signer(signed_in(ctx))
    prepared = platform.take("prepare")
    key = prepared.said
    if not key or key == old:
        raise SystemFailure(f"the platform prepared no new key: it named {key or 'none'}")
    published = None if ctx.above else _published(ctx, key, prepared.at)
    before = _sign_in(ctx, key, 0.0)[1]
    if before.new:
        raise SystemFailure("the platform signed with the new key before that was activated")

    activated = platform.take("activate")
    if activated.said != key:
        raise SystemFailure(f"the platform activated {activated.said or 'nothing'} and not the key it had prepared")
    tried: list[SignIn] = []
    last_old = first_new = ""
    until = clock.now() + _life(platform.credential(AGENT)) + AFTERWARDS        # it cannot go on with an old one for longer
    while clock.now() < until:
        credential, one = _sign_in(ctx, key, activated.at)
        tried.append(one)
        if not one.new:
            last_old = credential
        elif not first_new:
            first_new, until = credential, clock.now() + AFTERWARDS
        clock.sleep(ctx.every)
    if not first_new or not last_old:
        raise SystemFailure("the platform never handed out anything signed with the new key" if last_old
                            else "nothing signed with the old key was left by the time the new one was activated")
    return Passage(key, published, before, tried, last_old, first_new)


def _published(ctx: KeyChange, key: str, since: float) -> float | None:
    clock = ctx.system.clock
    while key not in ctx.platform.published():
        if clock.now() >= since + PUBLISHED_WITHIN:
            return None
        clock.sleep(ctx.every)
    return round(max(clock.now() - since, 0), 1)


def _sign_in(ctx: KeyChange, key: str, since: float) -> tuple[str, SignIn]:
    """With whatever the platform gives the agent at this moment."""
    credential = ctx.platform.credential(AGENT)
    reason = _attempt(ctx, AGENT, credential)
    return credential, SignIn(round(max(ctx.system.clock.now() - since, 0), 1), signer(credential) == key, reason)


def _life(credential: str) -> float:
    said = claims(credential)
    return said["exp"] - said["iat"]
