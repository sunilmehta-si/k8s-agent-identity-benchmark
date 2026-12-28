"""What becomes of the agents when their platform changes the key it signs with: the change that is planned, and by default happens
every twelve hours (docs/facts.md). The new key is prepared, published, and only then used, and the old one goes on counting.

The change is gone through once, with the agent signing in every second, and the checks ask about that one passage. What is
measured is SPIRE and Keycloak together: a token's key Keycloak looks up, a certificate's authority it was told.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from . import certificate
from .checks import Check, Finding, Skip, _until_refused, into, run_check, verdict
from .cluster import Step
from .credentials import CERTIFICATES, claims, signer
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


# --- the checks -------------------------------------------------------------------------------------------------------

CHECKS: list[Check] = []


check = into(CHECKS)


@check("published-first", "told", "The new key is published before anything is signed with it")
def published_first(ctx: KeyChange) -> Finding:
    if ctx.above:
        raise Skip("whoever checks a certificate is told of the authority above SPIRE, and that stays")
    seconds = ctx.passage().published
    if seconds is None:
        return verdict(False, f"{PUBLISHED_WITHIN:.0f} s after it was prepared the new key was not to be found")
    return verdict(True, f"it was to be found {seconds:g} s after it was prepared, and what the agent had was still signed with the old one", seconds)


@check("prepared-only", "told", "Until it is used, the agent signs in as before")
def prepared_only(ctx: KeyChange) -> Finding:
    reason = ctx.passage().prepared.reason
    return verdict(reason is None, "with the new key prepared, signing in was " + (f"refused ({reason})" if reason else "accepted"))


@check("first-new", "through", "The first credential signed with the new key is taken")
def first_new(ctx: KeyChange) -> Finding:
    first = next(one for one in ctx.passage().tried if one.new)
    return verdict(first.reason is None, f"the agent was given it {first.after:.0f} s after the new key was activated, and it was "
                                         + (f"refused ({first.reason})" if first.reason else "accepted"))


@check("never-turned-away", "through", "At no moment is the agent turned away")
def never_turned_away(ctx: KeyChange) -> Finding:
    tried = ctx.passage().tried
    refused = [one for one in tried if one.reason]
    what = f"{len(tried)} sign-ins in {tried[-1].after:.0f} s"
    if not refused:
        return verdict(True, f"{what}, and none was refused")
    end = "to the last" if tried[-1].reason else f"until {refused[-1].after:.0f} s"
    return verdict(False, f"{what}, and {len(refused)} were refused, from {refused[0].after:.0f} s after the new key was activated {end}")


@check("old-to-its-end", "through", "What the old key signed works until it ends, and no longer")
def old_to_its_end(ctx: KeyChange) -> Finding:
    credential = ctx.passage().last_old
    left = max(claims(credential)["exp"] - ctx.system.clock.now(), 0)
    seconds, reason = _until_refused(ctx, lambda: _attempt(ctx, AGENT, credential), left + 5 * ctx.every)
    if seconds is None:
        return verdict(False, f"the last of them still worked {5 * ctx.every:g} s after its end")
    early = left - seconds
    if early > 2 * ctx.every:
        return verdict(False, f"the last of them was refused {early:.0f} s before its end ({reason})")
    return verdict(True, f"the last of them worked for another {seconds:g} s, to its end ({reason})")


@check("other-workload-after", "through", "Another workload still cannot sign in as the agent")
def other_workload_after(ctx: KeyChange) -> Finding:
    key, clock = ctx.passage().key, ctx.system.clock
    until = clock.now() + _life(ctx.platform.credential(OUTSIDER))
    while signer(ctx.platform.credential(OUTSIDER)) != key:
        if clock.now() >= until:
            raise SystemFailure(f"{OUTSIDER} was never given anything signed with the new key")
        clock.sleep(ctx.every)
    return _impostor(ctx, f"{OUTSIDER} signed in as {AGENT} with its own credential, signed with the new key", signed_in(ctx, OUTSIDER))


# --- mending ----------------------------------------------------------------------------------------------------------

def _mended(ctx: KeyChange, upto: str) -> str | None:
    """Do what is asked for and everything that comes before it, once, and sign in again after each. The last answer."""
    first = next(one for one in ctx.passage().tried if one.new)
    if ctx.way not in CERTIFICATES:
        raise Skip("Keycloak looks up the key of a token by itself, and there is nothing to tell it")
    if not first.reason:
        raise Skip("the agent was not turned away")
    kept = ctx.kept.mended
    for step in ("name", "trust", "restart"):
        if None in kept.values() and step not in kept:
            raise Skip("the agent was let in again before that")
        if step not in kept:
            if step == "name":
                ctx.system.name_authority(AGENT, certificate.read(ctx.passage().first_new).issuer)
            else:
                ctx.platform.take(step)
            kept[step] = _attempt(ctx, AGENT, ctx.platform.credential(AGENT))
        if step == upto:
            break
    return kept[upto]


def _mending(ctx: KeyChange, upto: str, what: str) -> Finding:
    reason = _mended(ctx, upto)
    return verdict(reason is None, f"{what}, signing in was " + (f"refused ({reason})" if reason else "accepted"))


@check("mended-by-name", "mend", "It is enough to tell its client the new authority's name")
def mended_by_name(ctx: KeyChange) -> Finding:
    return _mending(ctx, "name", "after the client was given the name")


@check("mended-by-file", "mend", "Or to put the new authority into Keycloak's file as well")
def mended_by_file(ctx: KeyChange) -> Finding:
    return _mending(ctx, "trust", "with the name, and both authorities in the file Keycloak has them from")


@check("mended-by-restart", "mend", "Or to start Keycloak again after both")
def mended_by_restart(ctx: KeyChange) -> Finding:
    return _mending(ctx, "restart", "with the name and the file, and after Keycloak was started again")


# ----------------------------------------------------------------------------------------------------------------------

def run_all(ctx: KeyChange) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
