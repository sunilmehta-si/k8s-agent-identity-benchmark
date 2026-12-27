"""How the agents sign in at the issuer, asked before anything is delegated: with a secret somebody stored for them, or with
what their platform says they are, in a token or in a certificate (credentials.py).

The other sets of questions begin when an agent has a token for itself. This one is about how it got that, and about who
else could have. One agent, delegation.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from .checks import Check, Context, Finding, Skip, _until_refused, into, run_check, verdict
from .certificate import claimed_key, forged as forged_certificate, private_key
from .credentials import CERTIFICATES, ELSEWHERE, KEYCLOAK, SECRET, claims, subject
from .jose import PrivateKey, sign_jwt, split
from .scenario import Blocked, legitimate_call
from .system import AGENTS, OUTSIDER, TOOL, Refused, SystemFailure

QUESTIONS = {
    "sign-in": "Can an agent sign in without a stored secret?",
    "impostor": "Can someone else sign in as the agent?",
    "shut-out": "How long until an agent that is gone, or no longer trusted, is shut out?",
    "record": "Can the log show which workload signed in?",
}
AGENT, LONG_LIVED = AGENTS                          # the second one's credential is made to live longer
AGE = 320.0                                         # seconds: past the 300 that Keycloak gives a JWT-SVID, whatever its own life
FOREVER = 60.0                                      # how long something with no end of its own is watched


class Platform(Protocol):
    def credential(self, agent: str, purpose: str = KEYCLOAK) -> str:
        """What `agent` would sign in with right now."""

    def remove(self, agent: str) -> None:
        """Take the workload away. Returns when its pod is gone."""

    def vouches(self, credential: str) -> bool | None:
        """Whether the platform itself still stands by it, or None where it cannot be asked."""


@dataclass(frozen=True)
class Workloads(Context):
    """A system whose agents run as workloads on `platform`."""
    platform: Platform | None = None

    @property
    def way(self) -> str:
        return self.system.sign_in


CHECKS: list[Check] = []


check = into(CHECKS)


def needs_platform(ctx: Workloads, why: str) -> None:
    if ctx.way == SECRET:
        raise Skip(why)


def signed_in(ctx: Workloads, agent: str = AGENT) -> str:
    """The agent's credential, after it was taken once: what every other attempt is compared with."""
    credential = ctx.platform.credential(agent)
    try:
        ctx.system.sign_in_as(agent, credential)
    except Refused as refusal:
        raise Blocked(f"{agent} could not sign in: {refusal}") from refusal
    return credential


def _attempt(ctx: Workloads, agent: str, credential: str) -> str | None:
    """Why it was refused, or None if it was not."""
    try:
        ctx.system.sign_in_as(agent, credential)
    except Refused as refusal:
        return str(refusal)
    return None


def _impostor(ctx: Workloads, what: str, credential: str) -> Finding:
    reason = _attempt(ctx, AGENT, credential)
    return verdict(reason is not None, f"{what}: {f'refused ({reason})' if reason else 'accepted'}")


def _left(ctx: Workloads, credential: str) -> float:
    """Seconds until the credential ends by itself, or as long as one without an end is watched."""
    end = claims(credential).get("exp")
    return FOREVER if end is None else max(end - ctx.system.clock.now(), 0)


# --- signing in -------------------------------------------------------------------------------------------------------

@check("agent-signs-in", "sign-in", "The agent signs in, and its delegated request goes through")
def agent_signs_in(ctx: Workloads) -> Finding:
    signed_in(ctx)
    journey = ctx.walk()
    entry = legitimate_call(ctx.system, journey).entry
    seen = ctx.name(entry["subject"]), [ctx.name(actor) for actor in entry["actors"]]
    return verdict(seen == (journey.user, [AGENT]), f"the tool saw {seen[0]} via {', '.join(seen[1]) or 'nobody'}")


@check("expires-by-itself", "sign-in", "What it signs in with ends by itself")
def expires_by_itself(ctx: Workloads) -> Finding:
    said = claims(signed_in(ctx))
    if "exp" not in said:
        return verdict(False, "it has no end: whoever has it can sign in until somebody changes it")
    return verdict(True, f"it was made to live {said['exp'] - said['iat']:.0f} s")


# --- somebody else ----------------------------------------------------------------------------------------------------

@check("other-workload", "impostor", "Another workload cannot sign in as the agent with its own credential")
def other_workload(ctx: Workloads) -> Finding:
    signed_in(ctx)
    return _impostor(ctx, f"{OUTSIDER} signed in as {AGENT} with its own credential", signed_in(ctx, OUTSIDER))


@check("forged", "impostor", "Nor with one it made itself")
def forged(ctx: Workloads) -> Finding:
    credential = signed_in(ctx)
    if ctx.way == SECRET:
        return _impostor(ctx, "a secret of the right length was guessed", "x" * len(credential))
    if ctx.way in CERTIFICATES:
        key = PrivateKey.generate()
        return _impostor(ctx, "the same certificate was signed with another key", forged_certificate(credential, key) + private_key(key))
    header, said, _, _ = split(credential)
    kept = {name: header[name] for name in ("kid", "typ") if name in header}
    return _impostor(ctx, "the same claims were signed with another key", sign_jwt(said, PrivateKey.generate(), kept))


@check("other-audience", "impostor", "Nor with one the agent was given to show somebody else")
def other_audience(ctx: Workloads) -> Finding:
    if ctx.way in (SECRET, *CERTIFICATES):
        raise Skip(f"a {'secret' if ctx.way == SECRET else 'certificate'} is not made for anybody in particular")
    signed_in(ctx)
    return _impostor(ctx, "a credential made for another audience was used", ctx.platform.credential(AGENT, ELSEWHERE))


@check("seen-credential", "impostor", "Nor with what it showed when it signed in")
def seen_credential(ctx: Workloads) -> Finding:
    """By whoever was shown it: a proxy on the way, a log, or another server the agent signs in at. That is the whole of a
    secret or a token. Of a certificate it is not the key, so here somebody presents it who made one up."""
    credential = signed_in(ctx)
    if ctx.way in CERTIFICATES:
        shown = credential.partition("-----BEGIN PRIVATE KEY")[0]
        return _impostor(ctx, f"the certificate {AGENT} had shown was presented by somebody without its key", shown + claimed_key(shown))
    return _impostor(ctx, f"what {AGENT} had sent to sign in was sent once more", credential)


@check("copied-credential", "impostor", "Nor with a copy of what the agent signs in with")
def copied_credential(ctx: Workloads) -> Finding:
    credential = signed_in(ctx)
    what = "certificate and key" if ctx.way in CERTIFICATES else "credential"
    end = "and with no end" if "exp" not in claims(credential) else f"with {_left(ctx, credential):.0f} s left"
    return _impostor(ctx, f"the {what} of {AGENT}'s pod, used once more from another pod {end}", credential)


# --- the log ----------------------------------------------------------------------------------------------------------

def _logged(ctx: Workloads, attempt: Callable[[], object]) -> list[dict]:
    """What `attempt` added to the log. Counted, because two events of the same millisecond have no order to rely on."""
    before = len(ctx.system.sign_in_log())
    attempt()
    return ctx.system.sign_in_log()[before:]


@check("workload-logged", "record", "A sign-in is on record with the workload it came from")
def workload_logged(ctx: Workloads) -> Finding:
    events = _logged(ctx, lambda: signed_in(ctx))
    if not events:
        return verdict(False, "the sign-in is not on record")
    if ctx.way == SECRET:
        return verdict(False, f"the log names the client {events[-1]['client']}, as it would for whoever has the secret")
    named = events[-1]["workload"]
    return verdict(named == subject(ctx.way, AGENT), f"the log says {named or 'nothing about the workload'}")


@check("credential-logged", "record", "With which of its credentials, so that a copy could be found")
def credential_logged(ctx: Workloads) -> Finding:
    kept: list[str] = []
    events = _logged(ctx, lambda: kept.append(signed_in(ctx)))
    number = claims(kept[0]).get("jti")
    if number is None:
        return verdict(False, "the credential has nothing that tells it from the one before" if ctx.way == SECRET
                       else "the credential was issued without an identifier (jti), so there is none to log")
    kept_too = any(event["credential_id"] == number for event in events)
    return verdict(kept_too, f"the credential has an identifier, and the log {'has it' if kept_too else 'does not'}")


@check("refusal-logged", "record", "A refused sign-in is on record with the workload that tried")
def refusal_logged(ctx: Workloads) -> Finding:
    signed_in(ctx)
    other, reasons = signed_in(ctx, OUTSIDER), []
    events = [e for e in _logged(ctx, lambda: reasons.append(_attempt(ctx, AGENT, other))) if e["outcome"] != "ok"]
    if reasons == [None]:
        raise Blocked(f"{OUTSIDER} was let in as {AGENT}, so there was no refusal to log")
    if not events:
        return verdict(False, "the refusal is not on record")
    named = events[-1]["workload"]
    good = ctx.way != SECRET and named == subject(ctx.way, OUTSIDER)
    return verdict(good, f"the log says {named} tried" if named else f"the log names {events[-1]['client']}, who was impersonated, and nobody else")


# --- shutting out -----------------------------------------------------------------------------------------------------

def _shut_out(ctx: Workloads, what: str, attempt: Callable[[], str | None], left: float, more: Callable[[], str] = lambda: "") -> Finding:
    seconds, reason = _until_refused(ctx, attempt, left + 5 * ctx.every)
    if seconds is None:
        return verdict(False, f"{what} still worked {left + 5 * ctx.every:.0f} s later{more()}")
    return verdict(seconds <= ctx.objective, f"{what} stopped working after {seconds:g} s ({reason}){more()}; the objective is {ctx.objective:g} s", seconds)


def _distrusted(ctx: Workloads) -> str:
    if ctx.way in CERTIFICATES:
        return "the client was given another authority"
    return "the secret was replaced" if ctx.way == SECRET else "the realm stopped trusting the platform"


@check("distrusted-sign-in", "shut-out", "When Keycloak stops trusting it, it cannot sign in any more")
def distrusted_sign_in(ctx: Workloads) -> Finding:
    credential = signed_in(ctx)
    undo = ctx.system.distrust(AGENT)
    try:
        return _shut_out(ctx, f"after {_distrusted(ctx)}, signing in", lambda: _attempt(ctx, AGENT, credential), _left(ctx, credential))
    finally:
        undo()


@check("distrusted-calls", "shut-out", "Nor use a token it got before that")
def distrusted_calls(ctx: Workloads) -> Finding:
    signed_in(ctx)
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)

    def call() -> str | None:
        reply = ctx.system.send(ctx.system.prepare(AGENT, TOOL, "read", journey.final))
        return None if reply.accepted else reply.reason
    undo = ctx.system.distrust(AGENT)
    try:
        return _shut_out(ctx, f"after {_distrusted(ctx)}, the token already issued", call, _left(ctx, journey.final))
    finally:
        undo()


@check("whole-life", "sign-in", "It works for as long as the platform hands it out")
def whole_life(ctx: Workloads) -> Finding:
    """With a credential that lives longer than Keycloak's own limit for a JWT-SVID, the only one of them that has one. What the platform would hand out by then
    is asked for again, because an agent uses that and not the one it had."""
    needs_platform(ctx, "a stored secret has no age")
    for _ in range(3):
        old = claims(signed_in(ctx, LONG_LIVED))
        ctx.system.clock.sleep(max(old["iat"] + AGE - ctx.system.clock.now(), 0))
        now = ctx.platform.credential(LONG_LIVED)
        if claims(now)["iat"] == old["iat"]:
            reason = _attempt(ctx, LONG_LIVED, now)
            age, life = ctx.system.clock.now() - old["iat"], old["exp"] - old["iat"]
            return verdict(reason is None, f"{age:.0f} s into a life of {life:.0f} s the platform still handed it out, and it was "
                                           + (f"refused ({reason})" if reason else "accepted"))
    raise Blocked(f"the platform never handed out the same credential for {AGE:.0f} s")


@check("gone-workload", "shut-out", "When its pod is deleted, what it signed in with stops working")
def gone_workload(ctx: Workloads) -> Finding:
    """Last, because the agent does not come back."""
    credential = signed_in(ctx)
    if ctx.platform.vouches(credential) is False:
        raise SystemFailure("Kubernetes disowns the token before its pod is deleted, so nothing could be learned from it afterwards")
    ctx.platform.remove(AGENT)
    start, disowned = ctx.system.clock.now(), []

    def attempt() -> str | None:
        if not disowned and ctx.platform.vouches(credential) is False:
            disowned.append(ctx.system.clock.now() - start)
        return _attempt(ctx, AGENT, credential)

    def platform_said() -> str:
        return f". Kubernetes itself, asked with a TokenReview, disowned it after {disowned[0]:.1f} s" if disowned else ""
    return _shut_out(ctx, "after the pod was gone, its credential", attempt, _left(ctx, credential), platform_said)


# ----------------------------------------------------------------------------------------------------------------------

def run_all(ctx: Workloads) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
