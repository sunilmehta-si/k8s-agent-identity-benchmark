"""What it takes to stop a request that is already on its way: each way to withdraw it, and how long the agent could go on.

The checks end one session and time that. Here every way a system offers is tried in turn, each on a request of its own,
and two things are timed after each: obtaining a new token, and using the one the agent already holds.
"""
from __future__ import annotations

from collections.abc import Callable

from .checks import Context
from .jose import claims_unverified
from .scenario import READ, Blocked, Walk, actor_token, legitimate_call
from .system import TOOL, Refused, SystemFailure

# The control comes first: with nothing withdrawn, both have to go on until the token expires.
WAYS = {
    "nothing": "nothing is withdrawn: the control",
    "sign-out": "the user's session is ended",
    "sign-out-everywhere": "an administrator ends all of the user's sessions",
    "everywhere-same-second": "the same, in the second in which the token was issued",
    "consent": "the user takes back the consent given to the portal",
    "login-token": "the portal revokes the token the sign-in gave it (RFC 7009)",
    "tool-token": "the agent revokes the token it shows the tool (RFC 7009)",
    "permission": "an administrator takes away the agents' permission to act for users",
    "disable-user": "an administrator disables the user",
    "disable-agent": "an administrator disables the agent's client",
}
PROBES = {"exchange": "obtaining a new token", "call": "using the token in hand"}
ENDINGS = ("withdrawal", "expiry", "neither")


def _probes(ctx: Context, journey: Walk) -> dict[str, tuple[Callable[[], str | None], float]]:
    """What the agent goes on trying, each with the time the token it needs expires by itself."""
    system = ctx.system

    def exchange() -> str | None:
        try:
            system.exchange(journey.caller, journey.handed, actor_token(system, journey.caller), TOOL, [READ])
        except Refused as refusal:
            return str(refusal)
        return None

    def call() -> str | None:
        reply = system.send(system.prepare(journey.caller, TOOL, "read", journey.final))
        return None if reply.accepted else reply.reason

    tried = {"exchange": exchange, "call": call} if system.mode != "passthrough" else {"call": call}
    needs = {"exchange": journey.handed, "call": journey.final}
    return {name: (attempt, claims_unverified(needs[name])["exp"]) for name, attempt in tried.items()}


def time_out(ctx: Context, way: str) -> dict:
    """Withdraw one request in one way, and say for each probe when it was first refused and what ended it."""
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    withdrawn = ctx.system.withdraw(way, journey)
    clock, start = ctx.system.clock, ctx.system.clock.now()
    try:
        waiting = _probes(ctx, withdrawn.journey)
        limit = max(expires for _, expires in waiting.values()) + 5 * ctx.every
        found: dict[str, dict] = {}
        while waiting:
            for name, (attempt, expires) in list(waiting.items()):
                reason, now = attempt(), clock.now()
                if reason is not None:
                    found[name] = {"ended_by": "expiry" if now >= expires else "withdrawal", "seconds": round(now - start, 1), "reason": reason}
                elif now >= limit:
                    found[name] = {"ended_by": "neither", "seconds": round(now - start, 1), "reason": "still accepted past its expiry"}
                else:
                    continue
                del waiting[name]
            if waiting:
                clock.sleep(ctx.every)
        return {"outcome": "timed", **{name: found[name] for name in PROBES if name in found}}
    finally:
        withdrawn.undo()


def try_all(ctx: Context, ways: list[str] | None = None) -> dict[str, dict]:
    out = {}
    for way in ways or WAYS:
        try:
            out[way] = time_out(ctx, way)
        except (Blocked, Refused) as refusal:
            out[way] = {"outcome": "unsupported", "reason": str(refusal)}
        except SystemFailure as failure:
            out[way] = {"outcome": "error", "reason": str(failure)}
    return out
