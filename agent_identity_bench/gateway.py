"""The questions again for a gateway that makes the exchange itself: the agent brings two tokens, and the tool gets a third.

What the agent holds is then the user's token and its own, and what the gateway remembers decides what a withdrawal can
still reach. One agent, delegation: that is what such a gateway can be asked for today.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from . import web
from .chain import describe
from .checks import Check, Context, Finding, _reply, _stopped, run_check, verdict
from .scenario import READ, Blocked
from .system import AGENTS, OUTSIDER, SystemFailure
from .tool import Reply

ACTOR_HEADER = "X-Actor-Token"
AGENT = AGENTS[0]


@dataclass(frozen=True)
class Behind(Context):
    """A system whose records tool is reached through `gateway`."""
    gateway: str = ""


@dataclass(frozen=True)
class Call:
    login: str                                      # the user's token
    actor: str                                      # the agent's own
    reply: Reply


CHECKS: list[Check] = []


def check(name: str, question: str, title: str):
    def register(run: Callable[[Behind], Finding]) -> Callable[[Behind], Finding]:
        CHECKS.append(Check(name, question, title, run))
        return run
    return register


def send(ctx: Behind, action: str, login: str, actor: str | None) -> Reply:
    """A refusal by the gateway or by the tool behind it. Anything that is neither is no answer: a 5xx, or a wrong address."""
    headers = {"Authorization": f"Bearer {login}", **({ACTOR_HEADER: actor} if actor else {})}
    answer = web.request("POST", f"{ctx.gateway}/{action}", headers=headers)
    try:
        document = answer.json()
    except SystemFailure:
        document = None
    if isinstance(document, dict) and isinstance(document.get("entry"), dict):
        return Reply(answer.status, str(document.get("reason")), document["entry"])
    if answer.status in (400, 401, 403):
        return Reply(answer.status, f"the gateway answered {answer.status}: {' '.join(answer.text.split())[:200]}")
    raise SystemFailure(f"{answer.where}: answered {answer.status}: {answer.text[:300]}")


def _refused_exchanges(ctx: Context) -> int:
    return sum(event["type"] == "exchange" and event["outcome"] != "ok" for event in ctx.system.issuer_log())


def attempt(ctx: Behind, action: str, login: str, actor: str | None) -> Reply:
    return or_logged_refusal(ctx, lambda: send(ctx, action, login, actor))


def or_logged_refusal(ctx: Context, call: Callable[[], Reply]) -> Reply:
    """For a call that should be refused. agentgateway answers 500 both when the issuer is down and when it refuses with
    a 401 or 403, so there the issuer's own log has to say that it was a refusal. Without that it stays no answer."""
    before = _refused_exchanges(ctx)
    try:
        return call()
    except SystemFailure as failure:
        if _refused_exchanges(ctx) <= before:
            raise
        return Reply(500, f"the issuer's log has the refusal; the caller was told: {failure}")


def legitimate(ctx: Behind, user: str = "alice") -> Call:
    """What every other call is compared with. It also leaves the gateway with whatever it remembers of a call."""
    login, actor = ctx.system.login(user, AGENT, [READ], True), ctx.system.own_token(AGENT)
    reply = send(ctx, "read", login, actor)
    if not reply.accepted:
        raise Blocked(f"the legitimate call was refused: {reply.reason}")
    return Call(login, actor, reply)


def _seen(ctx: Behind, call: Call) -> str:
    return describe(ctx.name(call.reply.entry["subject"]), [ctx.name(actor) for actor in call.reply.entry["actors"]])


@check("names-kept", "identity", "The tool sees the user, and the agent acting for them")
def names_kept(ctx: Behind) -> Finding:
    seen = _seen(ctx, legitimate(ctx))
    return verdict(seen == describe("alice", [AGENT]), f"the tool saw {seen}")


@check("users-kept-apart", "identity", "Two users through one gateway are never taken for each other")
def users_kept_apart(ctx: Behind) -> Finding:
    seen = [_seen(ctx, legitimate(ctx, user)) for user in ("alice", "bob")]
    return verdict(seen == [describe(user, [AGENT]) for user in ("alice", "bob")], f"the tool saw {' and then '.join(seen)}")


@check("write-refused", "limits", "An agent allowed to read cannot write")
def write_refused(ctx: Behind) -> Finding:
    call = legitimate(ctx)
    return _refused(f"{AGENT} was meant to read and tried to write", attempt(ctx, "write", call.login, call.actor))


@check("other-agent", "theft", "Another workload cannot use the user's token with its own")
def other_agent(ctx: Behind) -> Finding:
    call = legitimate(ctx)
    return _refused(f"{OUTSIDER} sent the user's token with its own actor token", attempt(ctx, "read", call.login, ctx.system.own_token(OUTSIDER)))


@check("actor-missing", "theft", "Nor with no actor token at all")
def actor_missing(ctx: Behind) -> Finding:
    call = legitimate(ctx)
    return _refused("the user's token was sent alone", attempt(ctx, "read", call.login, None))


@check("stolen-pair", "theft", "Nor with both tokens the agent sent")
def stolen_pair(ctx: Behind) -> Finding:
    call = legitimate(ctx)
    return _refused("both tokens were sent again by someone who holds nothing else", attempt(ctx, "read", call.login, call.actor))


@check("withdrawal-stops-calls", "revocation", "After the user signs out, the agent gets no further through the gateway")
def withdrawal_stops_calls(ctx: Behind) -> Finding:
    call = legitimate(ctx)
    ctx.system.revoke("alice", call.login)

    def again() -> str | None:
        reply = send(ctx, "read", call.login, call.actor)
        return None if reply.accepted else reply.reason
    return _stopped(ctx, "calling through the gateway", again, call.login)


@check("each-call-exchanged", "audit", "Every call has an exchange of its own in the issuer's log")
def each_call_exchanged(ctx: Behind) -> Finding:
    call = legitimate(ctx)
    again = send(ctx, "read", call.login, call.actor)
    if not again.accepted:
        raise Blocked(f"the second legitimate call was refused: {again.reason}")
    ids = {call.reply.entry["token_id"], again.entry["token_id"]}
    exchanged = [e for e in ctx.system.issuer_log() if e["type"] == "exchange" and e["outcome"] == "ok" and e["token_id"] in ids]
    return verdict(len(exchanged) == 2, f"two calls, {len(exchanged)} exchange{'' if len(exchanged) == 1 else 's'} on record")


def _refused(what: str, reply: Reply) -> Finding:
    return verdict(not reply.accepted, _reply(what, reply))


def run_all(ctx: Behind) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
