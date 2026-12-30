"""Who may call an MCP server through a gateway that asks for a certificate, and compares it with the token in one of two places.

The gateway hands nothing on, as it does unless told otherwise, so what it lets through is all there is: the server behind it takes
whatever comes. The agent holds one token for the server, and the outsider has a copy of it and a certificate of its own.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import mcp, web
from .callers import BEFORE_THE_END, WATCHED, Platform
from .checks import Check, Finding, Skip, into, run_check, verdict
from .credentials import claims
from .gateway import AGENT
from .mcp_checks import Front, Held, held, told_where
from .mcp_client import NotOpened, Stream, judged, post, tool_call, tools
from .scenario import Blocked
from .system import OUTSIDER, SystemFailure
from .tool import Reply

DOORS = {
    "open": "asks nobody",
    "known": "wants a certificate of the platform's, whoever has it",
    "tools": "the same, and compares it with the token where it decides about tools",
    "route": "the same, and compares it with the token before it looks at MCP, with connections limited to a minute",
}
QUESTIONS = {
    "door": "Who gets as far as the MCP server?",
    "sent": "Can another workload use the agent's token?",
    "time": "How long does an open stream count?",
}


@dataclass(frozen=True)
class Door(Front):
    """An MCP server behind a gateway set up as one of DOORS, and the platform that says who its callers are."""
    hands_on: str = "nothing"
    platform: Platform | None = None
    door: str = "open"

    def caller(self, agent: str | None = AGENT) -> web.Browser:
        """A client that shows what the platform gave `agent`, or nothing. It wants to see the gateway's certificate too."""
        if self.door == "open":
            return web.Browser()
        return web.Browser(authority=self.platform.authority(), identity=agent and self.platform.credential(agent))


CHECKS: list[Check] = []
check = into(CHECKS)


def _call(ctx: Door, agent: str | None, has: Held) -> Reply:
    """To be turned away at the handshake is a refusal like any other."""
    try:
        return judged(post(ctx.url, tool_call("read"), has.token, browser=ctx.caller(agent)))
    except web.TlsRefused as refusal:
        return Reply(0, f"the gateway ended the handshake: {refusal.alert}")


def _listed(ctx: Door, agent: str, has: Held) -> list[str] | Reply:
    return tools(post(ctx.url, mcp.request("tools/list", {}), has.token, browser=ctx.caller(agent)))


def _legitimate(ctx: Door) -> Held:
    has = held(ctx)
    reply = _call(ctx, AGENT, has)
    if not reply.accepted:
        raise Blocked(f"the legitimate call was refused: {reply.reason}")
    return has


def _turned_away(what: str, reply: Reply) -> Finding:
    return verdict(not reply.accepted, f"{what}: {'accepted' if reply.accepted else f'refused ({reply.reason})'}")


def _as_itself(ctx: Door) -> str:
    return f"{OUTSIDER}, {'not asked who it is' if ctx.door == 'open' else 'with its own certificate'},"


# --- at the door ------------------------------------------------------------------------------------------------------

@check("agent-served", "door", "The agent lists the tools, calls one and hears of changes")
def agent_served(ctx: Door) -> Finding:
    has = _legitimate(ctx)
    names = _listed(ctx, AGENT, has)
    if isinstance(names, Reply):
        return verdict(False, f"a call went through, and the list of tools did not: {names.reason}")
    try:
        with Stream(ctx.url, has.token, patience=ctx.patience, browser=ctx.caller()) as stream:
            end = stream.ended()
    except NotOpened as refused:
        return verdict(False, f"a call went through, and a stream did not: {refused.reply.reason}")
    return verdict("read" in names and end is None, f"it called read, was told of {' and '.join(names) or 'no tools'}, and "
                                                    + ("heard of a change" if end is None else f"heard of no change: {end}"))


@check("no-certificate", "door", "Nobody gets in without a certificate")
def no_certificate(ctx: Door) -> Finding:
    has = _legitimate(ctx)
    return _turned_away("the agent's token was sent by a caller that showed no certificate", _call(ctx, None, has))


@check("told-where", "door", "An agent without a token is told where to get one")
def told_where_to_sign_in(ctx: Door) -> Finding:
    return told_where(ctx.url, ctx.caller(), _legitimate(ctx).token)


# --- with the agent's token -------------------------------------------------------------------------------------------

@check("stolen-call", "sent", "Another workload cannot call a tool with the agent's token")
def stolen_call(ctx: Door) -> Finding:
    has = _legitimate(ctx)
    return _turned_away(f"{_as_itself(ctx)} called read with the agent's token", _call(ctx, OUTSIDER, has))


@check("stolen-list", "sent", "Nor find out which tools there are")
def stolen_list(ctx: Door) -> Finding:
    has = _legitimate(ctx)
    names = _listed(ctx, OUTSIDER, has)
    what = f"{_as_itself(ctx)} asked for the list of tools with the agent's token"
    if isinstance(names, Reply):
        return _turned_away(what, names)
    return verdict(not names, f"{what}, and was told of {' and '.join(names) or 'none'}")


@check("stolen-stream", "sent", "Nor open a stream")
def stolen_stream(ctx: Door) -> Finding:
    has = _legitimate(ctx)
    what = f"{_as_itself(ctx)} opened a stream with the agent's token"
    try:
        with Stream(ctx.url, has.token, patience=ctx.patience, browser=ctx.caller(OUTSIDER)) as stream:
            end = stream.ended()
    except NotOpened as refused:
        return _turned_away(what, refused.reply)
    if end is not None:
        raise SystemFailure(f"{what}, and nothing says whether it was let in: {end}")
    return verdict(False, f"{what}, and heard of a change")


# --- as time goes by --------------------------------------------------------------------------------------------------

@check("stream-ends", "time", "An open stream ends with the certificate it was opened with")
def stream_ends(ctx: Door) -> Finding:
    if ctx.door == "open":
        raise Skip("nothing here looks at a certificate")
    clock, identity = ctx.system.clock, ctx.platform.credential(AGENT)
    until = claims(identity)["exp"]
    clock.sleep(max(until - BEFORE_THE_END - clock.now(), 0))
    has = _legitimate(ctx)                          # a token of now, though nothing here ends a stream with its token
    browser = web.Browser(authority=ctx.platform.authority(), identity=identity)
    what = f"one opened {BEFORE_THE_END:.0f} s before the certificate's end"
    with Stream(ctx.url, has.token, patience=ctx.patience, browser=browser) as stream:
        while (end := stream.ended()) is None and clock.now() <= until + WATCHED:
            clock.sleep(ctx.every)
        after = round(clock.now() - until, 1)
    if end is None:
        return verdict(False, f"{what} still delivered {WATCHED:.0f} s after it")
    if after < 0:
        raise Blocked(f"{what} was over {-after:g} s before it already, for another reason: {end}")
    return verdict(after <= ctx.objective, f"{what} delivered until {after:g} s after it ({end}); the objective is {ctx.objective:g} s", after)


# ----------------------------------------------------------------------------------------------------------------------

def run_all(ctx: Door) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
