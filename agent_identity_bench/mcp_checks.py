"""The questions for a gateway in front of an MCP server, asked in MCP.

A gateway that checks the token itself has to decide what the server behind it is told, and that decides what the server
can still know and refuse. HANDS_ON names the choices. One agent, delegation, bearer tokens: what MCP clients hold.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from . import mcp, web
from .chain import describe
from .checks import Check, Context, Finding, _reply, _stopped, _until_refused, into, run_check, verdict
from .gateway import ACTOR_HEADER, AGENT, or_logged_refusal
from .jose import claims_unverified
from .mcp_client import Stream, judged, post, tool_call
from .scenario import READ, Blocked
from .system import OTHER_TOOL, TOOL, SystemFailure
from .tool import Reply, audiences, scope_for

HANDS_ON = {
    "nothing": "the gateway checks the token and keeps it; the server takes whatever comes through the gateway",
    "same": "the gateway checks the token and passes it on; the agent had exchanged it for one made for the server",
    "exchanged": "the gateway exchanges the user's token and the agent's own for one made for the server",
}
LATE = 90.0                                         # seconds past its expiry that a token is tried for


@dataclass(frozen=True)
class Front(Context):
    """A system whose records tool is an MCP server, reached through the gateway's endpoint at `url`."""
    url: str = ""
    hands_on: str = "same"
    patience: float = 5.0                           # seconds without a notification that make an open stream a dead one


@dataclass(frozen=True)
class Held:
    """What the agent has in hand to call with."""
    login: str                                      # the user's token
    token: str                                      # the one it sends
    extra: dict[str, str] = field(default_factory=dict)


CHECKS: list[Check] = []
check = into(CHECKS)


def held(ctx: Front, user: str = "alice") -> Held:
    login, actor = ctx.system.login(user, AGENT, [READ], True), ctx.system.own_token(AGENT)
    if ctx.hands_on == "exchanged":
        return Held(login, login, {ACTOR_HEADER: actor})
    return Held(login, ctx.system.exchange(AGENT, login, actor, TOOL, [READ]))


def call(ctx: Front, name: str, has: Held, extra: dict[str, str] | None = None) -> Reply:
    return judged(post(ctx.url, tool_call(name), has.token, {**has.extra, **(extra or {})}))


def attempt(ctx: Front, name: str, has: Held, extra: dict[str, str] | None = None) -> Reply:
    return or_logged_refusal(ctx, lambda: call(ctx, name, has, extra))


def legitimate(ctx: Front, user: str = "alice") -> tuple[Held, Reply]:
    has = held(ctx, user)
    reply = call(ctx, "read", has)
    if not reply.accepted:
        raise Blocked(f"the legitimate call was refused: {reply.reason}")
    return has, reply


def _seen(ctx: Front, reply: Reply) -> str:
    return describe(ctx.name(reply.entry["subject"]), [ctx.name(actor) for actor in reply.entry["actors"]])


def _refused(what: str, reply: Reply) -> Finding:
    return verdict(not reply.accepted, _reply(what, reply))


# --- identity ---------------------------------------------------------------------------------------------------------

@check("names-kept", "identity", "The server sees the user, and the agent acting for them")
def names_kept(ctx: Front) -> Finding:
    seen = _seen(ctx, legitimate(ctx)[1])
    return verdict(seen == describe("alice", [AGENT]), f"the server saw {seen}")


@check("users-kept-apart", "identity", "Two users through one gateway are never taken for each other")
def users_kept_apart(ctx: Front) -> Finding:
    seen = [_seen(ctx, legitimate(ctx, user)[1]) for user in ("alice", "bob")]
    return verdict(seen == [describe(user, [AGENT]) for user in ("alice", "bob")], f"the server saw {' and then '.join(seen)}")


# --- limits -----------------------------------------------------------------------------------------------------------

@check("write-refused", "limits", "An agent allowed to read cannot call the tool that writes")
def write_refused(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    return _refused(f"{AGENT} was meant to read and called write", attempt(ctx, "write", has))


@check("headers-match", "limits", "A call whose header names another tool than its body is refused")
def headers_match(ctx: Front) -> Finding:
    """The body asks for what the token allows, so a refusal is about the header and nothing else."""
    has, _ = legitimate(ctx)
    return _refused("the header said write and the body read", attempt(ctx, "read", has, {mcp.NAME: "write"}))


# --- theft ------------------------------------------------------------------------------------------------------------

@check("no-token", "theft", "A call without a token gets a 401 that says where to get one")
def no_token(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    return told_where(ctx.url, web.Browser(), has.token)


def told_where(url: str, browser: web.Browser, token: str) -> Finding:
    """Whether a client that comes without a token learns where to get one, and it is where `token` came from."""
    answer = post(url, tool_call("read"), None, browser=browser)
    if judged(answer).status != 401:
        return verdict(False, f"a call without a token was answered with {answer.status}")
    where = mcp.challenge(answer.headers.get_all("WWW-Authenticate") or []).get("resource_metadata")
    if not where:
        return verdict(False, "refused with a 401 that does not say where the metadata is")
    metadata = browser.request("GET", where)
    try:
        listed = metadata.json()
    except SystemFailure:
        listed = None
    servers = listed.get("authorization_servers") if metadata.status == 200 and isinstance(listed, dict) else None
    issuer = claims_unverified(token).get("iss")
    return verdict(isinstance(servers, list) and issuer in servers, f"refused with a 401 whose metadata names {servers or 'no issuer'}; "
                                                                    f"the token came from {issuer}")


@check("token-in-address", "theft", "A token in the address is not accepted")
def token_in_address(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    answer = post(f"{ctx.url}?access_token={has.token}", tool_call("read"), None, has.extra)
    return _refused("the token was sent as a query parameter", judged(answer))


@check("other-audience", "theft", "A token made for someone else is not accepted")
def other_audience(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    if ctx.hands_on == "exchanged":                 # this gateway takes tokens made for the agent, so one for the server is wrong
        right, wrong = AGENT, ctx.system.exchange(AGENT, has.login, ctx.system.own_token(AGENT), TOOL, [READ])
    else:                                           # the user's own token; an issuer may name every tool its scope reaches
        right, wrong = TOOL, ctx.system.login("alice", AGENT, [scope_for(OTHER_TOOL, "read")], True)
    made_for = sorted(audiences(claims_unverified(wrong)))           # Keycloak names them in no fixed order
    if right in made_for:
        raise SystemFailure(f"the token to try was made for {' and '.join(made_for)}, which is no wrong audience here")
    return _refused(f"a token made for {' and '.join(made_for) or 'nobody'} was sent", attempt(ctx, "read", Held(has.login, wrong, has.extra)))


@check("stolen-token", "theft", "What the agent sent does not work for whoever copied it")
def stolen_token(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    return _refused("the same request was sent again by someone who holds nothing else", attempt(ctx, "read", has))


@check("token-kept-back", "theft", "The server is not handed the token the agent sent")
def token_kept_back(ctx: Front) -> Finding:
    has, reply = legitimate(ctx)
    sent, got = claims_unverified(has.token)["jti"], reply.entry["token_id"]
    return verdict(got != sent, "the server was handed " + ("no token" if got is None else "the same token" if got == sent else "another one"))


# --- revocation -------------------------------------------------------------------------------------------------------

@check("withdrawal-stops-calls", "revocation", "After the user signs out, the agent's calls are refused")
def withdrawal_stops_calls(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    ctx.system.revoke("alice", has.login)
    return _stopped(ctx, "calling through the gateway", lambda: _why_refused(ctx, has), has.token)


@check("withdrawal-ends-stream", "revocation", "After the user signs out, a stream that is open is closed")
def withdrawal_ends_stream(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    with Stream(ctx.url, has.token, has.extra, ctx.patience) as stream:
        if (end := stream.ended()) is not None:
            raise Blocked(f"the stream was over before the user signed out: {end}")
        ctx.system.revoke("alice", has.login)
        return _stopped(ctx, "the open stream", stream.ended, has.token)


@check("expiry-stops-calls", "revocation", "A token stops working when it expires")
def expiry_stops_calls(ctx: Front) -> Finding:
    has, _ = legitimate(ctx)
    clock = ctx.system.clock
    clock.sleep(max(claims_unverified(has.token)["exp"] - clock.now(), 0))
    seconds, reason = _until_refused(ctx, lambda: _why_refused(ctx, has), LATE)
    if seconds is None:
        return verdict(False, f"the token still worked {LATE:g} s after it expired")
    return verdict(seconds <= ctx.objective, f"the token was refused {seconds:g} s after it expired ({reason}); "
                                             f"the objective is {ctx.objective:g} s", seconds)


def _why_refused(ctx: Front, has: Held) -> str | None:
    reply = attempt(ctx, "read", has)
    return None if reply.accepted else reply.reason


# --- audit ------------------------------------------------------------------------------------------------------------

@check("call-traceable", "audit", "The call in the server's log leads to a token in the issuer's log")
def call_traceable(ctx: Front) -> Finding:
    entry = legitimate(ctx)[1].entry
    if entry["token_id"] is None:
        return verdict(False, "the server logged a call and no token")
    known = any(event["token_id"] == entry["token_id"] and event["outcome"] == "ok" for event in ctx.system.issuer_log())
    return verdict(known, f"the token the server logged is {'' if known else 'not '}in the issuer's log")


def run_all(ctx: Front) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
