"""Who may call the gateway: the questions that gateway.py leaves open, for whoever holds the two tokens an agent sends is the
agent there. Here the gateway can ask for a certificate of the caller's platform, and compare it with the token.

A certificate is looked at when a connection is opened, and a token with every request. So this is also about time: how long a
caller goes on counting once it was let in, and what it notices when the platform changes the key it signs with.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from . import certificate, web
from .chain import describe
from .checks import Check, Finding, Skip, into, run_check, verdict
from .cluster import Step
from .credentials import X509, claims, signer, subject
from .gateway import AGENT, Behind, Call, seen_by_tool, send
from .jose import PrivateKey, claims_unverified
from .scenario import READ, Blocked
from .system import OUTSIDER, SystemFailure
from .tool import Reply

DOORS = {
    "open": "asks nobody",
    "known": "wants a certificate of the platform's, whoever has it",
    "matched": "wants the certificate of the agent whose token came with it",
    "strict": "the same, with connections limited to a minute and the caller in the log",
}
QUESTIONS = {
    "door": "Who gets as far as the gateway?",
    "sent": "Can somebody else use what the agent sends?",
    "time": "How long does a caller count, once it was let in?",
    "record": "Can the log show who called?",
}
BEFORE_THE_END = 10.0                               # seconds a certificate has left when the connection is opened that is to outlive it
WATCHED = 120.0                                     # seconds that connection is used for after the certificate's end
PUBLISHED_WITHIN = 60.0
SETTLED = 30.0                                      # between a key being published and used; SPIRE itself leaves hours (docs/facts.md)
AFTERWARDS = 30.0                                   # how long the agent goes on calling once both ends have a certificate of the new key
TOKENS_LEFT = 15.0                                  # seconds: tokens closer to their end than this are replaced first


class Platform(Protocol):
    def credential(self, agent: str) -> str:
        """The certificate and the key `agent` has right now, in PEM."""

    def authority(self) -> str:
        """The authorities its certificates are to be checked by, in PEM."""

    def published(self) -> set[str]:
        """The names of the keys of those."""

    def take(self, step: str) -> Step:
        """`prepare` a new key and `activate` it, or fetch the gateway's `log`."""


@dataclass
class _Kept:
    aged: Aged | Exception | None = None


@dataclass(frozen=True)
class Callers(Behind):
    """A gateway set up as one of DOORS, and the platform that says who its callers are."""
    platform: Platform | None = None
    door: str = "open"
    kept: _Kept = field(default_factory=_Kept)

    def identity(self, agent: str = AGENT) -> str | None:
        return None if self.door == "open" else self.platform.credential(agent)

    def connect(self, identity: str | None) -> web.Connection:
        """As a caller should: it wants to see the gateway's certificate as well, where there is one."""
        return web.Connection(self.gateway, None if self.door == "open" else self.platform.authority(), identity)


CHECKS: list[Check] = []


check = into(CHECKS)


def needs_certificate(ctx: Callers, why: str = "nothing here looks at a certificate") -> None:
    if ctx.door == "open":
        raise Skip(why)


def _tokens(ctx: Callers) -> tuple[str, str]:
    """The user's token, which lets the agent act, and the agent's own."""
    return ctx.system.login("alice", AGENT, [READ], True), ctx.system.own_token(AGENT)


def attempt(ctx: Callers, identity: str | None, login: str, actor: str) -> Reply:
    """One call over a connection of its own. To be turned away at the handshake is a refusal like any other."""
    try:
        with ctx.connect(identity) as connection:
            return send(ctx, "read", login, actor, connection.request)
    except web.TlsRefused as refusal:
        return Reply(0, f"the gateway ended the handshake: {refusal.alert}")


def legitimate(ctx: Callers) -> Call:
    """The agent with what is its own, which is what every other caller is compared with."""
    login, actor = _tokens(ctx)
    reply = attempt(ctx, ctx.identity(), login, actor)
    if not reply.accepted:
        raise Blocked(f"the legitimate call was refused: {reply.reason}")
    return Call(login, actor, reply)


def _turned_away(what: str, reply: Reply) -> Finding:
    return verdict(not reply.accepted, f"{what}: {'accepted' if reply.accepted else f'refused ({reply.reason})'}")


# --- at the door ------------------------------------------------------------------------------------------------------

@check("agent-calls", "door", "The agent gets through, and the tool sees it acting for the user")
def agent_calls(ctx: Callers) -> Finding:
    seen = seen_by_tool(ctx, legitimate(ctx))
    return verdict(seen == describe("alice", [AGENT]), f"the tool saw {seen}")


@check("gateway-proven", "door", "The agent can tell that it is the gateway it gives its tokens to")
def gateway_proven(ctx: Callers) -> Finding:
    legitimate(ctx)
    with ctx.connect(ctx.identity()) as connection:
        shown = connection.server
    if shown is None:
        return verdict(False, "whoever answers at that address is given both tokens, and showed nothing")
    said = certificate.read(shown)
    return verdict(True, f"it showed a certificate for {', '.join((*said.dns_names, *said.uris))}, from an authority the agent knows")


@check("no-certificate", "door", "Nobody gets in without a certificate")
def no_certificate(ctx: Callers) -> Finding:
    call = legitimate(ctx)
    return _turned_away("both tokens were sent by a caller that showed no certificate", attempt(ctx, None, call.login, call.actor))


@check("forged-certificate", "door", "Nor with one the caller made itself")
def forged_certificate(ctx: Callers) -> Finding:
    needs_certificate(ctx)
    call, key = legitimate(ctx), PrivateKey.generate()
    made = certificate.forged(ctx.identity(), key) + certificate.private_key(key)
    return _turned_away("both tokens were sent with the agent's certificate made again for another key", attempt(ctx, made, call.login, call.actor))


# --- with what the agent sent -----------------------------------------------------------------------------------------

@check("stolen-pair", "sent", "Another workload cannot use both tokens the agent sent")
def stolen_pair(ctx: Callers) -> Finding:
    call = legitimate(ctx)
    how = "and was not asked who it is" if ctx.door == "open" else "with its own certificate"
    return _turned_away(f"{OUTSIDER} sent both of the agent's tokens {how}", attempt(ctx, ctx.identity(OUTSIDER), call.login, call.actor))


@check("copied-certificate", "sent", "Nor with a copy of the agent's certificate and its key")
def copied_certificate(ctx: Callers) -> Finding:
    needs_certificate(ctx, "there is no certificate to copy")
    call, identity = legitimate(ctx), ctx.identity()        # which the checks have in another pod than the agent's
    reply = attempt(ctx, identity, call.login, call.actor)
    left = claims(identity)["exp"] - ctx.system.clock.now()
    return _turned_away(f"both tokens were sent from another pod with the agent's certificate and key, which count for another {left:.0f} s", reply)


# --- as time goes by --------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Aged:
    """What became of a certificate past its end: of a new connection with it, and of one that was open."""
    reopened: Reply
    seconds: float | None                           # from the certificate's end until the open one was, or None if it was not;
                                                    # below zero, something else had ended it by then
    reason: str


class _Fresh:
    """The agent's two tokens, replaced before they run out: what is asked about here is not their end."""

    def __init__(self, ctx: Callers) -> None:
        self._ctx, self._held = ctx, ("", "")

    def __call__(self) -> tuple[str, str]:
        if not all(self._held) or min(claims_unverified(one)["exp"] for one in self._held) - self._ctx.system.clock.now() < TOKENS_LEFT:
            self._held = _tokens(self._ctx)
        return self._held


def _aged(ctx: Callers) -> Aged:
    """Waits for a certificate to end, once for both checks about it."""
    if ctx.kept.aged is None:
        try:
            ctx.kept.aged = _outlive(ctx)
        except (Blocked, SystemFailure) as exc:
            ctx.kept.aged = exc
    if isinstance(ctx.kept.aged, Exception):
        raise ctx.kept.aged
    return ctx.kept.aged


def _outlive(ctx: Callers) -> Aged:
    clock, tokens, identity = ctx.system.clock, _Fresh(ctx), ctx.identity()
    end = claims(identity)["exp"]
    clock.sleep(max(end - BEFORE_THE_END - clock.now(), 0))
    tokens()                                        # signing the user in takes a moment, and there are not many left
    reopened = None
    with ctx.connect(identity) as connection:
        first = send(ctx, "read", *tokens(), connection.request)
        if not first.accepted:
            raise Blocked(f"the legitimate call was refused: {first.reason}")
        while True:
            clock.sleep(ctx.every)
            if reopened is None and clock.now() > end + 1:          # a certificate counts to the end of its last second
                reopened = attempt(ctx, identity, *tokens())
            after = clock.now() - end
            try:
                reply = send(ctx, "read", *tokens(), connection.request)
            except web.Ended as ended:
                reply = Reply(0, ended.why)
            if not reply.accepted or after > WATCHED:
                break
        if reopened is None:
            clock.sleep(max(end + 2 - clock.now(), 0))
            reopened = attempt(ctx, identity, *tokens())
    return Aged(reopened, None if reply.accepted else round(after, 1), reply.reason)


@check("expired-certificate", "time", "A certificate that has ended opens no connection")
def expired_certificate(ctx: Callers) -> Finding:
    needs_certificate(ctx)
    return _turned_away("a connection was opened with a certificate that had just ended", _aged(ctx).reopened)


@check("connection-ends", "time", "And a connection that is open ends with the certificate it was opened with")
def connection_ends(ctx: Callers) -> Finding:
    needs_certificate(ctx)
    aged = _aged(ctx)
    what = f"one opened {BEFORE_THE_END:.0f} s before the certificate's end"
    if aged.seconds is None:
        return verdict(False, f"{what} was still good for calls {WATCHED:.0f} s after it")
    if aged.seconds < 0:
        raise Blocked(f"{what} was over {-aged.seconds:g} s before it already, for another reason: {aged.reason}")
    return verdict(aged.seconds <= ctx.objective, f"{what} was good for calls until {aged.seconds:g} s after it ({aged.reason}); "
                                                  f"the objective is {ctx.objective:g} s", aged.seconds)


@check("new-key", "time", "The platform changes its key, and the agent is never turned away")
def new_key(ctx: Callers) -> Finding:
    needs_certificate(ctx)
    clock, tokens = ctx.system.clock, _Fresh(ctx)
    legitimate(ctx)
    key = _prepared(ctx)
    clock.sleep(SETTLED)
    since = ctx.platform.take("activate").at
    until, renewed, tried, refused = clock.now() + _life(ctx.identity()) + AFTERWARDS, {}, 0, []
    while clock.now() < until:
        identity, held = ctx.identity(), tokens()
        after = max(clock.now() - since, 0)
        try:
            with ctx.connect(identity) as connection:
                shown = {"the agent": identity, "the gateway": connection.server}
                reply = send(ctx, "read", *held, connection.request)
        except web.TlsRefused as refusal:
            shown, reply = {"the agent": identity}, Reply(0, f"the gateway ended the handshake: {refusal.alert}")
        tried += 1
        if not reply.accepted:
            refused.append((after, reply.reason))
        for who, one in shown.items():
            if who not in renewed and signer(one) == key:
                renewed[who] = after
        if len(renewed) == 2 and until > clock.now() + AFTERWARDS:
            until = clock.now() + AFTERWARDS
        clock.sleep(ctx.every)
    if "the agent" not in renewed:
        raise SystemFailure("the platform never handed out a certificate signed with the new key")
    when = " and ".join(f"{who} {f'had one of the new key after {renewed[who]:.0f} s' if who in renewed else 'never had one of the new key'}"
                        for who in ("the agent", "the gateway"))
    turned = f"{len(refused)} were refused, the first after {refused[0][0]:.0f} s ({refused[0][1]})" if refused else "none was refused"
    return verdict(not refused and "the gateway" in renewed, f"{tried} calls, {turned}; {when}")


def _prepared(ctx: Callers) -> str:
    """The name of the new key, once it can be found where everybody looks for it."""
    step, clock = ctx.platform.take("prepare"), ctx.system.clock
    if not step.said:
        raise SystemFailure("the platform prepared no new key")
    while step.said not in ctx.platform.published():
        if clock.now() >= step.at + PUBLISHED_WITHIN:
            raise SystemFailure(f"the new key was not published within {PUBLISHED_WITHIN:.0f} s")
        clock.sleep(ctx.every)
    return step.said


def _life(credential: str) -> float:
    said = claims(credential)
    return said["exp"] - said["iat"]


# --- on record --------------------------------------------------------------------------------------------------------

@check("caller-logged", "record", "The gateway's log names the workload that called")
def caller_logged(ctx: Callers) -> Finding:
    login, actor = _tokens(ctx)
    with ctx.connect(ctx.identity()) as connection:
        address, reply = connection.address, send(ctx, "read", login, actor, connection.request)
    if not reply.accepted:
        raise Blocked(f"the legitimate call was refused: {reply.reason}")
    its = [line for line in ctx.platform.take("log").said.splitlines() if re.search(rf"(?<![\d.]){re.escape(address)}(?!\d)", line)]
    if not its:
        raise SystemFailure(f"the gateway's log has no line about the call from {address}")
    named = any(re.search(rf"{re.escape(subject(X509, AGENT))}(?![\w./-])", line) for line in its)
    return verdict(named, f"the line about the call from {address} " + (f"names {subject(X509, AGENT)}" if named else "has the address, and not whose it is"))


# ----------------------------------------------------------------------------------------------------------------------

def run_all(ctx: Callers) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
