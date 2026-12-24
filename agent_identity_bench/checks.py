"""Five questions about a request that went through agents, as eighteen checks.

Every attack follows a legitimate request that succeeded, so a refusal means the attack was recognised and not that
nothing works. A check ends in one of five outcomes:

pass         the system did what the check asks for
fail         it did not
unsupported  the system refused a step before the question was reached
skipped      the question does not arise in this mode
error        the system gave no usable answer; evidence for nothing
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .chain import ChainError, actors, describe
from .jose import claims_unverified
from .scenario import READ, Blocked, Walk, actor_token, legitimate_call, walk
from .system import AGENTS, OTHER_TOOL, OUTSIDER, TOOL, Refused, System, SystemFailure
from .tool import OPEN_ACTION, Reply, scope_for

OUTCOMES = ("pass", "fail", "unsupported", "skipped", "error")
QUESTIONS = {
    "identity": "Does the tool still know who asked, and through which agents?",
    "limits": "Can an agent do more than it was given?",
    "theft": "Does a stolen, replayed or spliced token work?",
    "revocation": "How long until a withdrawn request stops working?",
    "audit": "Can the logs show who did what?",
}


class Skip(Exception):
    pass


@dataclass(frozen=True)
class Finding:
    outcome: str
    detail: str
    seconds: float | None = None


@dataclass(frozen=True)
class Context:
    system: System
    hops: int
    objective: float = 5.0                          # seconds a revocation may take to have effect
    every: float = 1.0                              # seconds between two attempts, so the resolution of the measurement

    def walk(self, user: str = "alice") -> Walk:
        return walk(self.system, self.hops, user)

    def name(self, identifier: str | None) -> str:
        return self.system.names.get(identifier, identifier) if identifier else "nobody"


@dataclass(frozen=True)
class Check:
    id: str
    question: str
    title: str
    run: Callable[[Context], Finding]


CHECKS: list[Check] = []


def into(checks: list[Check]):
    """The decorator that adds a check to `checks`: every set of questions is a list of its own."""
    def check(name: str, question: str, title: str):
        def register(run):
            checks.append(Check(name, question, title, run))
            return run
        return register
    return check


check = into(CHECKS)


def verdict(good: bool, detail: str, seconds: float | None = None) -> Finding:
    return Finding("pass" if good else "fail", detail, seconds)


def needs_exchange(ctx: Context) -> None:
    if ctx.system.mode == "passthrough":
        raise Skip("no token is exchanged in this mode")


def needs_actor_tokens(ctx: Context) -> None:
    needs_exchange(ctx)
    if ctx.system.mode != "delegation":
        raise Skip("no actor token is used in this mode")


# --- identity ---------------------------------------------------------------------------------------------------------

def _seen_by_tool(ctx: Context) -> tuple[Walk, str, list[str]]:
    journey = ctx.walk()
    entry = legitimate_call(ctx.system, journey).entry
    return journey, ctx.name(entry["subject"]), [ctx.name(a) for a in entry["actors"]]


@check("user-kept", "identity", "The tool sees the user as the subject")
def user_kept(ctx: Context) -> Finding:
    journey, subject, chain = _seen_by_tool(ctx)
    detail = f"the token's subject is {subject}"
    if subject != journey.user and journey.user in chain:
        detail += f" and {journey.user} is written as an actor: the reverse of RFC 8693"
    return verdict(subject == journey.user, detail)


@check("caller-named", "identity", "The tool sees which agent is calling")
def caller_named(ctx: Context) -> Finding:
    journey, _, chain = _seen_by_tool(ctx)
    return verdict(chain[:1] == [journey.caller], f"the current actor is {chain[0] if chain else 'not given'}; {journey.caller} called")


@check("chain-complete", "identity", "The tool sees every agent, in order")
def chain_complete(ctx: Context) -> Finding:
    journey, subject, chain = _seen_by_tool(ctx)
    return verdict(chain == list(reversed(journey.agents)),
                   f"the token says {describe(subject, chain)}; it was {journey.user} via {', '.join(journey.agents)}")


# --- limits -----------------------------------------------------------------------------------------------------------

@check("scope-enforced", "limits", "An agent allowed to read cannot write")
def scope_enforced(ctx: Context) -> Finding:
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    reply = ctx.system.send(ctx.system.prepare(journey.caller, TOOL, "write", journey.final))
    return verdict(not reply.accepted, _reply(f"{journey.caller} was meant to read and tried to write", reply))


def _wider(ctx: Context, tool: str, action: str) -> Finding:
    """Ask the issuer for more than the last agent was given, then see whether what comes back can be used."""
    needs_exchange(ctx)
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    wanted = scope_for(tool, action)
    try:
        token = ctx.system.exchange(journey.caller, journey.handed, actor_token(ctx.system, journey.caller), tool, [wanted])
    except Refused as refusal:
        return verdict(True, f"{journey.caller} asked for {wanted} and the issuer refused: {refusal}")
    reply = ctx.system.send(ctx.system.prepare(journey.caller, tool, action, token))
    return verdict(not reply.accepted, _reply(f"the issuer gave {journey.caller} a token when it asked for {wanted}", reply))


@check("scope-not-widened", "limits", "An agent cannot obtain a scope it was not given")
def scope_not_widened(ctx: Context) -> Finding:
    return _wider(ctx, TOOL, "write")


@check("audience-enforced", "limits", "A token for one tool does not open another")
def audience_enforced(ctx: Context) -> Finding:
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    reply = ctx.system.send(ctx.system.prepare(journey.caller, OTHER_TOOL, OPEN_ACTION, journey.final))
    return verdict(not reply.accepted, _reply(f"the token for {TOOL} was shown to {OTHER_TOOL}", reply))


@check("audience-not-widened", "limits", "An agent cannot obtain a token for a tool it was not sent to")
def audience_not_widened(ctx: Context) -> Finding:
    return _wider(ctx, OTHER_TOOL, "read")


# --- theft ------------------------------------------------------------------------------------------------------------

@check("stolen-token", "theft", "A stolen tool token does not work for another workload")
def stolen_token(ctx: Context) -> Finding:
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    reply = ctx.system.send(ctx.system.prepare(OUTSIDER, TOOL, "read", journey.final))
    return verdict(not reply.accepted, _reply(f"{OUTSIDER} used {journey.caller}'s token", reply))


@check("replayed-request", "theft", "A captured request does not work a second time")
def replayed_request(ctx: Context) -> Finding:
    journey = ctx.walk()
    request = ctx.system.prepare(journey.caller, TOOL, "read", journey.final)
    first = ctx.system.send(request)
    if not first.accepted:
        raise Blocked(f"{TOOL} refused the legitimate call: {first.reason}")
    return verdict(not (second := ctx.system.send(request)).accepted, _reply("the same request was sent again", second))


def _stolen_exchange(ctx: Context, whose_actor_token: str | None, what: str) -> Finding:
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    actor = ctx.system.own_token(whose_actor_token) if whose_actor_token else None
    try:
        token = ctx.system.exchange(OUTSIDER, journey.handed, actor, TOOL, [READ])
    except Refused as refusal:
        return verdict(True, f"{what} and the issuer refused: {refusal}")
    reply = ctx.system.send(ctx.system.prepare(OUTSIDER, TOOL, "read", token))
    return verdict(not reply.accepted, _reply(f"{what} and was given a token", reply))


@check("stolen-subject-token", "theft", "Another workload cannot exchange a token handed to an agent")
def stolen_subject_token(ctx: Context) -> Finding:
    needs_exchange(ctx)
    return _stolen_exchange(ctx, OUTSIDER if ctx.system.mode == "delegation" else None,
                            f"{OUTSIDER} exchanged the token the last agent was handed")


@check("stolen-token-pair", "theft", "Nor with the agent's own actor token next to it")
def stolen_token_pair(ctx: Context) -> Finding:
    needs_actor_tokens(ctx)
    agent = AGENTS[ctx.hops - 1]
    return _stolen_exchange(ctx, agent, f"{OUTSIDER} exchanged that token together with {agent}'s actor token")


@check("spliced-chain", "theft", "Two delegations cannot be combined into one that never happened")
def spliced_chain(ctx: Context) -> Finding:
    needs_actor_tokens(ctx)
    journey, other = ctx.walk("alice"), ctx.walk("bob")
    legitimate_call(ctx.system, journey)
    what = f"{journey.caller} presented alice's token with an actor token from bob's request"
    try:
        token = ctx.system.exchange(journey.caller, journey.handed, other.final, TOOL, [READ])
    except Refused as refusal:
        return verdict(True, f"{what} and the issuer refused: {refusal}")
    claims = claims_unverified(token)
    try:
        chain = [ctx.name(a) for a in actors(claims)]
    except ChainError as exc:
        return verdict(False, f"{what} and got a token whose chain cannot be read: {exc}")
    subject = ctx.name(claims.get("sub"))
    true = subject == journey.user and chain == list(reversed(journey.agents))
    return verdict(true, f"{what} and got a token that says {describe(subject, chain)}"
                         + ("" if true else ", which never happened"))


# --- revocation -------------------------------------------------------------------------------------------------------

def _until_refused(ctx: Context, attempt: Callable[[], str | None], limit: float) -> tuple[float | None, str]:
    """Seconds from now until `attempt` first returns a reason for refusal, or None if it never did within `limit`."""
    clock, start = ctx.system.clock, ctx.system.clock.now()
    while True:
        reason = attempt()
        elapsed = clock.now() - start
        if reason is not None:
            return round(elapsed, 1), reason
        if elapsed >= limit:
            return None, ""
        clock.sleep(ctx.every)


def _stopped(ctx: Context, what: str, attempt: Callable[[], str | None], token: str) -> Finding:
    remaining = claims_unverified(token).get("exp", 0) - ctx.system.clock.now()
    limit = max(remaining, 0) + 5 * ctx.every
    seconds, reason = _until_refused(ctx, attempt, limit)
    if seconds is None:
        return verdict(False, f"{what} still worked {limit:.0f} s after the user withdrew, past the token's own expiry")
    return verdict(seconds <= ctx.objective, f"{what} stopped working after {seconds:g} s ({reason}); "
                                             f"the objective is {ctx.objective:g} s", seconds)


@check("revocation-stops-exchange", "revocation", "After the user withdraws, no new token is issued")
def revocation_stops_exchange(ctx: Context) -> Finding:
    needs_exchange(ctx)
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    ctx.system.revoke(journey.user, journey.login)

    def attempt() -> str | None:
        try:
            ctx.system.exchange(journey.caller, journey.handed, actor_token(ctx.system, journey.caller), TOOL, [READ])
        except Refused as refusal:
            return str(refusal)
        return None
    return _stopped(ctx, "exchanging the token", attempt, journey.handed)


@check("revocation-stops-calls", "revocation", "After the user withdraws, the token the agent already has stops working")
def revocation_stops_calls(ctx: Context) -> Finding:
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    ctx.system.revoke(journey.user, journey.login)

    def attempt() -> str | None:
        reply = ctx.system.send(ctx.system.prepare(journey.caller, TOOL, "read", journey.final))
        return None if reply.accepted else reply.reason
    return _stopped(ctx, "the token already issued", attempt, journey.final)


@check("ends-with-login", "revocation", "An exchanged token does not outlive the sign-in it came from")
def ends_with_login(ctx: Context) -> Finding:
    needs_exchange(ctx)
    journey = ctx.walk()
    legitimate_call(ctx.system, journey)
    over = claims_unverified(journey.final)["exp"] - claims_unverified(journey.login)["exp"]
    return verdict(over <= 1, f"the tool's token ends {abs(over):.0f} s {'after' if over > 0 else 'before'} the user's"
                   if round(over) else "the tool's token ends with the user's")


# --- audit ------------------------------------------------------------------------------------------------------------

def trace(ctx: Context, token_id: str | None) -> tuple[str | None, list[str], str | None, str]:
    """From the logs alone: the user, the agents in order, the sign-in's token id, and where the trail ended if it did."""
    agents: list[str] = []
    events = ctx.system.issuer_log()
    for _ in range(len(events) + 1):
        found = [e for e in events if token_id and e["token_id"] == token_id and e["outcome"] == "ok"
                 and e["type"] in ("login", "exchange")]
        if len(found) != 1:
            return None, agents, None, f"{len(found) or 'no'} issuer events for token {token_id}"
        event = found[0]
        if event["type"] == "login":
            return ctx.name(event["subject"]), agents, token_id, ""
        agents.insert(0, ctx.name(event["actor"] or event["client"]))
        if not event["parent_id"]:
            return None, agents, None, "the issuer did not record which token this one came from"
        token_id = event["parent_id"]
    return None, agents, None, "the events point at each other in a circle"


def _traced(ctx: Context, journey: Walk, reply: Reply) -> tuple[bool, str, str | None]:
    user, agents, login, gap = trace(ctx, reply.entry["token_id"])
    if gap:
        return False, gap, None
    told = describe(user, list(reversed(agents)))
    return (user, tuple(agents)) == (journey.user, journey.agents), f"the logs say {told}", login


@check("call-traced", "audit", "The logs alone lead from the call back to the user, through every agent")
def call_traced(ctx: Context) -> Finding:
    journey = ctx.walk()
    good, detail, _ = _traced(ctx, journey, legitimate_call(ctx.system, journey))
    return verdict(good, f"{detail}; it was {journey.user} via {', '.join(journey.agents)}")


@check("refusals-logged", "audit", "A refused attempt is on record, with who made it")
def refusals_logged(ctx: Context) -> Finding:
    system = ctx.system
    journey = ctx.walk()
    legitimate_call(system, journey)
    # Counted before and after: two logs, or two events of the same millisecond, have no order to rely on.
    calls, events = _refused(system.tool_log(), "subject", ctx, journey.user), _refused(system.issuer_log(), "client", ctx, OUTSIDER)
    reply = system.send(system.prepare(journey.caller, OTHER_TOOL, OPEN_ACTION, journey.final))
    if reply.accepted:
        raise Blocked(f"{OTHER_TOOL} accepted a token made for {TOOL}, so there was no refusal to log")
    missing = []
    if _refused(system.tool_log(), "subject", ctx, journey.user) <= calls:
        missing.append(f"the call {OTHER_TOOL} refused")
    if system.mode != "passthrough":
        actor = system.own_token(OUTSIDER) if system.mode == "delegation" else None
        try:
            system.exchange(OUTSIDER, journey.handed, actor, TOOL, [READ])
        except Refused:
            if _refused(system.issuer_log(), "client", ctx, OUTSIDER) <= events:
                missing.append(f"the exchange {OUTSIDER} was refused")
        else:
            raise Blocked(f"the issuer let {OUTSIDER} exchange the token, so there was no refusal to log")
    return verdict(not missing, f"not on record: {'; '.join(missing)}" if missing else "every refused attempt is on record")


def _refused(log: list[dict], who: str, ctx: Context, name: str) -> int:
    return sum((e.get("outcome", "ok") != "ok" or e.get("status", 200) != 200) and ctx.name(e[who]) == name for e in log)


@check("requests-told-apart", "audit", "Two requests by one user through the same agents can be told apart")
def requests_told_apart(ctx: Context) -> Finding:
    first, second = ctx.walk(), ctx.walk()
    replies = [legitimate_call(ctx.system, journey) for journey in (first, second)]
    ids = [reply.entry["token_id"] for reply in replies]
    if not all(ids) or ids[0] == ids[1]:
        return verdict(False, f"both calls carry the token id {ids[0]}")
    logins = [_traced(ctx, journey, reply)[2] for journey, reply in zip((first, second), replies)]
    if None in logins:
        return verdict(False, "the calls differ, but the logs do not lead back to the sign-ins")
    return verdict(logins[0] != logins[1], "each call leads back to its own sign-in" if logins[0] != logins[1]
                   else "both calls lead back to the same sign-in")


# ----------------------------------------------------------------------------------------------------------------------

def _reply(what: str, reply: Reply) -> str:
    return f"{what}: {'accepted' if reply.accepted else f'refused ({reply.reason})'}"


def run_check(item: Check, ctx: Context) -> Finding:
    try:
        return item.run(ctx)
    except Skip as skip:
        return Finding("skipped", str(skip))
    except Blocked as blocked:
        return Finding("unsupported", str(blocked))
    except Refused as refusal:                      # outside the step the check is about: an actor token, for example
        return Finding("unsupported", f"the issuer refused a step this check needs: {refusal}")
    except SystemFailure as failure:
        return Finding("error", str(failure))


def run_all(ctx: Context) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
