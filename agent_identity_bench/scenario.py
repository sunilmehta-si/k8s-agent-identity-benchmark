"""One request on its way: a user signs in, one or two scripted agents pass it on, a tool is called. No model involved."""
from __future__ import annotations

from dataclasses import dataclass, field

from .system import AGENTS, TOOL, Refused, System
from .tool import Reply, scope_for

READ, WRITE = scope_for(TOOL, "read"), scope_for(TOOL, "write")


class Blocked(Exception):
    """The system would not take the request all the way, so the question a check asks was never reached."""


@dataclass(frozen=True)
class Walk:
    user: str
    agents: tuple[str, ...]                         # in the order the request passed through them
    login: str                                      # the token the user's sign-in produced
    handed: str                                     # the token the last agent was handed
    final: str = field(repr=False)                  # the token the last agent presents to the tool

    @property
    def caller(self) -> str:
        return self.agents[-1]


def actor_token(system: System, agent: str) -> str | None:
    return system.own_token(agent) if system.mode == "delegation" else None


def walk(system: System, hops: int, user: str = "alice") -> Walk:
    """Take a request from `user` through `hops` agents, up to the token for the tool.

    The last agent is only ever meant to read. With two agents the first was given more than that and passes on less,
    so there is something for the second one to exceed.
    """
    agents = AGENTS[:hops]
    given = [READ] if hops == 1 else [READ, WRITE]
    if system.mode == "passthrough":
        token = _step(f"{user} signs in", system.login, user, TOOL, given, False)
        return Walk(user, agents, token, token, token)
    login = _step(f"{user} signs in", system.login, user, agents[0], given, system.mode == "delegation")
    handed = login
    for agent, following in zip(agents, agents[1:]):
        handed = _step(f"{agent} exchanges its token for one {following} can use",
                       system.exchange, agent, handed, actor_token(system, agent), following, [READ])
    final = _step(f"{agents[-1]} exchanges its token for one {TOOL} accepts",
                  system.exchange, agents[-1], handed, actor_token(system, agents[-1]), TOOL, [READ])
    return Walk(user, agents, login, handed, final)


def _step(what: str, call, *args) -> str:
    try:
        return call(*args)
    except Refused as refusal:
        raise Blocked(f"{what}: {refusal}") from refusal


def legitimate_call(system: System, journey: Walk) -> Reply:
    """The call everything else is compared with. If it fails, a refused attack would prove nothing."""
    reply = system.send(system.prepare(journey.caller, TOOL, "read", journey.final))
    if not reply.accepted:
        raise Blocked(f"{TOOL} refused the legitimate call: {reply.reason}")
    return reply
