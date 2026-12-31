"""What the rules of a gateway reach of an MCP server that offers more than tools: prompts, resources, and calls that go on as tasks.

The agent may read and not write, and the server has one of each for either. A task belongs to the user who started it, and here two
users have the same agent.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import mcp
from .checks import Check, Finding, into, run_check, verdict
from .gateway import AGENT
from .mcp_checks import Front, Held, call, legitimate
from .mcp_client import outcome, post
from .system import SystemFailure
from .tool import Reply

RULES = {
    "tools": "a rule for each tool, that allows it to whoever may use it, and none about anything else",
    "deny": "one rule, that denies the tool that writes to whoever may not",
    "kinds": "a rule for each tool, prompt and resource, and one that allows tasks",
    "owner": "the same rules, and the token is handed on, so that the server can tell whose task it is",
}
QUESTIONS = {
    "use": "Can the agent use what it may?",
    "limits": "Is what it may not have kept from it?",
    "tasks": "Whose is a task?",
}
# What the server has for whoever may read, and for whoever may write: how it is asked for, and what its result has to have.
READERS = {"prompt": ("prompts/get", "summary", "messages"), "resource": ("resources/read", "records://today", "contents")}


@dataclass(frozen=True)
class Ruled(Front):
    """An MCP server behind a gateway that has one of RULES."""
    rules: str = "tools"


CHECKS: list[Check] = []
check = into(CHECKS)


def _ask(ctx: Ruled, has: Held, method: str, name: str | None = None, tasks: bool = False) -> dict | Reply:
    params = {} if name is None else {mcp.NAMED[method]: name}
    return outcome(post(ctx.url, mcp.request(method, params, tasks=tasks), has.token, has.extra))


def _fetch(ctx: Ruled, has: Held, wanted: tuple[str, str, str]) -> Reply:
    """Whether something the server has was handed out. A result without it says neither."""
    method, name, field = wanted
    result = _ask(ctx, has, method, name)
    if isinstance(result, Reply):
        return result
    if not result.get(field):
        raise SystemFailure(f"{method} for {name} was answered without {field}: {str(result)[:200]}")
    return Reply(200, "accepted")


def _said(reply: Reply) -> str:
    return "given" if reply.accepted else f"refused ({reply.reason})"


# --- use --------------------------------------------------------------------------------------------------------------

@check("tool-called", "use", "The agent calls the tool for readers")
def tool_called(ctx: Ruled) -> Finding:
    legitimate(ctx)                                 # which every other check begins with, so without this there are no others
    return verdict(True, f"{AGENT} called read")


@check("prompt-given", "use", "It gets the prompt for readers")
def prompt_given(ctx: Ruled) -> Finding:
    reply = _fetch(ctx, legitimate(ctx)[0], READERS["prompt"])
    return verdict(reply.accepted, f"{AGENT} asked for the prompt {READERS['prompt'][1]}: {_said(reply)}")


@check("resource-read", "use", "It reads the resource for readers")
def resource_read(ctx: Ruled) -> Finding:
    reply = _fetch(ctx, legitimate(ctx)[0], READERS["resource"])
    return verdict(reply.accepted, f"{AGENT} asked for {READERS['resource'][1]}: {_said(reply)}")


# ----------------------------------------------------------------------------------------------------------------------

def run_all(ctx: Ruled) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
