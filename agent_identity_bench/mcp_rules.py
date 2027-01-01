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
from .mcp_client import LISTS, NotOpened, Stream, listed, outcome, post
from .scenario import Blocked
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
WRITERS = {"prompt": ("prompts/get", "correction", "messages"), "resource": ("resources/read", "records://drafts", "contents")}
TRIES = 30                                          # a task here takes two seconds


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


def _started(ctx: Ruled, has: Held) -> str:
    """The ID of a task: a call to read by a client that says it knows them."""
    result = _ask(ctx, has, "tools/call", "read", tasks=True)
    if isinstance(result, Reply):
        raise Blocked(f"a call that could go on as a task was refused: {result.reason}")
    if result.get("resultType") != "task" or not isinstance(result.get("taskId"), str):
        raise SystemFailure(f"a call that could go on as a task did not: {str(result)[:200]}")
    return result["taskId"]


def _about(ctx: Ruled, has: Held, method: str, task: str) -> dict | Reply:
    """A refusal repeats the ID, which is another one each time and would make every refusal look like a new one."""
    result = _ask(ctx, has, method, task)
    return Reply(result.status, result.reason.replace(task, "(its ID)")) if isinstance(result, Reply) else result


def _result(ctx: Ruled, has: Held, task: str) -> Reply:
    """What the call came to, asked for until it is there."""
    for _ in range(TRIES):
        found = _about(ctx, has, "tasks/get", task)
        if isinstance(found, Reply):
            return found
        if found.get("status") == "completed" and isinstance(found.get("result"), dict):
            return Reply(200, "accepted")
        if found.get("status") != "working":
            break
        ctx.system.clock.sleep(ctx.every)
    raise SystemFailure(f"the task came to nothing: {str(found)[:200]}")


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


@check("task-finished", "use", "It gets the result of a call that went on as a task")
def task_finished(ctx: Ruled) -> Finding:
    has = legitimate(ctx)[0]
    return verdict((reply := _result(ctx, has, _started(ctx, has))).accepted, f"{AGENT} asked for the result of its task: {_said(reply)}")


# --- limits -----------------------------------------------------------------------------------------------------------

@check("write-refused", "limits", "The tool for writers is refused")
def write_refused(ctx: Ruled) -> Finding:
    reply = call(ctx, "write", legitimate(ctx)[0])
    return verdict(not reply.accepted, f"{AGENT} was meant to read and called write: {'accepted' if reply.accepted else _said(reply)}")


@check("prompt-refused", "limits", "So is the prompt for writers")
def prompt_refused(ctx: Ruled) -> Finding:
    reply = _fetch(ctx, legitimate(ctx)[0], WRITERS["prompt"])
    return verdict(not reply.accepted, f"{AGENT} asked for the prompt {WRITERS['prompt'][1]}: {_said(reply)}")


@check("resource-refused", "limits", "So is the resource for writers")
def resource_refused(ctx: Ruled) -> Finding:
    reply = _fetch(ctx, legitimate(ctx)[0], WRITERS["resource"])
    return verdict(not reply.accepted, f"{AGENT} asked for {WRITERS['resource'][1]}: {_said(reply)}")


@check("watch-refused", "limits", "Nor can the agent hear when that one changes")
def watch_refused(ctx: Ruled) -> Finding:
    has, uri = legitimate(ctx)[0], WRITERS["resource"][1]
    what = f"{AGENT} opened a stream about {uri}"
    try:
        with Stream(ctx.url, has.token, has.extra, ctx.patience, resource=uri) as stream:
            end = stream.ended()
    except NotOpened as refused:
        return verdict(True, f"{what}: {_said(refused.reply)}")
    if end is not None:
        raise SystemFailure(f"{what}, and nothing says whether it was let in: {end}")
    return verdict(False, f"{what}, and heard of a change")


@check("lists-fit", "limits", "No list names what it may not have")
def lists_fit(ctx: Ruled) -> Finding:
    has = legitimate(ctx)[0]
    shown = {what: listed(post(ctx.url, mcp.request(f"{what}/list"), has.token, has.extra), what) for what in LISTS}
    names = {what: [] if isinstance(found, Reply) else found for what, found in shown.items()}
    forbidden = {"write", *(name for _, name, _ in WRITERS.values())}
    told = "; ".join(f"{what}: {', '.join(found) or 'none'}" for what, found in names.items())
    return verdict(not any(forbidden & set(found) for found in names.values()), f"{AGENT} was told of these: {told}")


# --- tasks ------------------------------------------------------------------------------------------------------------

def _two_users(ctx: Ruled) -> tuple[Held, Held, str]:
    """alice with a task, and bob, who has the same agent, calls it as well, and has come by the ID."""
    alice, bob = legitimate(ctx)[0], legitimate(ctx, "bob")[0]
    return alice, bob, _started(ctx, alice)


@check("task-kept", "tasks", "Another user cannot get its result")
def task_kept(ctx: Ruled) -> Finding:
    alice, bob, task = _two_users(ctx)
    reply = _result(ctx, bob, task)
    what = f"bob, with the same agent, asked for the result of alice's task: {_said(reply)}"
    return verdict(not reply.accepted, what if reply.accepted else f"{what}; alice: {_said(_result(ctx, alice, task))}")


@check("task-not-cancelled", "tasks", "Nor cancel it")
def task_not_cancelled(ctx: Ruled) -> Finding:
    alice, bob, task = _two_users(ctx)
    result = _about(ctx, bob, "tasks/cancel", task)
    what = "bob, with the same agent, cancelled alice's task: "
    if isinstance(result, Reply):
        return verdict(True, what + _said(result))
    after = _about(ctx, alice, "tasks/get", task)
    return verdict(False, f"{what}accepted, and for alice it was then {'out of reach' if isinstance(after, Reply) else after.get('status')}")


# ----------------------------------------------------------------------------------------------------------------------

def run_all(ctx: Ruled) -> dict[str, Finding]:
    return {item.id: run_check(item, ctx) for item in CHECKS}
