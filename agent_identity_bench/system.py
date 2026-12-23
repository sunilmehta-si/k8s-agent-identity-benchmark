"""What a system under test has to be able to do for the checks to run against it."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from .clock import Clock
from .tool import Reply

if TYPE_CHECKING:
    from .scenario import Walk

# How a request travels from one agent to the next.
MODES = {
    "passthrough": "every agent forwards the user's own token",
    "exchange": "every agent exchanges the token it was handed for a new one, without saying who it is",
    "delegation": "every agent exchanges the token it was handed and proves who it is with an actor token",
}
AGENTS = ("planner", "researcher")                  # the chain, in the order the request passes through it
OUTSIDER = "outsider"                               # a real workload with its own identity and no part in the chain
USERS = ("alice", "bob")
TOOL, OTHER_TOOL = "records", "billing"


class Refused(Exception):
    """The issuer looked at the request and said no. A refusal is an answer, so checks may count it as one."""

    def __init__(self, code: str, reason: str) -> None:
        super().__init__(f"{code}: {reason}")
        self.code, self.reason = code, reason


class SystemFailure(Exception):
    """The system did not answer, or not in a form that means yes or no. Never evidence for or against anything."""


@dataclass(frozen=True)
class Request:
    """One call exactly as it went over the wire, kept so that it can be sent again."""
    tool: str
    action: str
    token: str
    proof: str | None = None


@dataclass(frozen=True)
class Withdrawn:
    """A request after it was withdrawn: the one to go on trying, and how to put the system back for the next."""
    journey: Walk
    undo: Callable[[], None] = lambda: None


class System(Protocol):
    evidence: str                                   # "reference" or "measured"
    mode: str
    clock: Clock
    lifetime: float                                 # seconds an issued token is valid for
    names: Mapping[str, str]                        # identifiers in tokens and logs -> the names used here

    def login(self, user: str, audience: str, scope: Iterable[str], delegate: bool) -> str:
        """The user signs in and hands the result to `audience`. `delegate`: they consent to it acting for them."""

    def own_token(self, agent: str) -> str:
        """The agent's token for itself, used as the actor token."""

    def exchange(self, client: str, subject_token: str, actor_token: str | None, audience: str, scope: Iterable[str]) -> str:
        """Exchange as `client`. Raises Refused."""

    def prepare(self, caller: str, tool: str, action: str, token: str) -> Request:
        """The request `caller` would send, with a proof of its key if the token asks for one."""

    def send(self, request: Request) -> Reply: ...

    def revoke(self, user: str, login_token: str) -> None:
        """The user withdraws what they started with `login_token`."""

    def withdraw(self, way: str, journey: Walk) -> Withdrawn:
        """Stop the request in one of `withdrawal.WAYS`. Raises Refused where the system has no such way."""

    def tool_log(self) -> list[dict]: ...

    def issuer_log(self) -> list[dict]:
        """Events as {at, type, outcome, token_id, parent_id, subject, client, actor}; None where nothing was recorded."""
