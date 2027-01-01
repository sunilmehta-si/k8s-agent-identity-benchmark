"""An MCP client that sends what it is told to, also what no honest client would, and reads the answer as yes, no or neither."""
from __future__ import annotations

import os
import queue
import socket
import threading

from . import mcp, web
from .system import SystemFailure
from .tool import Reply

REFUSALS = (400, 401, 403)
ACKNOWLEDGED = "notifications/subscriptions/acknowledged"
# A server may also refuse with an error in an answer that is a 200 as far as HTTP is concerned.
_REFUSAL_CODES = (mcp.INVALID_REQUEST, mcp.INVALID_PARAMS, mcp.HEADER_MISMATCH)


def tool_call(name: str) -> dict:
    return mcp.request("tools/call", {"name": name, "arguments": {}})


def post(url: str, message: dict, token: str | None, extra: dict[str, str] | None = None, browser: web.Browser | None = None) -> web.Response:
    """`extra` comes last, so it can also replace what the headers should have been. `browser`: who it is that calls, where the
    connection says that as well."""
    return (browser or web.Browser()).request("POST", url, body=message, headers=_headers(message, token, extra))


def _headers(message: dict, token: str | None, extra: dict[str, str] | None) -> dict[str, str]:
    return {**mcp.headers(message), **({"Authorization": f"Bearer {token}"} if token else {}), **(extra or {})}


def _message(answer: web.Response) -> dict:
    try:
        return mcp.reply(answer.headers.get("Content-Type", ""), answer.body)
    except ValueError:
        return {}


def _refusal(answer: web.Response, message: dict) -> Reply | None:
    error = message.get("error")
    if isinstance(error, dict) and (answer.status in REFUSALS or answer.status == 200 and error.get("code") in _REFUSAL_CODES):
        return Reply(answer.status if answer.status != 200 else 400, f"answered {answer.status}: {error.get('code')} {error.get('message')}")
    if answer.status in REFUSALS:
        return Reply(answer.status, f"answered {answer.status}: {' '.join(answer.text.split())[:200]}")
    return None


def outcome(answer: web.Response) -> dict | Reply:
    """The result of a request, or the refusal it was. A 5xx, and anything else that is neither, is evidence for nothing."""
    message = _message(answer)
    if refusal := _refusal(answer, message):
        return refusal
    if answer.status == 200 and isinstance(message.get("result"), dict):
        return message["result"]
    raise SystemFailure(f"{answer.where}: answered {answer.status}: {answer.text[:300]}")


def _entry(result: dict) -> dict | None:
    """What the tool logged about a call, if this is what one came to."""
    content = result.get("structuredContent")
    return content["entry"] if isinstance(content, dict) and isinstance(content.get("entry"), dict) and not result.get("isError") else None


def judged(answer: web.Response) -> Reply:
    """What the answer to a tool call means. A result that is not the tool's is as good as none."""
    result = outcome(answer)
    if isinstance(result, Reply):
        return result
    if (entry := _entry(result)) is None:
        raise SystemFailure(f"{answer.where}: answered {answer.status}: {answer.text[:300]}")
    return Reply(200, "accepted", entry)


# What there are lists of, and what each thing in one goes by.
LISTS = {"tools": "name", "prompts": "name", "resources": "uri"}


def listed(answer: web.Response, what: str) -> list[str] | Reply:
    """The names in the answer to a request for a list, which may be none, or the refusal it was."""
    result, called = outcome(answer), LISTS[what]
    if isinstance(result, Reply):
        return result
    found = result.get(what)
    if isinstance(found, list) and all(isinstance(each, dict) and isinstance(each.get(called), str) for each in found):
        return sorted(each[called] for each in found)
    raise SystemFailure(f"{answer.where}: answered {answer.status} without a list of {what}: {answer.text[:300]}")


def tools(answer: web.Response) -> list[str] | Reply:
    return listed(answer, "tools")


class NotOpened(SystemFailure):
    """The answer to subscriptions/listen was a refusal, and `reply` says which."""

    def __init__(self, where: str, reply: Reply) -> None:
        super().__init__(f"{where}: {reply.reason} to subscriptions/listen")
        self.reply = reply


class Stream:
    """An open subscriptions/listen. A thread reads it, so that asking whether anything still comes does not hang."""

    def __init__(self, url: str, token: str | None, extra: dict[str, str] | None = None, patience: float = 5.0,
                 browser: web.Browser | None = None, resource: str | None = None) -> None:
        """About changes to the list of tools, or to `resource` and nothing else."""
        about = {"resourceSubscriptions": [resource]} if resource else {"toolsListChanged": True}
        message = mcp.request("subscriptions/listen", {"notifications": about})
        self._answer = (browser or web.Browser()).open("POST", url, body=message, headers=_headers(message, token, extra))
        self._patience, self._where = patience, url
        self._came: queue.Queue[str | None] = queue.Queue()     # the method of each notification; None once it is over
        self._end: str | None = None
        self._ended_with = "the connection was closed"
        kind = self._answer.headers.get("Content-Type", "")
        if self._answer.status != 200 or not kind.startswith("text/event-stream"):
            with self._answer:
                said = web.Response(self._answer.status, self._answer.headers, self._answer.read(web.LIMIT), url)
            if refusal := _refusal(said, _message(said)):
                raise NotOpened(url, refusal)
            raise SystemFailure(f"{url}: answered {said.status} to subscriptions/listen: {said.text[:300]!r}")
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        try:
            for message in mcp.events(self._answer):
                if isinstance(message, dict) and message.get("method") == ACKNOWLEDGED:
                    continue                        # it says that there is a stream, and not that anything comes through it
                if isinstance(message, dict) and "method" in message:
                    self._came.put(message["method"])
                elif isinstance(message, dict) and ("result" in message or "error" in message):
                    self._ended_with = "the server ended the stream" if "result" in message else f"the stream ended with {message['error']}"
                    break
        except (OSError, ValueError, AttributeError):       # AttributeError: closed from here while it was being read
            pass
        self._came.put(None)

    def ended(self) -> str | None:
        """None if a notification comes that was not already here; otherwise how the stream ended, or that it fell silent."""
        while self._end is None and not self._came.empty():
            self._take()
        if self._end is None:
            self._take()
        return self._end

    def _take(self) -> None:
        try:
            if self._came.get(timeout=self._patience) is None:
                self._end = self._ended_with
        except queue.Empty:
            self._end = f"nothing came for {self._patience:g} s"

    def close(self) -> None:
        """The thread may be waiting for the next message, and closing would wait for it. So the connection is ended first."""
        try:
            with socket.socket(fileno=os.dup(self._answer.fileno())) as same:
                same.shutdown(socket.SHUT_RDWR)
        except (OSError, ValueError, AttributeError):       # it is over already
            pass
        self._answer.close()

    def __enter__(self) -> Stream:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
