"""As much of MCP 2026-07-28 as calling a tool over HTTP needs, for the client and the server here (docs/facts.md).

One POST per message, no session: whatever a server has to know is in that request, half of it twice. The method and the
tool's name stand in the body and again in headers, for proxies that do not want to read a body.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.parse
from collections.abc import Iterable, Iterator, Mapping

from . import __version__

VERSION = "2026-07-28"
PROTOCOL, METHOD, NAME = "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"
META = "io.modelcontextprotocol"
SUBSCRIPTION = f"{META}/subscriptionId"
TASKS = f"{META}/tasks"                             # the extension for calls that go on after they were answered (SEP-2663)
ACCEPT = "application/json, text/event-stream"
# The methods whose Mcp-Name has to be sent, and the parameter it repeats.
NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri", "tasks/get": "taskId", "tasks/cancel": "taskId"}
WELL_KNOWN = "/.well-known/oauth-protected-resource"
_OPEN, _CLOSE = "=?base64?", "?="


def encode_value(text: str) -> str:
    """A header value as it is, or in the marked Base64 form where it would not survive as one."""
    plain = text.isascii() and text.isprintable() and text == text.strip()
    if plain and not (text.startswith(_OPEN) and text.endswith(_CLOSE)):
        return text
    return f"{_OPEN}{base64.b64encode(text.encode()).decode()}{_CLOSE}"


def decode_value(value: str) -> str | None:
    """What the header stands for; None if it is marked as Base64 and is not."""
    if not (value.startswith(_OPEN) and value.endswith(_CLOSE) and len(value) >= len(_OPEN) + len(_CLOSE)):
        return value
    try:
        return base64.b64decode(value[len(_OPEN):-len(_CLOSE)], validate=True).decode()
    except (binascii.Error, UnicodeDecodeError):
        return None


def request(method: str, params: Mapping[str, object] | None = None, identifier: int = 1, tasks: bool = False) -> dict:
    """`tasks`: whether the client says that it could do with a task instead of a result."""
    meta = {f"{META}/protocolVersion": VERSION, f"{META}/clientInfo": {"name": "aib", "version": __version__},
            f"{META}/clientCapabilities": {"extensions": {TASKS: {}}} if tasks else {}}
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": {**(params or {}), "_meta": meta}}


def knows_tasks(params: Mapping[str, object]) -> bool:
    """Whether the client of this request said so. A server must not answer anybody else with a task."""
    found: object = params.get("_meta")
    for name in (f"{META}/clientCapabilities", "extensions", TASKS):
        found = found.get(name) if isinstance(found, dict) else None
    return isinstance(found, dict)


def headers(message: dict) -> dict[str, str]:
    """The headers that go with a request, repeating what it says."""
    found = {"Accept": ACCEPT, PROTOCOL: VERSION, METHOD: message["method"]}
    if (parameter := NAMED.get(message["method"])) is not None:
        found[NAME] = encode_value(message["params"][parameter])
    return found


class Unacceptable(Exception):
    """A request that breaks the protocol, with the HTTP status and the JSON-RPC error it is answered with."""

    def __init__(self, status: int, code: int, reason: str, data: object = None) -> None:
        super().__init__(reason)
        self.status, self.code, self.reason, self.data = status, code, reason, data


PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602
HEADER_MISMATCH, UNSUPPORTED_VERSION = -32020, -32022


def check(message: object, sent: Mapping[str, str]) -> None:
    """Raise Unacceptable unless `message` is a request and the headers say the same as it does.

    A proxy may have decided on the headers and the server is about to act on the body, so the two must not differ.
    """
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        raise Unacceptable(400, INVALID_REQUEST, "not a JSON-RPC request")
    params = message.get("params")
    if not isinstance(params, dict):
        raise Unacceptable(400, INVALID_PARAMS, "no params")
    meta = params.get("_meta")
    version = meta.get(f"{META}/protocolVersion") if isinstance(meta, dict) else None
    if sent.get(PROTOCOL) != version:
        raise Unacceptable(400, HEADER_MISMATCH, f"{PROTOCOL} is {sent.get(PROTOCOL)!r}, the body says {version!r}")
    if version != VERSION:
        raise Unacceptable(400, UNSUPPORTED_VERSION, "unsupported protocol version", {"supported": [VERSION], "requested": version})
    said = {METHOD: message["method"]}
    if (parameter := NAMED.get(message["method"])) is not None:
        said[NAME] = params.get(parameter)
    for header, value in said.items():
        if header not in sent or decode_value(sent[header]) != value:
            raise Unacceptable(400, HEADER_MISMATCH, f"{header} is {sent.get(header)!r}, the body says {value!r}")


def event(message: dict) -> bytes:
    return b"data: " + json.dumps(message).encode() + b"\n\n"


def events(lines: Iterable[bytes]) -> Iterator[object]:
    """The messages in a stream of server-sent events. Comments, which only keep the connection open, are no messages."""
    data: list[bytes] = []
    for line in lines:
        line = line.rstrip(b"\r\n")
        if line.startswith(b"data:"):
            data.append(line[5:].removeprefix(b" "))
        elif not line and data:
            text, data = b"\n".join(data), []
            if text:                                # a server may open a stream with an empty event
                yield json.loads(text)


def reply(content_type: str, body: bytes, identifier: int = 1) -> dict:
    """The response to request `identifier`, whether it came as JSON or at the end of a stream. ValueError if it did not."""
    streamed = content_type.partition(";")[0].strip().lower() == "text/event-stream"
    for message in events(body.splitlines()) if streamed else [json.loads(body)]:
        if isinstance(message, dict) and message.get("id") == identifier and ("result" in message or "error" in message):
            return message
    raise ValueError("no response to the request in the answer")


_PARAMETER = re.compile(r'([A-Za-z_]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,"]+))')


def challenge(values: Iterable[str]) -> dict[str, str]:
    """The parameters of the Bearer challenge among a response's WWW-Authenticate headers; empty if there is none."""
    for value in values:
        scheme, _, rest = value.strip().partition(" ")
        if scheme.lower() == "bearer":
            return {name.lower(): re.sub(r"\\(.)", r"\1", quoted) if quoted else plain for name, quoted, plain in _PARAMETER.findall(rest)}
    return {}


def challenged(**parameters: str) -> str:
    return "Bearer " + ", ".join(f'{name}="{value}"' for name, value in parameters.items())


def metadata_url(endpoint: str) -> str:
    """RFC 9728: where the metadata of the resource at `endpoint` is, with the resource's own path at the end."""
    parts = urllib.parse.urlsplit(endpoint)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, WELL_KNOWN + parts.path.rstrip("/"), "", ""))
