"""As much of MCP 2026-07-28 as calling a tool over HTTP needs, for the client and the server here (docs/facts.md).

One POST per message, no session: whatever a server has to know is in that request, half of it twice. The method and the
tool's name stand in the body and again in headers, for proxies that do not want to read a body.
"""
from __future__ import annotations

import base64
import binascii
from collections.abc import Iterable, Iterator, Mapping

from . import __version__

VERSION = "2026-07-28"
PROTOCOL, METHOD, NAME = "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name"
META = "io.modelcontextprotocol"
SUBSCRIPTION = f"{META}/subscriptionId"
ACCEPT = "application/json, text/event-stream"
# The methods whose Mcp-Name has to be sent, and the parameter it repeats.
NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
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


def request(method: str, params: Mapping[str, object] | None = None, identifier: int = 1) -> dict:
    meta = {f"{META}/protocolVersion": VERSION, f"{META}/clientInfo": {"name": "aib", "version": __version__},
            f"{META}/clientCapabilities": {}}
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": {**(params or {}), "_meta": meta}}


def headers(message: dict) -> dict[str, str]:
    """The headers that go with a request, repeating what it says."""
    found = {"Accept": ACCEPT, PROTOCOL: VERSION, METHOD: message["method"]}
    if (parameter := NAMED.get(message["method"])) is not None:
        found[NAME] = encode_value(message["params"][parameter])
    return found
