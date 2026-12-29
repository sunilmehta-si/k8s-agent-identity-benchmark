"""The tool as a small HTTP server, for a run in a cluster: `aib tool`, which also speaks MCP (mcp_server.py).

POST /read, /write, /list   the call; the answer says accepted or why not, and what was logged
GET  /log                   everything logged so far, for the audit checks
GET  /healthz               200 once the issuer's keys can be read
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import web
from .clock import Clock, RealClock
from .jose import PublicKey, TokenError
from .system import SystemFailure
from .tool import Tool

MAX_BODY = 64 * 1024


class RemoteKeys:
    """The issuer's signing keys, read once: a run is shorter than any rotation, and a restart reads them again."""

    def __init__(self, url: str) -> None:
        self.url = url
        self._keys: dict[str, PublicKey] = {}
        self._lock = threading.Lock()

    def __call__(self) -> dict[str, PublicKey]:
        with self._lock:
            if not self._keys:
                self._keys = self._read()
            return self._keys

    def _read(self) -> dict[str, PublicKey]:
        answer = web.request("GET", self.url)
        document = answer.json()
        listed = document.get("keys") if isinstance(document, dict) else None
        if answer.status != 200 or not isinstance(listed, list):
            raise SystemFailure(f"{answer.where}: answered {answer.status} without a key set")
        keys = {}
        for jwk in listed:
            # A key set also lists encryption keys and other algorithms; a token cannot be checked with those.
            if isinstance(jwk, dict) and jwk.get("use", "sig") == "sig" and jwk.get("alg", "RS256") == "RS256":
                try:
                    keys[str(jwk.get("kid"))] = PublicKey.from_jwk(jwk)
                except TokenError:
                    continue
        if not keys:
            raise SystemFailure(f"{answer.where}: lists no RS256 signing key")
        return keys


class Introspection:
    """RFC 7662: asks the issuer whether a token still stands, as the tool's own client."""

    def __init__(self, url: str, client: str, secret: str) -> None:
        self.url, self.client, self._secret = url, client, secret

    def __call__(self, token: str) -> bool:
        answer = web.request("POST", self.url, form={"token": token, "client_id": self.client, "client_secret": self._secret})
        document = answer.json()
        if answer.status != 200 or not isinstance(document, dict) or not isinstance(document.get("active"), bool):
            raise SystemFailure(f"{answer.where}: answered {answer.status} without saying whether the token is active")
        return document["active"]


class ToolServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], tool: Tool, handler: type[BaseHTTPRequestHandler] | None = None) -> None:
        self.tool = tool
        super().__init__(address, handler or _Handler)


class _Handler(BaseHTTPRequestHandler):
    server: ToolServer
    server_version, sys_version = "aib-tool", ""
    protocol_version = "HTTP/1.1"                   # or a gateway in front could keep no connection open, neither here nor to its caller
    timeout = 120                                   # and one kept for later is not to be closed just as it is used

    def _answer(self, status: int, document: object, headers: dict[str, str] | None = None) -> None:
        body = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def parse_request(self) -> bool:
        """A body that nobody here reads would be taken for the next request on the connection, so there is none after it."""
        understood = super().parse_request()
        if understood and ("Transfer-Encoding" in self.headers or self.command != "POST" and self.headers.get("Content-Length", "0") != "0"):
            self.close_connection = True
        return understood

    def do_GET(self) -> None:
        if self.path == "/log":
            self._answer(200, list(self.server.tool.log))
        elif self.path == "/healthz":
            try:
                self.server.tool.keys()
            except SystemFailure as failure:
                self._answer(503, {"reason": str(failure)})
            else:
                self._answer(200, {"tool": self.server.tool.name})
        else:
            self._answer(404, {"reason": "not found"})

    def _body(self) -> bytes | None:
        """What was sent, or None after a refusal."""
        length = self.headers.get("Content-Length", "0")
        if "Transfer-Encoding" in self.headers:
            self._answer(411, {"reason": "a body has to say how long it is"})
            return None
        if not length.isdecimal() or int(length) > MAX_BODY:
            self.close_connection = True
            self._answer(413, {"reason": "body too large"})
            return None
        return self.rfile.read(int(length))

    def do_POST(self) -> None:
        if self._body() is None:                    # a call has no arguments; what came is drained and ignored
            return
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() not in ("bearer", "dpop") or not token:
            return self._answer(401, {"reason": "no token"})
        tool = self.server.tool
        try:
            reply = tool.call(self.path.lstrip("/"), token.strip(), self.headers.get("DPoP"))
        except SystemFailure as failure:            # the issuer could not be asked: neither yes nor no
            return self._answer(503, {"reason": str(failure)})
        self._answer(reply.status, {"reason": reply.reason, "entry": reply.entry})

    def log_message(self, *_args) -> None:
        """Silent: the tool's own log is the record, and the default one would add a line per poll."""


def remote_tool(name: str, issuer: str, jwks_url: str, introspection_url: str | None, secret: str | None,
                base_url: str | None = None, clock: Clock | None = None, trusting: bool = False) -> Tool:
    keys = RemoteKeys(jwks_url)
    introspect = Introspection(introspection_url, name, secret or "") if introspection_url else None
    return Tool(name, issuer, keys, clock or RealClock(), introspect, base_url=base_url, trusting=trusting)
