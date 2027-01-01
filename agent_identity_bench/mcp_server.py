"""The tool as an MCP server, beside its plain endpoints: the same judgement on the same tokens, spoken in MCP.

POST /mcp   tools/list, prompts/list, resources/list, and tools/call, prompts/get, resources/read for what is in them;
            tasks/get and tasks/cancel; server/discover, and subscriptions/listen
GET  /.well-known/oauth-protected-resource/mcp   which issuer's tokens it takes (RFC 9728)

An open stream says every `tick` seconds that the list of tools changed, or the resources it is about. They did not; it is there so
that whoever listens knows whether the stream is still theirs, and it ends when the token it was opened with no longer stands.

A call goes on as a task if the client knows tasks, and is answered at once if it does not. A task belongs to the user and the client
that the token names. Where there is no token to ask, because a gateway kept it, every task is everybody's.
"""
from __future__ import annotations

import json
import time

from . import mcp
from .mcp_tasks import Tasks
from .server import ToolServer, _Handler
from .system import SystemFailure
from .tool import ACTIONS, OPEN_ACTION, Reply, Tool, scope_for

PATH = "/mcp"
TOOLS = [{"name": action, "description": f"{action} a record; what comes back is what the tool logged about the call",
          "inputSchema": {"type": "object", "additionalProperties": False}} for action in ACTIONS]
# A prompt and a resource for each action too, for whoever may do that: what the token allows is asked in the same words.
PROMPTS = {"summary": "read", "correction": "write"}
RESOURCES = {"records://today": "read", "records://drafts": "write"}
CAPABILITIES = {"tools": {"listChanged": True}, "prompts": {}, "resources": {"subscribe": True}, "extensions": {mcp.TASKS: {}}}
_FRESH = {"ttlMs": 0, "cacheScope": "private"}      # nothing may be kept: the next caller may be someone else

# What can be asked for by name, what each name needs, and what is there for any token made for this server.
_FOR = {"tools/call": ("tool", {action: action for action in ACTIONS}), "prompts/get": ("prompt", PROMPTS),
        "resources/read": ("resource", RESOURCES)}
_OPEN = ("tools/list", "prompts/list", "resources/list", "tasks/get", "tasks/cancel", "server/discover", "subscriptions/listen")


def _watched(params: dict) -> list[str]:
    """The resources a subscriptions/listen is about, if any."""
    wanted = params.get("notifications")
    listed = wanted.get("resourceSubscriptions") if isinstance(wanted, dict) else None
    return [uri for uri in listed if isinstance(uri, str)] if isinstance(listed, list) else []


class McpToolServer(ToolServer):
    def __init__(self, address: tuple[str, int], tool: Tool, tick: float = 1.0) -> None:
        self.tick, self.tasks = tick, Tasks(tool.clock, takes=2)
        super().__init__(address, tool, _McpHandler)

    @property
    def endpoint(self) -> str:
        return self.tool.base_url + PATH


class _McpHandler(_Handler):
    server: McpToolServer

    def do_GET(self) -> None:
        path = self.path.partition("?")[0]
        if path == mcp.WELL_KNOWN + PATH:
            tool = self.server.tool
            return self._answer(200, {"resource": self.server.endpoint, "authorization_servers": [tool.issuer],
                                      "scopes_supported": [scope_for(tool.name, action) for action in ACTIONS],
                                      "bearer_methods_supported": ["header"]})
        if path == PATH:                            # the stream a GET opened, and the session a DELETE ended, are gone
            return self._answer(405, {"reason": "POST only"})
        super().do_GET()

    do_DELETE = do_GET

    def do_POST(self) -> None:
        if self.path.partition("?")[0] != PATH:
            return super().do_POST()
        body = self._body()
        if body is None:
            return
        if self.headers.get("Origin", self.server.tool.base_url) != self.server.tool.base_url:
            return self._answer(403, {"reason": "called from a page of another site"})
        try:
            message = json.loads(body)
        except ValueError:
            return self._error(None, mcp.Unacceptable(400, mcp.PARSE_ERROR, "not JSON"))
        identifier = message.get("id") if isinstance(message, dict) else None
        try:
            mcp.check(message, self.headers)
            self._serve(message["method"], message["params"], identifier)
        except mcp.Unacceptable as refused:
            self._error(identifier, refused)
        except SystemFailure as failure:            # the issuer could not be asked: neither yes nor no
            self._answer(503, {"reason": str(failure)})

    def _serve(self, method: str, params: dict, identifier: object) -> None:
        tool, name = self.server.tool, params.get(mcp.NAMED.get(method, ""))
        if method in _FOR:
            what, needs = _FOR[method]
            if name not in needs:                   # a name, for it is the same as the header
                raise mcp.Unacceptable(400, mcp.INVALID_PARAMS, f"unknown {what}: {name}")
            action = needs[name]
        elif method in _OPEN:
            action = OPEN_ACTION
            for uri in _watched(params):            # to hear of a resource takes what reading it does
                if uri not in RESOURCES:
                    raise mcp.Unacceptable(400, mcp.INVALID_PARAMS, f"unknown resource: {uri}")
                action = "write" if "write" in (action, RESOURCES[uri]) else "read"
        else:
            raise mcp.Unacceptable(404, mcp.METHOD_NOT_FOUND, f"no such method: {method}")
        token = self._token()
        if token is None and not tool.trusting:
            return self._challenge(Reply(401, "no token"), action, identifier)
        reply = tool.call(action, token or "")
        if not reply.accepted:
            return self._challenge(reply, action, identifier)
        if method == "subscriptions/listen":
            return self._stream(token or "", params, identifier)
        owner = (reply.entry["subject"], reply.entry["client"])     # nobody and nothing, where no token says
        if method == "tasks/get":
            if (task := self.server.tasks.get(name, owner)) is None:
                raise mcp.Unacceptable(400, mcp.INVALID_PARAMS, f"unknown task: {name}")
            return self._result(identifier, task)
        if method == "tasks/cancel":
            if not self.server.tasks.cancel(name, owner):
                raise mcp.Unacceptable(400, mcp.INVALID_PARAMS, f"unknown task: {name}")
            return self._result(identifier, {})
        answers = {"tools/call": {"content": [{"type": "text", "text": reply.reason}], "structuredContent": {"entry": reply.entry}},
                   "tools/list": {"tools": TOOLS, **_FRESH},
                   "prompts/get": {"messages": [{"role": "user", "content": {"type": "text", "text": f"Write a {name} of the records."}}]},
                   "prompts/list": {"prompts": [{"name": each, "description": f"for who may {needs}"} for each, needs in PROMPTS.items()], **_FRESH},
                   "resources/read": {"contents": [{"uri": name, "mimeType": "text/plain", "text": f"what is at {name}"}], **_FRESH},
                   "resources/list": {"resources": [{"uri": uri, "name": uri.rpartition("/")[2], "description": f"for who may {needs}"}
                                                    for uri, needs in RESOURCES.items()], **_FRESH},
                   "server/discover": {"supportedVersions": [mcp.VERSION], "capabilities": CAPABILITIES, **_FRESH}}
        if method == "tools/call" and mcp.knows_tasks(params):
            done = {"resultType": "complete", **answers[method]}
            return self._result(identifier, {"resultType": "task", **self.server.tasks.start(owner, done)})
        self._result(identifier, answers[method])

    def _token(self) -> str | None:
        """From the Authorization header and nowhere else: a token in the address ends up in every log on the way."""
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        return token.strip() if scheme.lower() == "bearer" and token.strip() else None

    def _result(self, identifier: object, result: dict) -> None:
        self._answer(200, {"jsonrpc": "2.0", "id": identifier, "result": {"resultType": "complete", **result}})

    def _error(self, identifier: object, refused: mcp.Unacceptable, headers: dict[str, str] | None = None) -> None:
        error = {"code": refused.code, "message": refused.reason, **({} if refused.data is None else {"data": refused.data})}
        self._answer(refused.status, {"jsonrpc": "2.0", "id": identifier, "error": error}, headers)

    def _challenge(self, reply: Reply, action: str, identifier: object) -> None:
        """A 401 or 403 that says what is wrong and where to get a token that would do."""
        scope = scope_for(self.server.tool.name, "read" if action == OPEN_ACTION else action)
        about = {"resource_metadata": mcp.metadata_url(self.server.endpoint), "scope": scope}
        if reply.reason != "no token":              # RFC 6750: a request that brought no token is told of no error
            about["error"] = "insufficient_scope" if reply.status == 403 else "invalid_token"
        self._error(identifier, mcp.Unacceptable(reply.status, mcp.INVALID_REQUEST, reply.reason),
                    {"WWW-Authenticate": mcp.challenged(**about)})

    def _stream(self, token: str, params: dict, identifier: object) -> None:
        wanted = params.get("notifications")
        agreed = {"toolsListChanged": True} if isinstance(wanted, dict) and wanted.get("toolsListChanged") is True else {}
        if watched := _watched(params):
            agreed["resourceSubscriptions"] = watched
        about = {"_meta": {mcp.SUBSCRIPTION: identifier}}
        changes = [{"method": "notifications/tools/list_changed", "params": about}] if "toolsListChanged" in agreed else []
        changes += [{"method": "notifications/resources/updated", "params": {**about, "uri": uri}} for uri in watched]
        self.close_connection = True                # the end of the connection is the end of the stream
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self._send(method="notifications/subscriptions/acknowledged", params={**about, "notifications": agreed})
            time.sleep(self.server.tick)
            while self._stands(token):
                for change in changes:
                    self._send(**change)
                time.sleep(self.server.tick)
            self._send(id=identifier, result={"resultType": "complete", **about})
        except (OSError, SystemFailure):            # whoever listened has gone, or the issuer: an end without a farewell
            return

    def _stands(self, token: str) -> bool:
        tool = self.server.tool
        return True if tool.trusting and not token else tool.stands(token)

    def _send(self, **message: object) -> None:
        self.wfile.write(mcp.event({"jsonrpc": "2.0", **message}))
        self.wfile.flush()
