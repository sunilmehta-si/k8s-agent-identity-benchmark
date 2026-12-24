"""An MCP gateway as agentgateway's source describes it: checks the token offline, and hands on nothing, it, or another.

Written from the same reading as the checks, so it shows that the questions can be answered both ways and nothing about
a product. Each name in `wrong` takes one thing away.
"""
import json

from agent_identity_bench import mcp, web
from agent_identity_bench.gateway import ACTOR_HEADER
from agent_identity_bench.mcp_server import McpToolServer, _McpHandler
from agent_identity_bench.reference import ISSUER
from agent_identity_bench.system import AGENTS, TOOL, Refused
from agent_identity_bench.tool import Tool, scopes
from agent_identity_bench.jose import claims_unverified
from tests.test_server import serve

WRONG = {"late", "no-challenge", "no-metadata", "open", "token-from-address", "any-audience", "believes-headers", "one-user", "any-tool", "proof"}


class _Late:
    """A clock that runs behind, which is what leeway for a token's expiry amounts to."""

    def __init__(self, clock, by):
        self.clock, self.by = clock, by

    def now(self):
        return self.clock.now() - self.by


class FakeMcpGateway(McpToolServer):
    def __init__(self, system, upstream, hands_on, wrong=()):
        assert set(wrong) <= WRONG, wrong
        self.system, self.upstream, self.hands_on, self.wrong, self.first, self.sent = system, upstream, hands_on, set(wrong), None, set()
        audience = AGENTS[0] if hands_on == "exchanged" else TOOL
        front = Tool(audience, ISSUER, system.issuer.keys, _Late(system.clock, 60 if "late" in wrong else 0), check_scope=False,
                     check_audience="any-audience" not in wrong, trusting="open" in wrong)
        super().__init__(("127.0.0.1", 0), front)
        self.RequestHandlerClass = _Handler


class _Handler(_McpHandler):
    def do_GET(self):
        if "no-metadata" in self.server.wrong:
            return self._answer(404, {})
        super().do_GET()

    def do_POST(self):
        gateway, body = self.server, self._body()
        message = json.loads(body)
        token = self._token()
        if token is None and "token-from-address" in gateway.wrong and "=" in self.path:
            token = self.path.partition("=")[2]
        try:
            if "believes-headers" not in gateway.wrong:
                mcp.check(message, self.headers)
        except mcp.Unacceptable as refused:
            return self._error(message["id"], refused)
        reply = gateway.tool.call("list", token or "")
        if not reply.accepted:
            if "no-challenge" in gateway.wrong:
                return self._answer(401, {})
            return self._challenge(reply, "read", message["id"])
        if "proof" in gateway.wrong:                # the opposite of wrong: a token is taken from whoever sent it first, once a second
            seen = (token, gateway.system.clock.now())
            if seen in gateway.sent:
                return self._answer(401, {})
            gateway.sent.add(seen)
        name = message["params"].get("name")
        if gateway.hands_on == "nothing" and name == "write" and "any-tool" not in gateway.wrong and "records.write" not in scopes(claims_unverified(token)):
            return self._answer(200, {"jsonrpc": "2.0", "id": message["id"], "error": {"code": mcp.INVALID_PARAMS, "message": "unknown resource"}})
        try:
            onward = self._onward(token)
        except Refused as refusal:
            return self._answer(400, {"reason": f"token exchange failed: {refusal}"})
        headers = {**mcp.headers(message), **({"Authorization": f"Bearer {onward}"} if onward else {})}
        with web.Browser().open("POST", gateway.upstream, body=message, headers=headers) as answer:
            self.close_connection = True
            self.send_response(answer.status)
            self.send_header("Content-Type", answer.headers["Content-Type"])
            self.end_headers()
            try:
                for line in answer:
                    self.wfile.write(line)
                    self.wfile.flush()
            except OSError:
                pass

    def _onward(self, token):
        gateway = self.server
        if gateway.hands_on == "nothing":
            return None
        if "one-user" in gateway.wrong:
            token = gateway.first = gateway.first or token
        if gateway.hands_on == "same":
            return token
        return gateway.system.exchange(AGENTS[0], token, self.headers[ACTOR_HEADER], TOOL, ["records.read"])


def front(test, system, hands_on, wrong=(), tick=0.005):
    """The address of a stand-in gateway in front of the system's records tool, both stopped when the test ends."""
    tool = system.tools[TOOL]
    tool.trusting = hands_on == "nothing"
    tool.base_url = serve(test, McpToolServer(("127.0.0.1", 0), tool, tick))
    gateway = FakeMcpGateway(system, f"{tool.base_url}/mcp", hands_on, wrong)
    gateway.tool.base_url = serve(test, gateway)
    return f"{gateway.tool.base_url}/mcp"
