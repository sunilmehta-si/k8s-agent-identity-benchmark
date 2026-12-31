"""An MCP gateway as agentgateway's source describes it: checks the token offline, and hands on nothing, it, or another.

Written from the same reading as the checks, so it shows that the questions can be answered both ways and nothing about
a product. Each name in `wrong` takes one thing away.
"""
import json
import ssl
import tempfile

from agent_identity_bench import certificate, mcp, web
from agent_identity_bench.credentials import X509, subject
from agent_identity_bench.gateway import ACTOR_HEADER
from agent_identity_bench.mcp_server import McpToolServer, _McpHandler
from agent_identity_bench.reference import ISSUER
from agent_identity_bench.system import AGENTS, TOOL, Refused
from agent_identity_bench.tool import Tool, scopes
from agent_identity_bench.jose import claims_unverified
from tests.certificates import TlsServer
from tests.fake_gateway import GuardedPlatform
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
        if self.stopped(message, token):
            return None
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
                    if self.over():
                        break
                    self.wfile.write(line)
                    self.wfile.flush()
            except OSError:
                pass

    def stopped(self, message, token):
        """Whether the call was answered already, because of who made it."""
        return False

    def over(self):
        """Whether an answer that has no end is to be ended."""
        return False

    def _onward(self, token):
        gateway = self.server
        if gateway.hands_on == "nothing":
            return None
        if "one-user" in gateway.wrong:
            token = gateway.first = gateway.first or token
        if gateway.hands_on == "same":
            return token
        return gateway.system.exchange(AGENTS[0], token, self.headers[ACTOR_HEADER], TOOL, ["records.read"])


def _upstream(test, system, hands_on, tick):
    tool = system.tools[TOOL]
    tool.trusting = hands_on == "nothing"
    tool.base_url = serve(test, McpToolServer(("127.0.0.1", 0), tool, tick))
    return f"{tool.base_url}/mcp"


def front(test, system, hands_on, wrong=(), tick=0.005):
    """The address of a stand-in gateway in front of the system's records tool, both stopped when the test ends."""
    gateway = FakeMcpGateway(system, _upstream(test, system, hands_on, tick), hands_on, wrong)
    gateway.tool.base_url = serve(test, gateway)
    return f"{gateway.tool.base_url}/mcp"


class GuardedMcpGateway(FakeMcpGateway):
    """The same, handing on nothing and asking who is calling. `rule`: where the caller is compared with the token, if anywhere."""

    def __init__(self, system, upstream, door, wrong=()):
        super().__init__(system, upstream, "nothing", wrong)
        self.asks, self.rule = door != "open", door if door in ("tools", "route") else None
        self.covers = {"tools/call", "tools/list"}  # what a rule about tools is asked about
        self.ends_with_certificate = False          # which agentgateway has no setting for
        self.RequestHandlerClass = _Guarded


class _Guarded(_Handler):
    def setup(self):
        super().setup()
        shown = self.connection.getpeercert(binary_form=True) if isinstance(self.connection, ssl.SSLSocket) else None
        self.caller = certificate.read(certificate.pem("CERTIFICATE", shown)) if shown else None

    def expired(self):
        return self.caller is not None and self.caller.not_after < self.server.system.clock.now()

    def do_POST(self):
        if self.server.asks and self.caller is None or self.expired():
            self._body()                            # or the answer would be lost with the connection
            return self._answer(401, {"reason": "agentgateway ends the handshake here"})
        super().do_POST()

    def stopped(self, message, token):
        gateway, method = self.server, message["method"]
        if gateway.rule is None or self.caller.uris[0] == subject(X509, claims_unverified(token)["azp"]):
            return False
        if gateway.rule == "route":
            self._answer(403, {"reason": "authorization failed"})
        elif method not in gateway.covers:
            return False
        elif method == "tools/list":
            self._result(message["id"], {"tools": []})
        else:
            self._answer(200, {"jsonrpc": "2.0", "id": message["id"], "error": {"code": mcp.INVALID_PARAMS, "message": "unknown resource"}})
        return True

    def over(self):
        return self.server.ends_with_certificate and self.expired()


def guarded(test, system, door, wrong=(), tick=0.005, **changes):
    """The address of a stand-in gateway set up as `door`, the platform its callers are from, and the gateway itself."""
    gateway = GuardedMcpGateway(system, _upstream(test, system, "nothing", tick), door, wrong)
    for name, value in changes.items():
        setattr(gateway, name, value)
    platform = GuardedPlatform(system.clock, None, gateway)
    if door == "open":
        gateway.tool.base_url = serve(test, gateway)
    else:
        test.addCleanup(gateway.server_close)
        with tempfile.NamedTemporaryFile("w") as file:
            file.write(platform.authority())
            file.flush()
            platform.server = TlsServer(_Guarded, file.name, behind=gateway)
        serve(test, platform.server)
        gateway.tool.base_url = platform.server.url
    return f"{gateway.tool.base_url}/mcp", platform, gateway


def _by_kind(kind, name, writes):
    return kind == "task" or name in ("read", "summary", "records://today") or writes and name in ("write", "correction", "records://drafts")


# What each set of rules in docs/facts.md lets through, asked about one thing at a time as agentgateway asks them.
RULES = {"tools": lambda kind, name, writes: kind == "tool" and (name == "read" or name == "write" and writes),
         "deny": lambda kind, name, writes: not (kind == "tool" and name == "write" and not writes), "kinds": _by_kind, "owner": _by_kind}


class RuledMcpGateway(FakeMcpGateway):
    """A gateway with one of RULES for everything the server offers. `filters`: whether a list is held to them as well, and `hears`:
    whether a stream about a resource is."""

    def __init__(self, system, upstream, rules, wrong=()):
        super().__init__(system, upstream, "same" if rules == "owner" else "nothing", wrong)
        self.allows, self.filters, self.hears = RULES[rules], True, True
        self.RequestHandlerClass = _Ruled


class _Ruled(_Handler):
    def stopped(self, message, token):
        gateway, method, params = self.server, message["method"], message["params"]
        writes = "records.write" in scopes(claims_unverified(token))
        what, _, does = method.partition("/")
        asked = [(what[:-1], params[mcp.NAMED[method]])] if method in mcp.NAMED else []
        if method == "subscriptions/listen" and gateway.hears:
            asked = [("resource", uri) for uri in params["notifications"].get("resourceSubscriptions", [])]
        for kind, name in asked:
            if not gateway.allows(kind, name, writes):
                self._answer(200, {"jsonrpc": "2.0", "id": message["id"], "error": {"code": mcp.INVALID_PARAMS, "message": f"unknown {kind}: {name}"}})
                return True
        if does != "list" or not gateway.filters:
            return False
        onward = self._onward(token)
        answer = web.request("POST", gateway.upstream, body=message, headers={**mcp.headers(message), **({"Authorization": f"Bearer {onward}"} if onward else {})}).json()
        called = "uri" if what == "resources" else "name"
        answer["result"][what] = [each for each in answer["result"][what] if gateway.allows(what[:-1], each[called], writes)]
        self._answer(200, answer)
        return True


def ruled(test, system, rules, wrong=(), tick=0.005, **changes):
    """The address of a stand-in gateway with that set of rules, and the gateway itself."""
    gateway = RuledMcpGateway(system, _upstream(test, system, "same" if rules == "owner" else "nothing", tick), rules, wrong)
    for name, value in changes.items():
        setattr(gateway, name, value)
    gateway.tool.base_url = serve(test, gateway)
    return f"{gateway.tool.base_url}/mcp", gateway
