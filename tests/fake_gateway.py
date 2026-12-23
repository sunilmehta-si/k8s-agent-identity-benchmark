"""A gateway as agentgateway's source describes it: two tokens in, one exchange, and a memory of what came back."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent_identity_bench.jose import claims_unverified
from agent_identity_bench.system import AGENTS, TOOL, Refused
from tests.test_server import serve

MARGIN = 15                                         # seconds before its expiry that a token is forgotten


class FakeGateway(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, system, cache=True):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.system, self.cache, self.entries, self.down = system, cache, {}, False
        self.vague = False                          # whether a refusal by the issuer looks like an outage
        self.actor_optional = False                 # whether it fills in the agent's own token when none was sent
        self.key = lambda login, actor: (login, actor)

    def token(self, login, actor):
        now, key = self.system.clock.now(), self.key(login, actor)
        if self.cache and key in self.entries and self.entries[key][1] > now:
            return self.entries[key][0]
        token = self.system.exchange(AGENTS[0], login, actor, TOOL, ["records.read"])
        self.entries[key] = token, min(claims_unverified(t)["exp"] for t in (token, login)) - MARGIN
        return token


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        gateway, actor = self.server, self.headers.get("X-Actor-Token")
        if gateway.down:
            return self.answer(500, b"backend authentication failed")
        if not actor and gateway.actor_optional:
            actor = gateway.system.own_token(AGENTS[0])
        if not actor:
            return self.answer(400, b"actor token is missing")
        try:
            token = gateway.token(self.headers["Authorization"].removeprefix("Bearer "), actor)
        except Refused as refusal:
            if gateway.vague:
                return self.answer(500, b"backend authentication failed")
            return self.answer(400, f"token exchange failed: {refusal}".encode())
        reply = gateway.system.send(gateway.system.prepare(AGENTS[0], TOOL, self.path[1:], token))
        self.answer(reply.status, json.dumps({"reason": reply.reason, "entry": reply.entry}).encode())

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def behind(test, system, cache=True, **changes):
    """The address of a stand-in gateway in front of `system`, stopped when the test ends."""
    server = FakeGateway(system, cache)
    for name, value in changes.items():
        setattr(server, name, value)
    return serve(test, server)
