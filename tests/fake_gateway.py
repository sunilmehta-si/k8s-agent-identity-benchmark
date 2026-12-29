"""A gateway as agentgateway's source describes it: two tokens in, one exchange, and a memory of what came back."""
import json
import ssl
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent_identity_bench import certificate
from agent_identity_bench.cluster import Step
from agent_identity_bench.credentials import X509, subject
from agent_identity_bench.jose import claims_unverified
from agent_identity_bench.system import AGENTS, TOOL, Refused
from tests.certificates import TlsServer
from tests.fake_platform import FakePlatform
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
    protocol_version = "HTTP/1.1"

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


class GuardedGateway(FakeGateway):
    """The same, asking who is calling. `wants`: nobody, any workload, or the one the agent's own token is for."""

    def __init__(self, system, door):
        super().__init__(system)
        self.wants = {"open": None, "known": "any", "matched": "its", "strict": "its"}[door]
        self.limit, self.names_caller = (60, True) if door == "strict" else (None, False)
        self.ends_with_certificate = False          # which agentgateway has no setting for
        self.asks = door != "open"                 # or it only shows a certificate, and lets everybody in
        self.lines = []


class _Guarded(_Handler):
    caller = None

    def setup(self):
        super().setup()
        self.opened = self.server.system.clock.now()
        shown = self.connection.getpeercert(binary_form=True) if isinstance(self.connection, ssl.SSLSocket) else None
        self.caller = certificate.read(certificate.pem("CERTIFICATE", shown)) if shown else None
        # agentgateway refuses these while the connection is made. Here that would be by another clock than the test's.
        self.late = self.expired()

    def expired(self):
        return self.caller is not None and self.caller.not_after < self.server.system.clock.now()

    def do_POST(self):
        gateway, now = self.server, self.server.system.clock.now()
        who = self.caller.uris[0] if self.caller else None
        address = f"{self.client_address[0]}:{self.client_address[1]}"
        gateway.lines.append(f"info request src.addr={address} http.path={self.path}" + (f" caller={who}" if gateway.names_caller else ""))
        if gateway.asks and gateway.wants and (who is None or self.late):
            return self.answer(401, b"certificate required" if who is None else b"certificate expired")
        if gateway.ends_with_certificate and self.expired():
            self.close_connection = True
            return None
        if gateway.asks and gateway.wants == "its" and who != subject(X509, claims_unverified(self.headers["X-Actor-Token"])["azp"]):
            return self.answer(403, b"authorization failed")
        self.last = gateway.limit is not None and now - self.opened >= gateway.limit
        return super().do_POST()

    last = False

    def end_headers(self):
        if self.last:
            self.send_header("Connection", "close")
        super().end_headers()


class GuardedPlatform(FakePlatform):
    """SPIRE for both ends: the gateway takes certificates of its authorities, and shows one of the key it signs with."""

    def __init__(self, clock, server, gateway, **options):
        super().__init__(X509, clock, {}, "", **options)
        self.server, self.gateway, self.follows = server, gateway, {"trust", "certificate"}

    def authority(self):
        return "".join(one.certificate for _, one in self._published)

    def take(self, step):
        if step == "log":
            return Step(step, self.clock.now(), "\n".join(self.gateway.lines))
        taken = super().take(step)
        if step == "prepare" and "trust" in self.follows:
            self.server.trust(self.next.certificate)
        if step == "activate" and "certificate" in self.follows:
            self.server.shows(self.signs.name, self.signs.its)
        return taken


def guarded(test, system, door, **changes):
    """The address of a stand-in gateway set up as `door`, the platform its callers are from, and the gateway itself."""
    gateway = GuardedGateway(system, door)
    for name, value in changes.items():
        setattr(gateway, name, value)
    if door == "open":
        gateway.RequestHandlerClass = _Guarded
        return serve(test, gateway), GuardedPlatform(system.clock, None, gateway), gateway
    test.addCleanup(gateway.server_close)
    with tempfile.NamedTemporaryFile("w") as file:
        platform = GuardedPlatform(system.clock, None, gateway)
        file.write(platform.authority())
        file.flush()
        platform.server = TlsServer(_Guarded, file.name, behind=gateway)
    if not gateway.asks:
        platform.server.asks_nobody()
    serve(test, platform.server)
    return platform.server.url, platform, gateway
