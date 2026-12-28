"""A stand-in that speaks the Keycloak endpoints the adapter uses, on top of the reference issuer.

It exists to test the adapter's plumbing: pages, forms, field names, error shapes. It is written from the same reading
of Keycloak's source as the adapter, so it cannot show that the reading is right. Only a run against Keycloak can.
"""
import json
import ssl
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agent_identity_bench import certificate, credentials, keycloak
from agent_identity_bench.clock import SimulatedClock
from agent_identity_bench.jose import claims_unverified
from agent_identity_bench.reference import Issuer
from agent_identity_bench.system import AGENTS, Refused
from tests.keys import key


def identifier(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, name))


class FakeIssuer(Issuer):
    def detach(self, token):
        """From here on this token does not end with the ones it came from."""
        self._parents[claims_unverified(token)["serial"]] = None

    not_before = {}                                 # user -> the second before which a token counts as stale
    disabled = set()                                # users, and clients by their name
    revoked = set()                                 # one token at a time, and none that came from it

    def active(self, token):
        return super().active(token) and self.stands(claims_unverified(token))

    def stands(self, claims):
        """What Keycloak looks at besides the session."""
        return claims["iat"] >= self.not_before.get(claims["sub"], 0) and claims["serial"] not in self.revoked \
            and not {claims["sub"], claims["azp"]} & self.disabled


class FakeKeycloak(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, clock=None, single_hop=True, link_events=False, own_session=False, faults=(), overlooks=(), also=()):
        self.clock = clock or SimulatedClock()
        self.single_hop, self.link_events, self.own_session = single_hop, link_events, own_session
        self.created = []                           # (path, body) of every admin POST, in order
        self.realm = None
        self.clients, self.users, self.codes, self.sessions = {}, {}, {}, {}
        self.permission, self.scopes, self.profiles, self.policies = False, [], [], []
        self.sign_in_fields = []
        self.providers = {}                         # alias -> what the realm was told of a platform it trusts
        self.platform = None                        # the stand-in for that platform, once a test has one
        self.keys, self.keys_read, self.keys_wait = set(), 0, 10     # of that platform, as last read, and how soon again
        self.sign_ins = []                          # the events of agents that got a token for themselves, or were refused one
        self.used = set()
        self.overlooks, self.also = set(overlooks), set(also)       # rules of Keycloak's left out, and rules it does not have
        super().__init__(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        self.issuer = FakeIssuer(key("issuer"), self.clock, 60, frozenset(faults), url=f"{self.url}/realms/aib",
                             ids={name: identifier(f"service-account-{name}") for name in (*AGENTS, "outsider")})
        self.issuer.not_before, self.issuer.revoked, self.issuer.disabled = {}, set(), set()

    # The token endpoint, in Keycloak's terms: scopes choose audiences, and the scope string is longer than what it means.
    def grant(self, form, presented=None):
        kind = form["grant_type"]
        if kind == "password":
            return {"access_token": "admin", "expires_in": 60}
        details = {}
        refusal = self.not_let_in(form, details, presented)
        if kind == "client_credentials":
            self.sign_ins.append({"time": int(self.clock.now() * 1000), "type": "CLIENT_LOGIN_ERROR" if refusal else "CLIENT_LOGIN",
                                  "clientId": form["client_id"], "details": {} if "sign-in-log" in self.overlooks else details,
                                  **({"error": "invalid_client"} if refusal else {})})
        if refusal:
            wrong_secret = details.get("client_auth_method") == "client-secret"
            return self.error(400 if refusal in details.values() else 401, "unauthorized_client" if wrong_secret else "invalid_client", refusal)
        client = self.clients[form["client_id"]]
        if kind == "client_credentials":
            return {"access_token": self.issuer.own_token(form["client_id"])}
        if kind == "authorization_code":
            user, scope = self.codes.pop(form["code"])
            asked = scope.split()
            delegated = [s.rpartition(":")[2] for s in asked if s.startswith("delegation:client:")]
            handed = delegated or [s[4:] for s in asked if s.startswith("for-")]
            audience = handed[0] if handed else "records"
            token = self.issuer.login(identifier(user), "portal", audience, [s for s in asked if "." in s],
                                      bool(delegated) and self.permission)
            session = str(uuid.uuid4())
            self.sessions[session] = token
            reached = [s["protocolMappers"][0]["config"]["included.client.audience"] for s in self.scopes if s["name"] in asked]
            return {"access_token": self.with_session(token, session, list(dict.fromkeys([audience, *reached])))}
        if client["attributes"].get("standard.token.exchange.enabled") != "true":
            return self.error(400, "unauthorized_client", "Standard token exchange is not enabled for the requested client")
        subject = form["subject_token"]
        asked, reachable = form["scope"].split(), {s["name"]: s["protocolMappers"][0]["config"]["included.client.audience"] for s in self.scopes}
        if self.policies and (extra := {s for s in asked if "." in s} - set(claims_unverified(subject)["scope"].split())):
            return self.error(400, "invalid_scope", f"Scopes {sorted(extra)} not present in the initial access token")
        if form["audience"] not in {reachable.get(name) for name in [*asked, *client["defaultClientScopes"]]}:
            return self.error(400, "invalid_request", f"Requested audience not available: {form['audience']}")
        if self.single_hop and "act" in claims_unverified(subject):
            return self.error(400, "invalid_request", "Invalid may_act claim in the subject_token")
        try:
            token = self.issuer.exchange(form["client_id"], subject, form.get("actor_token"), form["audience"],
                                         [s for s in form["scope"].split() if "." in s], self.thumbprint)
        except Refused as refusal:
            return self.error(400, refusal.code, refusal.reason)
        if self.own_session and "act" in claims_unverified(token):
            self.issuer.detach(token)               # "always create a transient session for delegation"
        return {"access_token": token}

    def not_let_in(self, form, details, presented=None):
        """Why this client is not who it says, or None: the rules of AbstractJWTClientValidator, in its order."""
        unknown, client = "Invalid client or Invalid client credentials", self.clients.get(form["client_id"])
        if client is None or form["client_id"] in self.issuer.disabled:
            return unknown
        if client.get("clientAuthenticatorType") == "client-x509":
            details["client_auth_method"] = "client-x509"
            return None if self.is_the_clients(presented, client["attributes"]) else unknown
        if "client_assertion" not in form:
            details["client_auth_method"] = "client-secret"
            return None if client.get("secret") and client["secret"] == form.get("client_secret") else unknown
        credential = form["client_assertion"]
        claims, now = claims_unverified(credential), self.clock.now()
        details |= {"client_assertion_sub": claims["sub"], "client_assertion_issuer": claims["iss"], "client_auth_method": "federated-jwt"}
        if "jti" in claims:
            details["client_assertion_id"] = claims["jti"]
        found = [c for c in self.clients.values() if c["attributes"].get("jwt.credential.sub") == claims["sub"]]
        provider = self.providers.get(found[0]["attributes"]["jwt.credential.issuer"]) if found else None
        if not provider or not (provider["enabled"] or "trust" in self.overlooks) or form["client_assertion_type"] != credentials.ASSERTION[provider["providerId"]]:
            return unknown
        if found[0]["clientId"] != form["client_id"] and "client" not in self.overlooks:
            details["authentication_error_detail"] = "client_id parameter does not match authenticated client"
            return details["authentication_error_detail"]
        if not (self.finds_the_key(credential) and self.platform.verified(credential)) and "signature" not in self.overlooks:
            return unknown
        reason = None
        if claims["aud"] != [self.issuer.url] and "audience" not in self.overlooks:
            reason = "Invalid token audience"
        elif now >= claims["exp"]:
            reason = "Token is not active"
        elif now > claims["iat"] + {"kubernetes": 3600, "spiffe": 300}[provider["providerId"]] and "age" not in self.overlooks:
            reason = "Token was issued too far in the past to be used now"
        elif "ask-the-platform" in self.also and self.platform.vouches(credential) is False:
            reason = "Token is not active"
        elif "once" in self.also and credential in self.used:
            reason = "Token reuse detected"
        self.used.add(credential)
        if reason:
            details["authentication_error_detail"] = reason
        return reason

    def finds_the_key(self, credential):
        """The published keys are read again for a name that is not among them, and not twice in 10 seconds."""
        name = credentials.signer(credential)
        if name not in self.keys and self.clock.now() >= self.keys_read + self.keys_wait:
            self.keys, self.keys_read = self.platform.published(), self.clock.now()
        return name in self.keys

    def is_the_clients(self, presented, wanted):
        """X509ClientAuthenticator: two names are compared, of the certificate and of its authority. Nothing it finds is said.

        That it is expired Keycloak notices while the connection is made. Here that would be by another clock than the test's."""
        if presented is None or not presented.not_before <= self.clock.now() <= presented.not_after:
            return False
        if "trust" not in self.overlooks and self.platform.top(presented.issuer) != wanted["x509.casubjectdn"]:
            return False
        return presented.subject == wanted["x509.subjectdn"] or "client" in self.overlooks

    thumbprint = None                               # set per request from the DPoP header

    def with_session(self, token, session, audiences):
        """The reference has no sessions and names one audience. Keycloak names whatever the scopes that were asked for reach."""
        from agent_identity_bench.jose import sign_jwt
        return sign_jwt({**claims_unverified(token), "sid": session, "aud": audiences}, self.issuer.key, {"kid": self.issuer.kid})

    @staticmethod
    def error(status, code, reason):
        return status, {"error": code, "error_description": reason}

    def events(self):
        kinds = {"login": "CODE_TO_TOKEN", "exchange": "TOKEN_EXCHANGE"}
        out = []
        for event in reversed(self.issuer.events):
            if event["type"] in kinds:
                details = {"token_id": event["token_id"], "actor_id": event["actor"]}
                if self.link_events:
                    details["subject_token_id"] = event["parent_id"]
                failed = event["outcome"] != "ok"
                out.append({"time": int(event["at"] * 1000), "type": kinds[event["type"]] + ("_ERROR" if failed else ""),
                            "userId": event["subject"], "clientId": event["client"], "details": details,
                            **({"error": event["outcome"]} if failed else {})})
        return out


LOGIN_PAGE = """<html><form method="get" action="/search"><input name="q"></form>
<form id="kc-form-login" action="{action}" method="post"><input name="username"><input name="password" type="password">
<input type="hidden" name="credentialId"/><button name="login" type="submit">Sign In</button></form></html>"""
CONSENT_PAGE = """<form class="x" action="{action}" method="POST"><input type="hidden" name="session_code" value="sc-1">
<button name="accept" type="submit" value="Yes">Yes</button><button name="cancel" type="submit">No</button></form>"""


class Handler(BaseHTTPRequestHandler):
    server: FakeKeycloak

    def answer(self, status, body=b"", **headers):
        content = body if isinstance(body, bytes) else body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        self.handle_any(None)

    def do_DELETE(self):
        self.handle_any(None)

    def do_PUT(self):
        self.do_POST()

    def do_POST(self):
        self.handle_any(self.rfile.read(int(self.headers.get("Content-Length") or 0)))

    def handle_any(self, body):
        parts = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(parts.query))
        if parts.path.startswith("/admin/realms"):
            return self.admin(parts.path[len("/admin/realms"):], query, body)
        endpoint = parts.path.rpartition("/")[2]
        form = dict(urllib.parse.parse_qsl(body.decode())) if body else {}
        return getattr(self, f"on_{endpoint}")(query, form)

    def on_certs(self, _query, _form):
        self.answer(200, {"keys": [{**self.server.issuer.key.public.jwk(), "kid": self.server.issuer.kid, "use": "sig", "alg": "RS256"}]})

    def on_introspect(self, _query, form):
        distrusted = "end-tokens-with-trust" in self.server.also and not all(p["enabled"] for p in self.server.providers.values())
        self.answer(200, {"active": self.server.issuer.active(form["token"]) and not distrusted})

    def on_revoke(self, _query, form):
        if self.server.not_let_in(form, {}, self.presented()):
            return self.answer(401, {"error": "invalid_client"})
        if claims_unverified(form["token"])["azp"] != form["client_id"]:
            return self.answer(400, {"error": "invalid_request", "error_description": "Unmatching clients"})
        if not self.server.issuer.active(form["token"]):
            return self.answer(200, {"error": "invalid_token", "error_description": "Invalid token"})
        self.server.issuer.revoked.add(claims_unverified(form["token"])["serial"])
        self.answer(200)

    def presented(self):
        """The certificate this connection was made with, if it is one that has such a thing."""
        shown = self.connection.getpeercert(binary_form=True) if isinstance(self.connection, ssl.SSLSocket) else None
        return certificate.read(certificate.pem("CERTIFICATE", shown)) if shown else None

    def on_token(self, _query, form):
        proof = self.headers.get("DPoP")
        if proof:
            from agent_identity_bench.jose import PublicKey, split
            scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
            if split(proof)[1]["htu"] != f"{scheme}://{self.headers['Host']}{self.path}":       # where it came in, and not KC_HOSTNAME
                return self.answer(400, {"error": "invalid_request", "error_description": "DPoP HTTP URL mismatch"})
            self.server.thumbprint = PublicKey.from_jwk(split(proof)[0]["jwk"]).thumbprint
        else:
            self.server.thumbprint = None
        granted = self.server.grant(form, self.presented())
        self.answer(*granted) if isinstance(granted, tuple) else self.answer(200, granted)

    # Signing in: a page, a post, a redirect to the consent page, a post, a redirect with the code.
    def on_auth(self, query, _form):
        if query["client_id"] not in self.server.clients:
            return self.answer(400, "<html>Client not found.</html>")
        action = f"{self.server.url}/realms/aib/login-actions/authenticate?{urllib.parse.urlencode(query)}".replace("&", "&amp;")
        self.answer(200, LOGIN_PAGE.format(action=action), Set_Cookie="AUTH_SESSION_ID=1; Path=/realms/aib/; HttpOnly")

    def on_authenticate(self, query, form):
        self.server.sign_in_fields.append(sorted(form))
        if self.headers.get("Cookie") != "AUTH_SESSION_ID=1" or self.server.users.get(form["username"]) != form["password"]:
            return self.answer(200, LOGIN_PAGE.format(action="/realms/aib/login-actions/authenticate"))
        self.answer(302, Location=f"/realms/aib/login-actions/consent?{urllib.parse.urlencode({**query, 'user': form['username']})}")

    def on_consent(self, query, form):
        if "accept" not in form:
            return self.answer(200, CONSENT_PAGE.format(action="?" + urllib.parse.urlencode(query).replace("&", "&amp;")))
        assert form["session_code"] == "sc-1"
        code = str(uuid.uuid4())
        self.server.codes[code] = (query["user"], query["scope"])
        self.answer(302, Location=f"{query['redirect_uri']}?{urllib.parse.urlencode({'state': query['state'], 'code': code})}")

    def end_sessions(self, user):
        for session, token in list(self.server.sessions.items()):
            if claims_unverified(token)["sub"] == user:
                self.server.issuer.revoke(self.server.sessions.pop(session))

    def admin(self, path, query, body):
        server = self.server
        if self.headers.get("Authorization") != "Bearer admin":
            return self.answer(401, {"error": "HTTP 401 Unauthorized"})
        if self.command == "DELETE" and path.endswith(f"/permission/scope/{identifier('permission')}"):
            server.permission = False
            return self.answer(204)
        if self.command == "DELETE" and "/consents/" in path:
            if path.rpartition("/")[2] != "portal":
                return self.answer(404, {"error": "Consent nor offline token not found"})
            self.end_sessions(path.split("/")[3])
            return self.answer(204)
        if self.command == "DELETE":
            token = server.sessions.pop(path.rpartition("/")[2], None)
            if token is None:
                return self.answer(404, {"error": "Sesssion not found"})
            server.issuer.revoke(token)
            return self.answer(204)
        if self.command == "POST" and path.endswith("/logout"):
            user = path.split("/")[3]
            server.issuer.not_before[user] = int(server.clock.now())
            self.end_sessions(user)
            return self.answer(204)
        if self.command == "PUT" and "/client-policies/" in path:
            document = json.loads(body)
            if path.endswith("/profiles"):
                server.profiles = document["profiles"]
            else:
                assert {n for p in document["policies"] for n in p["profiles"]} <= {p["name"] for p in server.profiles}
                server.policies = document["policies"]
            return self.answer(204)
        if self.command == "PUT":
            document, (kind, wanted) = json.loads(body), path.split("/")[2:4]
            if kind == "identity-provider":
                alias = path.rpartition("/")[2]
                assert document["config"] == server.providers[alias]["config"], "sent back whole"
                server.providers[alias] = document
                return self.answer(204)
            assert document["id"] == wanted, "sent back whole"
            if "secret" in document:
                server.clients[document["clientId"]]["secret"] = document["secret"]
            if kind == "clients":
                server.clients[document["clientId"]]["attributes"] = document["attributes"]
            who = document["clientId"] if kind == "clients" else wanted
            (server.issuer.disabled.discard if document["enabled"] else server.issuer.disabled.add)(who)
            return self.answer(204)
        if self.command == "POST" and path.endswith("/client-secret"):
            next(c for n, c in server.clients.items() if identifier(n) == path.split("/")[3])["secret"] = "another"
            return self.answer(200, {"type": "secret", "value": "another"})
        if self.command == "POST":
            document = json.loads(body)
            server.created.append((path, document))
            if path == "":
                server.issuer.lifetime = document["accessTokenLifespan"]
            elif path.endswith("/identity-provider/instances"):
                server.providers[document["alias"]] = document
            elif path.endswith("/clients"):
                server.clients[document["clientId"]] = {"attributes": {}, **document}
            elif path.endswith("/client-scopes"):
                server.scopes.append(document)
            elif path.endswith("/users"):
                server.users[document["username"]] = document["credentials"][0]["value"]
            elif path.endswith("/permission/scope"):
                server.permission = True
            return self.answer(201)
        if path.endswith("/client-policies/policies"):
            return self.answer(200, {"policies": server.policies})
        if path.endswith("/permission/scope/search"):
            found = server.permission and query["name"] == keycloak.MAY_ACT
            return self.answer(200, {"id": identifier("permission"), "name": query["name"]}) if found else self.answer(204)
        if path.endswith("/clients"):
            # A search answers with whatever contains the name, as Keycloak's user search does.
            return self.answer(200, [{"id": identifier(n), "clientId": n} for n in [*server.clients, "admin-permissions", "planner-2"]])
        if path.count("/") == 3 and path.split("/")[2] in ("users", "clients"):
            key, names = ("username", server.users) if "/users/" in path else ("clientId", server.clients)
            wanted = path.rpartition("/")[2]
            name = next(n for n in names if identifier(n) == wanted)
            return self.answer(200, {"id": wanted, key: name, "enabled": not {name, wanted} & server.issuer.disabled,
                                     "notBefore": server.issuer.not_before.get(wanted, 0),
                                     **({"attributes": server.clients[name]["attributes"]} if key == "clientId" else {})})
        if path.endswith("/users"):
            return self.answer(200, [{"id": identifier(n), "username": n} for n in server.users])
        if path.endswith("/service-account-user"):
            wanted = path.split("/")[3]
            name = next(n for n in server.clients if identifier(n) == wanted)
            return self.answer(200, {"id": identifier(f"service-account-{name}")})
        if "/identity-provider/instances/" in path:
            return self.answer(200, server.providers[path.rpartition("/")[2]])
        if path.endswith("/events"):
            return self.answer(200, server.sign_ins[::-1] if query["type"].startswith("CLIENT_LOGIN") else server.events())
        return self.answer(404, {"error": "HTTP 404 Not Found"})

    def log_message(self, *_args):
        pass


