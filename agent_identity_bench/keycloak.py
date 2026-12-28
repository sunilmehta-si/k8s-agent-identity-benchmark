"""Keycloak as a system under test: the realm the checks need, and the requests that go to it.

Written from Keycloak 26.8.4's source and documentation (docs/facts.md). The cluster workflow runs it against the real
one; the unit tests use a stand-in that speaks the same endpoints.
"""
from __future__ import annotations

import secrets
import urllib.parse
from collections.abc import Callable, Iterable
from html.parser import HTMLParser
from pathlib import Path

from . import credentials, keycloak_withdrawal, web
from .clock import Clock, RealClock
from .dpop import make_proof
from .jose import PrivateKey, claims_unverified
from .scenario import Walk
from .system import AGENTS, OTHER_TOOL, OUTSIDER, TOOL, USERS, Refused, Request, SystemFailure, Withdrawn
from .tool import ACTIONS, Reply, scope_for

REALM = "aib"
PORTAL = "portal"                                   # the application the user signs in to
REDIRECT = "http://portal.invalid/callback"         # never opened: the code is read from the redirect itself
MAY_ACT = "agents may act for users"                # the permission that lets a delegation happen
TOOLS = (TOOL, OTHER_TOOL)
WORKLOADS = (*AGENTS, OUTSIDER)
EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TYPE = "urn:ietf:params:oauth:token-type:access_token"
BUILTIN_SCOPES = ["acr", "basic", "profile", "roles", "web-origins"]
EVENT_TYPES = ("CODE_TO_TOKEN", "TOKEN_EXCHANGE")
HANDOVER = "handover"                               # what the checks show an agent's pod to be given its credential
AUTHORITY = "x509.casubjectdn"                      # a client's setting: whose certificates it signs in with
SIGN_IN_EVENT = "CLIENT_LOGIN"                      # an agent getting a token for itself
EVENT_CAP = 10_000
# What the token endpoint answers when the setup is wrong rather than the request refused.
SETUP_ERRORS = {"invalid_client", "unauthorized_client", "unsupported_grant_type"}


def new_secrets() -> dict[str, str]:
    """One random secret per client and user, and the handover key, for one run of a throwaway cluster."""
    return {name: secrets.token_urlsafe(24) for name in (PORTAL, *WORKLOADS, *TOOLS, *USERS, HANDOVER)}


def for_agent(agent: str) -> str:
    """The scope whose only effect is to put `agent` in the token's audience, so that it may exchange it."""
    return f"for-{agent}"


def reaches(agent: str) -> str:
    """The same effect as a default scope that no token names, for a realm in which nobody may ask for more scopes."""
    return f"reaches-{agent}"


def _audience_scope(name: str, audience: str, named: bool = True) -> dict:
    return {"name": name, "protocol": "openid-connect",
            "attributes": {"include.in.token.scope": str(named).lower(), "display.on.consent.screen": str(named).lower()},
            "protocolMappers": [{"name": f"audience {audience}", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                                 "config": {"included.client.audience": audience, "access.token.claim": "true",
                                            "id.token.claim": "false"}}]}


def realm_settings(lifetime: int) -> dict:
    return {"realm": REALM, "enabled": True, "sslRequired": "none", "adminPermissionsEnabled": True,
            "accessTokenLifespan": lifetime, "eventsEnabled": True, "eventsExpiration": 7200,
            "enabledEventTypes": [f"{t}{e}" for t in (*EVENT_TYPES, SIGN_IN_EVENT) for e in ("", "_ERROR")]}


def client_scopes() -> list[dict]:
    return [_audience_scope(scope_for(tool, action), tool) for tool in TOOLS for action in ACTIONS] \
        + [_audience_scope(for_agent(agent), agent) for agent in AGENTS]


def downscoping() -> tuple[dict, dict]:
    """The client profile and policy that make Keycloak refuse an exchange for more than the subject token has."""
    return ({"profiles": [{"name": "downscope", "executors": [{"executor": "downscope-assertion-grant-enforcer", "configuration": {}}]}]},
            {"policies": [{"name": "downscope every exchange", "enabled": True, "profiles": ["downscope"],
                           "conditions": [{"condition": "any-client", "configuration": {}}]}]})


def trusted(way: str) -> dict:
    """The platform whose word the realm takes for who a workload is, as an identity provider named after the way."""
    config = {credentials.KUBERNETES: {"issuer": credentials.CLUSTER_ISSUER},
              credentials.SPIFFE: {"trustDomain": credentials.TRUST_DOMAIN, "bundleEndpoint": credentials.SPIFFE_KEYS}}[way]
    return {"alias": way, "providerId": way, "enabled": True, "config": config}


def _signs_in(name: str, secret: dict[str, str], way: str, authority: str | None) -> dict:
    """The part of an agent's client that says what it signs in with. With a platform's word it has no secret to lose.

    `authority`: the name of who has to have signed its certificate. The realm has no place for that, only each client.
    """
    exchanges = {"standard.token.exchange.enabled": "true"}
    if way == credentials.SECRET:
        return {"secret": secret[name], "attributes": exchanges}
    if way in credentials.CERTIFICATES:
        if not authority:
            raise SystemFailure("a client that signs in with a certificate has to be told whose")
        return {"clientAuthenticatorType": "client-x509", "attributes": {
            **exchanges, "x509.subjectdn": credentials.distinguished_name(way, name), AUTHORITY: authority, "x509.allow.regex.pattern.comparison": "false"}}
    return {"clientAuthenticatorType": "federated-jwt",
            "attributes": {**exchanges, "jwt.credential.issuer": way, "jwt.credential.sub": credentials.subject(way, name)}}


def clients(secret: dict[str, str], sign_in: str = credentials.SECRET, authority: str | None = None) -> list[dict]:
    """Every agent may ask for every tool scope on its own behalf: whether a delegation holds it back is the question."""
    common = {"protocol": "openid-connect", "enabled": True, "publicClient": False, "fullScopeAllowed": False,
              "directAccessGrantsEnabled": False}
    asked = [s["name"] for s in client_scopes()]
    portal = {**common, "clientId": PORTAL, "secret": secret[PORTAL], "standardFlowEnabled": True, "consentRequired": True,
              "redirectUris": [REDIRECT], "defaultClientScopes": BUILTIN_SCOPES, "optionalClientScopes": [*asked, "delegation:client"]}
    agents = [{**common, "clientId": name, **_signs_in(name, secret, sign_in, authority), "standardFlowEnabled": False, "serviceAccountsEnabled": True,
               "defaultClientScopes": BUILTIN_SCOPES, "optionalClientScopes": asked} for name in WORKLOADS]
    tools = [{**common, "clientId": name, "secret": secret[name], "standardFlowEnabled": False} for name in TOOLS]
    return [*tools, *agents, portal]                # the audience mappers name the tools, so those come first


def user(name: str, password: str) -> dict:
    """With a complete profile and nothing left to do, or the sign-in would stop at a form asking for the rest."""
    return {"username": name, "enabled": True, "email": f"{name}@example.invalid", "emailVerified": True, "firstName": name.title(),
            "lastName": "Example", "requiredActions": [], "credentials": [{"type": "password", "value": password, "temporary": False}]}


class Admin:
    """The Admin REST API, signed in again before the short-lived admin token ends."""

    def __init__(self, base: str, username: str, password: str, clock: Clock) -> None:
        self.base, self._username, self._password, self.clock = base.rstrip("/"), username, password, clock
        self._token, self._until = "", 0.0

    def _authorization(self) -> dict[str, str]:
        if self.clock.now() >= self._until:
            answer = web.request("POST", f"{self.base}/realms/master/protocol/openid-connect/token", form={
                "grant_type": "password", "client_id": "admin-cli", "username": self._username, "password": self._password})
            document = answer.json()
            if answer.status != 200 or not isinstance(document, dict) or "access_token" not in document:
                raise SystemFailure(f"{answer.where}: the administrator could not sign in ({answer.status})")
            self._token, self._until = document["access_token"], self.clock.now() + document.get("expires_in", 60) / 2
        return {"Authorization": f"Bearer {self._token}"}

    def send(self, method: str, path: str, body: object = None) -> web.Response:
        answer = web.request(method, f"{self.base}/admin/realms{path}", body=body, headers=self._authorization())
        if not 200 <= answer.status < 300:
            raise SystemFailure(f"{method} {answer.where}: answered {answer.status}: {answer.text[:300]}")
        return answer

    def get(self, path: str) -> object:
        return self.send("GET", path).json()

    def one(self, path: str, key: str, value: str) -> dict:
        """The one object at `path` whose `key` is exactly `value`: Keycloak's own searches also match parts of names."""
        listed = self.get(path)
        found = [item for item in listed if isinstance(item, dict) and item.get(key) == value] if isinstance(listed, list) else []
        if len(found) != 1:
            raise SystemFailure(f"{path.partition('?')[0]}: {len(found)} entries with {key} {value}")
        return found[0]

    def client_id(self, name: str) -> str:
        return self.one(f"/{REALM}/clients?clientId={urllib.parse.quote(name)}", "clientId", name)["id"]

    def is_downscoped(self) -> bool:
        """Read from the realm itself, so that a result cannot say one thing of a realm set up as another."""
        found = self.get(f"/{REALM}/client-policies/policies")
        if not isinstance(found, dict):
            raise SystemFailure("the realm's client policies are not an object")
        wanted = downscoping()[1]["policies"][0]
        return any(p.get("name") == wanted["name"] and p.get("enabled") for p in found.get("policies") or [])

    def change(self, path: str, **fields: object) -> None:
        """A user, a client or a provider, sent back whole: what a partial one leaves out is not always left alone."""
        found = self.get(path)
        if not isinstance(found, dict):
            raise SystemFailure(f"{path} is not an object")
        self.send("PUT", path, {**found, **fields})

    def enable(self, path: str, enabled: bool) -> None:
        self.change(path, enabled=enabled)

    def permissions(self) -> str:
        return f"/{REALM}/clients/{self.client_id('admin-permissions')}/authz/resource-server"

    def allow_delegation(self) -> None:
        """Who may act for whom: without this Keycloak drops the delegation scope and says so only in its own log."""
        self.send("POST", f"{self.permissions()}/permission/scope", {"name": MAY_ACT, "resourceType": "Users", "scopes": ["delegate"],
                                                                      "policies": ["agents"]})

    def forbid_delegation(self) -> None:
        at = f"{self.permissions()}/permission/scope"
        found = self.get(f"{at}/search?{urllib.parse.urlencode({'name': MAY_ACT})}")
        if not isinstance(found, dict) or "id" not in found:
            raise SystemFailure(f"no permission named {MAY_ACT}")
        self.send("DELETE", f"{at}/{found['id']}")


def set_up(admin: Admin, secret: dict[str, str], lifetime: int, downscope: bool = False, sign_in: str = credentials.SECRET,
           authority: str | None = None) -> None:
    """A fresh realm. Built through the API and not by import: an import that lists client scopes leaves out the built-in
    ones, and `delegation:client` is one of those."""
    admin.send("POST", "", realm_settings(lifetime))
    for scope in client_scopes():
        admin.send("POST", f"/{REALM}/client-scopes", scope)
    following = dict(zip(AGENTS, AGENTS[1:])) if downscope else {}
    for agent in following.values():
        admin.send("POST", f"/{REALM}/client-scopes", _audience_scope(reaches(agent), agent, named=False))
    if sign_in in credentials.ASSERTION:
        admin.send("POST", f"/{REALM}/identity-provider/instances", trusted(sign_in))
    for client in clients(secret, sign_in, authority):
        if client["clientId"] in following:         # who comes next is then the realm's to say, and not in the user's token
            client = {**client, "defaultClientScopes": [*client["defaultClientScopes"], reaches(following[client["clientId"]])]}
        admin.send("POST", f"/{REALM}/clients", client)
    for name in USERS:
        admin.send("POST", f"/{REALM}/users", user(name, secret[name]))
    admin.send("POST", f"{admin.permissions()}/policy/client", {"name": "agents", "logic": "POSITIVE",
                                                                 "clients": [admin.client_id(agent) for agent in AGENTS]})
    admin.allow_delegation()
    if downscope:
        profiles, policies = downscoping()
        admin.send("PUT", f"/{REALM}/client-policies/profiles", profiles)
        admin.send("PUT", f"/{REALM}/client-policies/policies", policies)


class _Form(HTMLParser):
    """The first form on a page that is sent with POST: where it goes, what it carries, what it asks for."""

    def __init__(self, page: str) -> None:
        super().__init__()
        self.action: str | None = None
        self.hidden: dict[str, str] = {}
        self.names: set[str] = set()
        self._inside = False
        self.feed(page)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        if tag == "form" and self.action is None and values.get("method", "").lower() == "post":
            self.action, self._inside = values.get("action", ""), True
        elif self._inside and tag in ("input", "button") and "name" in values:
            self.names.add(values["name"])
            if values.get("type") == "hidden":
                self.hidden[values["name"]] = values.get("value", "")

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._inside = False


class KeycloakSystem:
    evidence = "measured"
    portal = PORTAL

    def __init__(self, base: str, tools: dict[str, str], secret: dict[str, str], admin: Admin, *, mode: str, lifetime: float,
                 sender_constrained: bool = True, downscoped: bool = False, clock: Clock | None = None,
                 sign_in: str = credentials.SECRET, credential: Callable[[str], str] | None = None, tls: tuple[str, Path] | None = None) -> None:
        """`tls`: where the same Keycloak takes certificates, and the authority its own is from."""
        self.base, self.tools, self.mode, self.lifetime = base.rstrip("/"), tools, mode, lifetime
        self.clock = clock or RealClock()
        self.sender_constrained, self.downscoped = sender_constrained, downscoped
        self._secret, self.admin = secret, admin
        # How the agents sign in, and where each one's credential is to be had. The portal and the tools have secrets.
        self.sign_in, self._credential = sign_in, credential or (lambda agent: self._secret[agent])
        self.disabled: set[str] = set()             # clients this run disabled itself
        self._keys = {name: PrivateKey.generate() for name in WORKLOADS} if sender_constrained else {}
        self._endpoint = f"{self.base}/realms/{REALM}/protocol/openid-connect"
        self._tls = tls
        self.names = {name: name for name in WORKLOADS}
        for name in USERS:
            self.names[admin.one(f"/{REALM}/users?exact=true&username={name}", "username", name)["id"]] = name
        for name in WORKLOADS:
            account = admin.get(f"/{REALM}/clients/{admin.client_id(name)}/service-account-user")
            self.names[account["id"]] = name

    def user_path(self, user: str) -> str:
        return f"/{REALM}/users/{next(identifier for identifier, name in self.names.items() if name == user)}"

    def client_path(self, name: str) -> str:
        return f"/{REALM}/clients/{self.admin.client_id(name)}"

    # --- signing in ---------------------------------------------------------------------------------------------------

    def login(self, user: str, audience: str, scope: Iterable[str], delegate: bool) -> str:
        wanted = ["openid", *scope]
        if audience in AGENTS:
            wanted.append(f"delegation:client:{audience}" if delegate else for_agent(audience))
        code = self._sign_in(user, " ".join(wanted))
        return self._token(PORTAL, {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT})

    def _sign_in(self, user: str, scope: str) -> str:
        """The browser part of the code flow: sign in, agree to the consent screen, read the code off the redirect."""
        browser, state = web.Browser(), secrets.token_urlsafe(16)
        answer = browser.request("GET", f"{self._endpoint}/auth?" + urllib.parse.urlencode({
            "client_id": PORTAL, "response_type": "code", "redirect_uri": REDIRECT, "scope": scope, "state": state}))
        signed_in = False
        for _ in range(8):
            location = answer.headers.get("Location")
            if location and 300 <= answer.status < 400:
                target = urllib.parse.urljoin(answer.url, location)
                if target.startswith(REDIRECT):
                    return _code(target, state)
                answer = browser.request("GET", self._own(target))
                continue
            form = _Form(answer.text)
            if form.action is None:
                raise SystemFailure(f"{answer.where}: answered {answer.status} without a form while signing in {user}")
            if "password" in form.names:
                if signed_in:
                    raise SystemFailure(f"{answer.where}: the password of {user} was not accepted")
                fields, signed_in = {**form.hidden, "username": user, "password": self._secret[user]}, True
            elif "accept" in form.names:
                fields = {**form.hidden, "accept": "Yes"}
            else:
                raise SystemFailure(f"{answer.where}: an unexpected page while signing in {user}, asking for {sorted(form.names)}")
            answer = browser.request("POST", self._own(urllib.parse.urljoin(answer.url, form.action)), form=fields)
        raise SystemFailure(f"signing in {user} did not end")

    def _own(self, url: str) -> str:
        """A page may only send the password on to the Keycloak it came from."""
        if not url.startswith(f"{self.base}/"):
            raise SystemFailure(f"the sign-in page leads to another host: {url.split('?', 1)[0]}")
        return url

    # --- tokens -------------------------------------------------------------------------------------------------------

    def _post(self, what: str, client: str, form: dict[str, str], credential: str | None = None, proof_key: PrivateKey | None = None) -> web.Response:
        """A request of `client` to one of the endpoints, saying who is asking: in the form, or with a certificate before it.

        The credential is asked for every time, for one from a platform is replaced."""
        way = self.sign_in if client in WORKLOADS else credentials.SECRET
        if credential is None:
            credential = self._credential(client) if client in WORKLOADS else self._secret[client]
        form = {"client_id": client, **credentials.parameters(way, credential), **form}
        url, send = f"{self._endpoint}/{what}", web.request
        if way in credentials.CERTIFICATES:
            if self._tls is None:
                raise SystemFailure("a certificate can only be shown over TLS, and where Keycloak speaks it was not said")
            base, authority = self._tls
            url, send = base + url.removeprefix(self.base), web.Browser(authority=authority, identity=credential).request
        # A proof names the address the request goes to, whatever name Keycloak has for itself.
        headers = {"DPoP": make_proof(proof_key, "POST", url, self.clock.now())} if proof_key else {}
        return send("POST", url, form=form, headers=headers)

    def _token(self, client: str, form: dict[str, str], proof_key: PrivateKey | None = None, credential: str | None = None) -> str:
        """`credential`: one of the caller's choosing. That it is not taken is then what was asked about, and not a mistake in the set-up."""
        try:
            answer = self._post("token", client, form, credential, proof_key)
        except web.TlsRefused as refusal:
            if credential is None:
                raise
            raise Refused("tls", refusal.alert) from refusal
        document = answer.json()
        if not isinstance(document, dict):
            raise SystemFailure(f"{answer.where}: answered {answer.status} with something that is not an object")
        if answer.status == 200 and isinstance(document.get("access_token"), str):
            return document["access_token"]
        error, reason = str(document.get("error")), str(document.get("error_description", ""))
        # A wrong secret is `unauthorized_client` with a 401. With a 400 the same code means the client is set up wrong.
        unknown = error == "invalid_client" or (answer.status == 401 and error == "unauthorized_client")
        # The proof is made right here, and nobody asks what Keycloak does with a wrong one.
        if 400 <= answer.status < 500 and "error" in document and not reason.startswith("DPoP") and (
                error not in SETUP_ERRORS or client in self.disabled or (credential is not None and unknown)):
            raise Refused(error, reason)
        raise SystemFailure(f"{answer.where}: answered {answer.status}: {error}: {reason}")

    def own_token(self, agent: str) -> str:
        return self._token(agent, {"grant_type": "client_credentials"})

    def sign_in_as(self, agent: str, credential: str) -> str:
        """The same with a credential of the caller's choosing. Raises Refused when Keycloak does not take it for the agent's."""
        return self._token(agent, {"grant_type": "client_credentials"}, credential=credential)

    def exchange(self, client: str, subject_token: str, actor_token: str | None, audience: str, scope: Iterable[str]) -> str:
        wanted = [*scope, *([for_agent(audience)] if audience in AGENTS and not self.downscoped else [])]
        form = {"grant_type": EXCHANGE_GRANT, "subject_token": subject_token, "subject_token_type": ACCESS_TYPE, "requested_token_type": ACCESS_TYPE,
                "audience": audience, "scope": " ".join(wanted)}
        if actor_token is not None:
            form |= {"actor_token": actor_token, "actor_token_type": ACCESS_TYPE}
        # Only the token a tool will see is bound to its holder's key: one handed on has to work for the next agent.
        return self._token(client, form, self._keys.get(client) if audience in TOOLS else None)

    # --- tools --------------------------------------------------------------------------------------------------------

    def prepare(self, caller: str, tool: str, action: str, token: str) -> Request:
        proof = None
        if "cnf" in claims_unverified(token):
            proof = make_proof(self._keys[caller], "POST", f"{self.tools[tool]}/{action}", self.clock.now(), token)
        return Request(tool, action, token, proof)

    def send(self, request: Request) -> Reply:
        headers = {"Authorization": f"{'DPoP' if request.proof else 'Bearer'} {request.token}"}
        if request.proof:
            headers["DPoP"] = request.proof
        answer = web.request("POST", f"{self.tools[request.tool]}/{request.action}", headers=headers)
        document = answer.json()
        if not isinstance(document, dict) or not isinstance(document.get("entry"), dict):
            raise SystemFailure(f"{answer.where}: answered {answer.status}: {answer.text[:300]}")
        return Reply(answer.status, str(document.get("reason")), document["entry"])

    # --- revocation and logs ------------------------------------------------------------------------------------------

    def revoke(self, user: str, login_token: str) -> None:
        """The user's session is ended, as signing out does. Tokens already issued are left to Keycloak's own rules."""
        session = claims_unverified(login_token).get("sid")
        if not isinstance(session, str):
            raise SystemFailure("the user's token names no session to end")
        self.admin.send("DELETE", f"/{REALM}/sessions/{urllib.parse.quote(session, safe='')}")

    def revoke_token(self, token: str) -> None:
        """RFC 7009, as the client the token was issued to: Keycloak takes it from no other."""
        client = claims_unverified(token)["azp"]
        answer = self._post("revoke", client, {"token": token})
        if answer.status != 200 or answer.body:         # a token it did not take is a 200 with an error in it
            raise SystemFailure(f"{answer.where}: answered {answer.status} to {client}: {answer.text[:300]}")

    def distrust(self, agent: str) -> Callable[[], None]:
        """Stop taking what the agent signs in with, as near to its source as Keycloak has a setting: the whole platform's word,
        or this agent's secret, or the authority this agent's certificate is from. Returns how to put it back."""
        if self.sign_in == credentials.SECRET:
            path = self.client_path(agent)
            self.admin.send("POST", f"{path}/client-secret")
            return lambda: self.admin.change(path, secret=self._secret[agent])
        if self.sign_in in credentials.CERTIFICATES:
            return self.name_authority(agent, "CN=nobody")
        path = f"/{REALM}/identity-provider/instances/{self.sign_in}"
        self.admin.enable(path, False)
        return lambda: self.admin.enable(path, True)

    def name_authority(self, agent: str, name: str) -> Callable[[], None]:
        """Tell this agent's client whose certificates to take from now on. Returns how to put it back."""
        path = self.client_path(agent)
        before = self.admin.get(path)["attributes"]
        self.admin.change(path, attributes={**before, AUTHORITY: name})
        return lambda: self.admin.change(path, attributes=before)

    def withdraw(self, way: str, journey: Walk) -> Withdrawn:
        return keycloak_withdrawal.withdraw(self, way, journey)

    def tool_log(self) -> list[dict]:
        entries: list[dict] = []
        for url in self.tools.values():
            answer = web.request("GET", f"{url}/log")
            listed = answer.json()
            if answer.status != 200 or not isinstance(listed, list):
                raise SystemFailure(f"{answer.where}: answered {answer.status} without a log")
            entries += listed
        return entries

    def issuer_log(self) -> list[dict]:
        """Keycloak's events, oldest first. `parent_id` stays empty: the exchange event names the client the subject token
        was issued for and not the token, so nothing here pretends otherwise."""
        return [_event(raw) for raw in self._events(*EVENT_TYPES)]

    def sign_in_log(self) -> list[dict]:
        """Every time an agent got a token for itself, or was refused one, with what Keycloak kept of the credential."""
        return [_sign_in(raw) for raw in self._events(SIGN_IN_EVENT)]

    def _events(self, *kinds: str) -> list[dict]:
        types = "&".join(f"type={t}{e}" for t in kinds for e in ("", "_ERROR"))
        listed = self.admin.get(f"/{REALM}/events?{types}&max={EVENT_CAP}")
        if not isinstance(listed, list):
            raise SystemFailure("the event log is not a list")
        if len(listed) >= EVENT_CAP:
            raise SystemFailure(f"more than {EVENT_CAP} events: the log can no longer be read whole")
        return sorted(reversed(listed), key=lambda e: e.get("time", 0))


def _sign_in(raw: dict) -> dict:
    details = raw.get("details") or {}
    failed = str(raw.get("type")).endswith("_ERROR")
    return {"at": raw.get("time", 0) / 1000, "outcome": raw.get("error") or "error" if failed else "ok", "client": raw.get("clientId"),
            "method": details.get("client_auth_method"), "workload": details.get("client_assertion_sub"),
            "credential_id": details.get("client_assertion_id")}


def _event(raw: dict) -> dict:
    kind, details = str(raw.get("type")), raw.get("details") or {}
    failed = kind.endswith("_ERROR")
    return {"at": raw.get("time", 0) / 1000, "type": "exchange" if kind.startswith("TOKEN_EXCHANGE") else "login",
            "outcome": raw.get("error") or "error" if failed else "ok", "token_id": details.get("token_id"),
            "parent_id": details.get("subject_token_id"), "subject": raw.get("userId"), "client": raw.get("clientId"),
            "actor": details.get("actor_id")}


def _code(target: str, state: str) -> str:
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(target).query))
    if query.get("state") != state:
        raise SystemFailure("the redirect does not belong to this sign-in")
    if "error" in query:
        raise Refused(query["error"], query.get("error_description", ""))
    if "code" not in query:
        raise SystemFailure("the redirect carries no code")
    return query["code"]
