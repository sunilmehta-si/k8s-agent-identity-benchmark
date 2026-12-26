"""An agent as a workload: `aib agent`, one per agent, each in a pod with a service account of its own.

It decides nothing. It holds what its platform gives it and hands that to the checks, which act as the agent from there:
only a process in that pod can be given it, so somebody has to ask from inside.

GET /credential?way=WAY&for=PURPOSE   what the agent would sign in with now; needs the run's handover key
GET /healthz                          200

A server that gives away credentials is no pattern to copy. It exists because these are for one run of a cluster that is
thrown away.
"""
from __future__ import annotations

import hmac
import json
import subprocess
import urllib.parse
from collections.abc import Callable, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import web
from .credentials import KEYCLOAK, KUBERNETES, PURPOSES, SECRET, SPIFFE, WAYS
from .system import SystemFailure

SPIRE_AGENT = "/opt/spire/bin/spire-agent"
FETCH_SECONDS = 30


def projected(folder: Path) -> Callable[[str], str]:
    """The tokens the kubelet writes, one file per purpose. Read every time: it replaces them."""
    def read(purpose: str) -> str:
        try:
            return (folder / purpose).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SystemFailure(f"no service account token for {purpose}: {exc.strerror}") from exc
    return read


def from_spire(socket: Path, audiences: Mapping[str, str], command: str = SPIRE_AGENT) -> Callable[[str], str]:
    """What the SPIRE agent on this node gives whoever asks from this pod. Its own client asks, so no gRPC is needed here."""
    def fetch(purpose: str) -> str:
        try:
            done = subprocess.run([command, "api", "fetch", "jwt", "-audience", audiences[purpose], "-socketPath", str(socket),
                                   "-timeout", f"{FETCH_SECONDS}s", "-output", "json"], capture_output=True, text=True, timeout=FETCH_SECONDS + 5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SystemFailure(f"the SPIRE agent could not be asked: {type(exc).__name__}") from exc
        if done.returncode:
            raise SystemFailure(f"the SPIRE agent gave nothing: {done.stderr.strip()[:200]}")
        return _svid(done.stdout)
    return fetch


def _svid(answer: str) -> str:
    """The JWT-SVID in what `spire-agent api fetch jwt -output json` prints: the identities, and then everybody's keys."""
    try:
        found = [one["svid"] for part in json.loads(answer) for one in part.get("svids") or []]
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        raise SystemFailure("the SPIRE agent's answer was not understood") from exc
    if len(found) != 1 or not isinstance(found[0], str):
        raise SystemFailure(f"the SPIRE agent gave {len(found)} identities, expected one")
    return found[0]


class AgentServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], name: str, handover_key: str, sources: Mapping[str, Callable[[str], str]]) -> None:
        self.name, self.handover_key, self.sources = name, handover_key, sources
        super().__init__(address, _Handler)


class _Handler(BaseHTTPRequestHandler):
    server: AgentServer
    server_version, sys_version = "aib-agent", ""
    timeout = 20

    def _answer(self, status: int, document: object) -> None:
        body = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parts = urllib.parse.urlsplit(self.path)
        if parts.path == "/healthz":
            return self._answer(200, {"agent": self.server.name})
        if parts.path != "/credential":
            return self._answer(404, {"reason": "not found"})
        if not hmac.compare_digest(self.headers.get("Authorization", "").encode(), f"Bearer {self.server.handover_key}".encode()):
            return self._answer(401, {"reason": "not the handover key"})
        asked = dict(urllib.parse.parse_qsl(parts.query))
        source = self.server.sources.get(asked.get("way", ""))
        if source is None or asked.get("for") not in PURPOSES:
            return self._answer(400, {"reason": "ask for a way to sign in and a purpose"})
        try:
            self._answer(200, {"credential": source(asked["for"])})
        except SystemFailure as failure:
            self._answer(503, {"reason": str(failure)})

    def log_message(self, *_args: object) -> None:
        pass


class Pods:
    """The agents' pods as the platform of signin.py. `cluster` is needed to take one away, and to ask what it says of a token."""

    def __init__(self, way: str, addresses: Mapping[str, str], handover_key: str, cluster=None) -> None:
        self.way, self.addresses, self._key, self.cluster = way, addresses, handover_key, cluster

    def credential(self, agent: str, purpose: str = KEYCLOAK) -> str:
        query = urllib.parse.urlencode({"way": self.way, "for": purpose})
        answer = web.Browser(FETCH_SECONDS + 10).request("GET", f"{self.addresses[agent]}/credential?{query}",
                                                         headers={"Authorization": f"Bearer {self._key}"})
        document = answer.json()
        if answer.status != 200 or not isinstance(document, dict) or not document.get("credential"):
            reason = document.get("reason") if isinstance(document, dict) else None
            raise SystemFailure(f"{agent} has nothing to sign in with: {answer.status}: {reason}")
        return document["credential"]

    def remove(self, agent: str) -> None:
        self.cluster.remove(agent)

    def vouches(self, credential: str) -> bool | None:
        return self.cluster.vouches(credential) if self.way == KUBERNETES else None


def sources(secret: str, tokens: Path, socket: Path, audiences: Mapping[str, str]) -> dict[str, Callable[[str], str]]:
    found = {SECRET: lambda _purpose: secret, KUBERNETES: projected(tokens), SPIFFE: from_spire(socket, audiences)}
    assert set(found) == set(WAYS)
    return found
