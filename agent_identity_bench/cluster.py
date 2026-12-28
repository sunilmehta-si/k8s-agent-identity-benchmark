"""What the questions about signing in need the Kubernetes API for: taking an agent's pod away, asking whether a token still
counts, and having somebody take a step the checks may not take themselves. Used from inside the cluster, with the checks' own
service account and what deploy/checks-access.yaml lets it do.
"""
from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from . import web
from .clock import Clock, RealClock
from .system import SystemFailure

INSIDE = "https://kubernetes.default.svc"
ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
PATIENCE = 120.0                                    # seconds a deleted pod may take to be gone
BUNDLE = ("spire", "spire-bundle")                  # the namespace and the ConfigMap SPIRE's server writes its authorities into
STEPS = "key-change"                                # the ConfigMap in which the checks ask for a step, and are answered
STEP_PATIENCE = 420.0                               # seconds one may take: the longest starts Keycloak again


@dataclass(frozen=True)
class Step:
    """A step somebody else took: when it was done, and what there is to say about it."""
    name: str
    at: float
    said: str = ""


class Cluster:
    def __init__(self, namespace: str, audience: str, base: str = INSIDE, account: Path = ACCOUNT, clock: Clock | None = None) -> None:
        self.namespace, self.audience, self.base, self.clock = namespace, audience, base, clock or RealClock()
        self._token_file = account / "token"
        authority = account / "ca.crt"
        self._browser = web.Browser(authority=authority if authority.exists() else None)

    def _send(self, method: str, path: str, body: object = None, **headers: str) -> dict:
        try:
            token = self._token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SystemFailure(f"no service account token to use the Kubernetes API with: {exc.strerror}") from exc
        answer = self._browser.request(method, f"{self.base}{path}", body=body, headers={"Authorization": f"Bearer {token}", **headers})
        document = answer.json()
        if not 200 <= answer.status < 300 or not isinstance(document, dict):
            said = document.get("message") if isinstance(document, dict) else None
            raise SystemFailure(f"{method} {answer.where}: answered {answer.status}: {said}")
        return document

    def _pods(self, app: str) -> list:
        return self._send("GET", f"/api/v1/namespaces/{self.namespace}/pods?{urllib.parse.urlencode({'labelSelector': f'app={app}'})}").get("items") or []

    def remove(self, app: str) -> None:
        """Delete the Deployment and wait for its pods to go, not only to be told to."""
        if not self._pods(app):
            raise SystemFailure(f"there is no pod of {app} to take away")
        self._send("DELETE", f"/apis/apps/v1/namespaces/{self.namespace}/deployments/{app}", {
            "apiVersion": "v1", "kind": "DeleteOptions", "propagationPolicy": "Background"})
        until = self.clock.now() + PATIENCE
        while self._pods(app):
            if self.clock.now() >= until:
                raise SystemFailure(f"the pod of {app} was still there {PATIENCE:.0f} s after it was deleted")
            self.clock.sleep(1)

    def take(self, step: str) -> Step:
        """Ask for `step` and wait until it is done. The checks' account may not touch SPIRE or Keycloak's pod, on purpose: who
        may is the script that started them, and it answers (scripts/keychange.sh)."""
        path = f"/api/v1/namespaces/{self.namespace}/configmaps/{STEPS}"
        self._send("PATCH", path, {"data": {"asked": step}}, **{"Content-Type": "application/merge-patch+json"})
        until = self.clock.now() + STEP_PATIENCE
        while (said := self._send("GET", path).get("data") or {}).get("answered") != step:
            if self.clock.now() >= until:
                raise SystemFailure(f"nobody took the step {step} within {STEP_PATIENCE:.0f} s")
            self.clock.sleep(1)
        if "failed" in said:
            raise SystemFailure(f"the step {step} failed: {said['failed'][:300]}")
        try:
            return Step(step, float(said["at"]), said.get("said", ""))
        except (KeyError, ValueError) as exc:
            raise SystemFailure(f"the step {step} was answered without a time") from exc

    def bundle(self) -> str:
        """The authorities SPIRE's certificates are to be checked by, where SPIRE's server writes them down for everybody."""
        found = (self._send("GET", f"/api/v1/namespaces/{BUNDLE[0]}/configmaps/{BUNDLE[1]}").get("data") or {}).get("bundle.crt")
        if not found:
            raise SystemFailure("SPIRE's server has written down no authorities")
        return found

    def vouches(self, token: str) -> bool:
        """A TokenReview: the API server looks at whether the token's pod and account still exist, beside the signature."""
        status = self._send("POST", "/apis/authentication.k8s.io/v1/tokenreviews", {
            "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": token, "audiences": [self.audience]}}).get("status")
        if not isinstance(status, dict):
            raise SystemFailure("the TokenReview came back without a status")
        return status.get("authenticated") is True
