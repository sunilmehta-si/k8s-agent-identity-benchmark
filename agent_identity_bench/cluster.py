"""The two things the sign-in questions need the Kubernetes API for: taking an agent's pod away, and asking whether a token
still counts. Used from inside the cluster, with the checks' own service account and what deploy/checks-access.yaml lets it do.
"""
from __future__ import annotations

import urllib.parse
from pathlib import Path

from . import web
from .clock import Clock, RealClock
from .system import SystemFailure

INSIDE = "https://kubernetes.default.svc"
ACCOUNT = Path("/var/run/secrets/kubernetes.io/serviceaccount")
PATIENCE = 120.0                                    # seconds a deleted pod may take to be gone


class Cluster:
    def __init__(self, namespace: str, audience: str, base: str = INSIDE, account: Path = ACCOUNT, clock: Clock | None = None) -> None:
        self.namespace, self.audience, self.base, self.clock = namespace, audience, base, clock or RealClock()
        self._token_file = account / "token"
        authority = account / "ca.crt"
        self._browser = web.Browser(authority=authority if authority.exists() else None)

    def _send(self, method: str, path: str, body: object = None) -> dict:
        try:
            token = self._token_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SystemFailure(f"no service account token to use the Kubernetes API with: {exc.strerror}") from exc
        answer = self._browser.request(method, f"{self.base}{path}", body=body, headers={"Authorization": f"Bearer {token}"})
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

    def vouches(self, token: str) -> bool:
        """A TokenReview: the API server looks at whether the token's pod and account still exist, beside the signature."""
        status = self._send("POST", "/apis/authentication.k8s.io/v1/tokenreviews", {
            "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": token, "audiences": [self.audience]}}).get("status")
        if not isinstance(status, dict):
            raise SystemFailure("the TokenReview came back without a status")
        return status.get("authenticated") is True
