"""What an agent shows the issuer to sign in as itself: a secret somebody stored for it, or who its platform says it is."""
from __future__ import annotations

from .jose import TokenError, claims_unverified

SECRET, KUBERNETES, SPIFFE = "secret", "kubernetes", "spiffe"
WAYS = {
    SECRET: "a client secret, stored where the agent can read it",
    KUBERNETES: "the service account token Kubernetes puts into its pod",
    SPIFFE: "a JWT-SVID from the SPIRE agent on its node",
}
# RFC 7523, and draft-ietf-oauth-spiffe-client-auth for the second.
ASSERTION = {
    KUBERNETES: "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    SPIFFE: "urn:ietf:params:oauth:client-assertion-type:jwt-spiffe",
}
# What a credential was asked for: to sign in at Keycloak, or to be shown to somebody else.
KEYCLOAK, ELSEWHERE = "keycloak", "elsewhere"
PURPOSES = (KEYCLOAK, ELSEWHERE)
NAMESPACE, TRUST_DOMAIN = "aib", "spiffe://aib.local"
CLUSTER_ISSUER = "https://kubernetes.default.svc.cluster.local"
SPIFFE_KEYS = "http://spire-keys.spire.svc:8080/keys"


def subject(way: str, agent: str) -> str:
    """The name the platform gives the workload `agent`, which is all the realm has to know about it."""
    return {KUBERNETES: f"system:serviceaccount:{NAMESPACE}:{agent}", SPIFFE: f"{TRUST_DOMAIN}/ns/{NAMESPACE}/sa/{agent}"}[way]


def parameters(way: str, credential: str) -> dict[str, str]:
    """How `credential` goes into a request to the token endpoint."""
    if way == SECRET:
        return {"client_secret": credential}
    return {"client_assertion_type": ASSERTION[way], "client_assertion": credential}


def claims(credential: str) -> dict:
    """What the credential says of itself; nothing, for a secret."""
    try:
        return claims_unverified(credential)
    except TokenError:
        return {}
