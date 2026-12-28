"""What an agent shows the issuer to sign in as itself: a secret somebody stored for it, or who its platform says it is."""
from __future__ import annotations

from . import certificate
from .jose import TokenError, claims_unverified, split

SECRET, KUBERNETES, SPIFFE, X509, NAMED = "secret", "kubernetes", "spiffe", "x509", "x509-named"
WAYS = {
    SECRET: "a client secret, stored where the agent can read it",
    KUBERNETES: "the service account token Kubernetes puts into its pod",
    SPIFFE: "a JWT-SVID from the SPIRE agent on its node",
    X509: "a certificate from the SPIRE agent on its node, as SPIRE makes it",
    NAMED: "the same certificate, with a DNS name that SPIRE was told to put into it",
}
# Shown while the connection is made and not in the request, by somebody who holds its key.
CERTIFICATES = (X509, NAMED)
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
    spiffe = f"{TRUST_DOMAIN}/ns/{NAMESPACE}/sa/{agent}"
    return {KUBERNETES: f"system:serviceaccount:{NAMESPACE}:{agent}", **dict.fromkeys((SPIFFE, *CERTIFICATES), spiffe)}[way]


def distinguished_name(way: str, agent: str) -> str:
    """The subject of the agent's certificate, which is all Keycloak compares. The SPIFFE ID is elsewhere in it.

    SPIRE gives every workload the same one, unless its registration entry has a DNS name: then that is added.
    """
    return {X509: "O=SPIRE,C=US", NAMED: f"CN={dns_name(agent)},O=SPIRE,C=US"}[way]


def dns_name(agent: str) -> str:
    return f"{agent}.{NAMESPACE}.svc"


def parameters(way: str, credential: str) -> dict[str, str]:
    """How `credential` goes into a request to the token endpoint. A certificate does not: it is shown before."""
    if way in CERTIFICATES:
        return {}
    if way == SECRET:
        return {"client_secret": credential}
    return {"client_assertion_type": ASSERTION[way], "client_assertion": credential}


def signer(credential: str) -> str:
    """The name of the key it was signed with, as SPIRE calls it in its own commands: an authority's ID. Empty where it says none."""
    if credential.startswith("-----BEGIN CERTIFICATE"):
        return certificate.read(credential).signer_id
    try:
        return str(split(credential)[0].get("kid", ""))
    except TokenError:
        return ""


def claims(credential: str) -> dict:
    """What the credential says of itself, a certificate in the words of a token; nothing, for a secret."""
    if credential.startswith("-----BEGIN CERTIFICATE"):
        found = certificate.read(credential)
        return {"iat": found.not_before, "exp": found.not_after, "sub": next(iter(found.uris), None), "jti": f"{found.serial:x}"}
    try:
        return claims_unverified(credential)
    except TokenError:
        return {}
