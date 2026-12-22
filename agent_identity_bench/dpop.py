"""DPoP proofs (RFC 9449): the caller shows it holds the key a token is bound to, once per request."""
from __future__ import annotations

import hashlib
import secrets

from .jose import PrivateKey, PublicKey, TokenError, b64url, sign_jwt, split

WINDOW_SECONDS = 60


def token_hash(token: str) -> str:
    return b64url(hashlib.sha256(token.encode()).digest())


def make_proof(key: PrivateKey, method: str, url: str, now: float, token: str | None = None) -> str:
    claims = {"jti": secrets.token_urlsafe(16), "htm": method, "htu": url, "iat": int(now)}
    if token is not None:
        claims["ath"] = token_hash(token)
    return sign_jwt(claims, key, {"typ": "dpop+jwt", "jwk": key.public.jwk()})


class ProofVerifier:
    """Checks proofs and remembers each one for as long as it could still be accepted."""

    def __init__(self, remember: bool = True) -> None:
        self._remember = remember
        self._seen: dict[str, float] = {}

    def verify(self, proof: str, method: str, url: str, now: float, token: str | None = None) -> str:
        """The thumbprint of the key that signed the proof, or TokenError."""
        header, claims, message, signature = split(proof)
        if header.get("typ") != "dpop+jwt" or header.get("alg") != "RS256":
            raise TokenError("not a DPoP proof signed with RS256")
        jwk = header.get("jwk")
        if not isinstance(jwk, dict) or "d" in jwk:
            raise TokenError("the proof carries no public key")
        key = PublicKey.from_jwk(jwk)
        if not key.verify(message, signature):
            raise TokenError("the proof's signature does not verify")
        if (claims.get("htm"), claims.get("htu")) != (method, url):
            raise TokenError("the proof was made for another request")
        issued, proof_id = claims.get("iat"), claims.get("jti")
        if isinstance(issued, bool) or not isinstance(issued, (int, float)) or abs(now - issued) > WINDOW_SECONDS:
            raise TokenError("the proof is not fresh")
        if token is not None and claims.get("ath") != token_hash(token):
            raise TokenError("the proof was made for another token")
        if not isinstance(proof_id, str) or not proof_id:
            raise TokenError("the proof has no jti")
        self._seen = {k: until for k, until in self._seen.items() if until >= now}
        if proof_id in self._seen:
            raise TokenError("the proof was used before")
        if self._remember:
            self._seen[proof_id] = issued + 2 * WINDOW_SECONDS
        return key.thumbprint
