"""Signed tokens on the standard library: RS256 only, enough to check a real issuer's tokens and to run the reference.

This is measuring equipment, not a library to protect anything with. Verification builds the one valid PKCS#1 v1.5
encoding and compares it whole, which leaves no padding to parse, but signing is not constant-time, and the keys exist
for one run.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from functools import cached_property

# DER for "SHA-256 digest follows" (RFC 8017, section 9.2, note 1).
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % d for d in range(3, int(p**0.5) + 1, 2))]


class TokenError(ValueError):
    """A token that is malformed, or whose signature or header this module does not accept."""


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii") + b"=" * (-len(text) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise TokenError(f"not base64url: {exc}") from exc


def _is_prime(n: int, rounds: int = 40) -> bool:
    if any(n % p == 0 for p in _SMALL_PRIMES):
        return False
    d, r = n - 1, 0
    while d % 2 == 0:
        d, r = d // 2, r + 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, e: int) -> int:
    while True:
        # The top two bits are set so that the product of two such primes has exactly twice the bits.
        candidate = secrets.randbits(bits) | (0b11 << (bits - 2)) | 1
        if candidate % e != 1 and _is_prime(candidate):
            return candidate


def _encode(message: bytes, size: int) -> int:
    digest = _SHA256_PREFIX + hashlib.sha256(message).digest()
    return int.from_bytes(b"\x00\x01" + b"\xff" * (size - len(digest) - 3) + b"\x00" + digest, "big")


@dataclass(frozen=True)
class PublicKey:
    n: int
    e: int

    @property
    def size(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @classmethod
    def from_jwk(cls, jwk: dict) -> PublicKey:
        if jwk.get("kty") != "RSA" or not isinstance(jwk.get("n"), str) or not isinstance(jwk.get("e"), str):
            raise TokenError(f"not an RSA key: kty={jwk.get('kty')!r}")
        key = cls(int.from_bytes(b64url_decode(jwk["n"]), "big"), int.from_bytes(b64url_decode(jwk["e"]), "big"))
        if key.n.bit_length() < 2048 or key.e < 3 or key.e % 2 == 0:
            raise TokenError("RSA key is too short or has an invalid exponent")
        return key

    def jwk(self) -> dict:
        def number(value: int) -> str:
            return b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))
        return {"e": number(self.e), "kty": "RSA", "n": number(self.n)}

    @property
    def thumbprint(self) -> str:
        """RFC 7638: SHA-256 over the required members in lexicographic order, no whitespace."""
        return b64url(hashlib.sha256(json.dumps(self.jwk(), separators=(",", ":"), sort_keys=True).encode()).digest())

    def verify(self, message: bytes, signature: bytes) -> bool:
        if len(signature) != self.size:
            return False
        value = int.from_bytes(signature, "big")
        if value >= self.n:
            return False
        recovered = pow(value, self.e, self.n).to_bytes(self.size, "big")
        return hmac.compare_digest(recovered, _encode(message, self.size).to_bytes(self.size, "big"))


@dataclass(frozen=True)
class PrivateKey:
    public: PublicKey
    p: int
    q: int

    @classmethod
    def generate(cls, bits: int = 2048) -> PrivateKey:
        e = 65537
        p = _prime(bits // 2, e)
        q = _prime(bits // 2, e)
        while q == p:
            q = _prime(bits // 2, e)
        return cls(PublicKey(p * q, e), p, q)

    def __repr__(self) -> str:                      # the default would print the primes into a traceback
        return f"PrivateKey({self.public.thumbprint})"

    def sign(self, message: bytes) -> bytes:
        value, (p, q, dp, dq, q_inverse) = _encode(message, self.public.size), self._crt
        # Chinese remainder theorem: two powers modulo the half-length primes, about four times faster than one modulo n.
        a, b = pow(value % p, dp, p), pow(value % q, dq, q)
        return (b + q * ((a - b) * q_inverse % p)).to_bytes(self.public.size, "big")

    @cached_property
    def _crt(self) -> tuple[int, int, int, int, int]:
        p, q, e = self.p, self.q, self.public.e
        return p, q, pow(e, -1, p - 1), pow(e, -1, q - 1), pow(q, -1, p)


def sign_jwt(claims: dict, key: PrivateKey, header: dict | None = None) -> str:
    head = {"alg": "RS256", "typ": "JWT", **(header or {})}
    signing_input = ".".join(b64url(json.dumps(part, separators=(",", ":")).encode()) for part in (head, claims))
    return f"{signing_input}.{b64url(key.sign(signing_input.encode()))}"


def _object(text: str, what: str) -> dict:
    try:
        value = json.loads(b64url_decode(text))
    except (ValueError, RecursionError) as exc:
        raise TokenError(f"the {what} is not JSON") from exc
    if not isinstance(value, dict):
        raise TokenError(f"the {what} is not a JSON object")
    return value


def split(token: str) -> tuple[dict, dict, bytes, bytes]:
    """Header, claims, the signed bytes and the signature. Nothing is verified."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        raise TokenError("not a signed JWT: expected three dot-separated parts")
    return _object(parts[0], "header"), _object(parts[1], "payload"), f"{parts[0]}.{parts[1]}".encode(), b64url_decode(parts[2])


def claims_unverified(token: str) -> dict:
    """What a token says, for display and for evidence. Never for a decision."""
    return split(token)[1]


def verify_jwt(token: str, keys: dict[str, PublicKey]) -> dict:
    """The claims of a token signed by one of `keys` (by `kid`), or TokenError. Times and audience are the caller's."""
    header, claims, message, signature = split(token)
    if header.get("alg") != "RS256":                # never the token's choice: `none` and HS256 with a public key end here
        raise TokenError(f"alg {header.get('alg')!r} is not accepted, only RS256")
    if "crit" in header:
        raise TokenError("the header marks an extension critical, and none is understood here")
    kid = header.get("kid")
    if not isinstance(kid, str) or kid not in keys:
        raise TokenError(f"no key {kid!r} from this issuer")
    if not keys[kid].verify(message, signature):
        raise TokenError("the signature does not verify")
    return claims
