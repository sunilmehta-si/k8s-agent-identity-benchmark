"""RSA keys for the tests, generated once per process: a 2048-bit key takes a noticeable part of a second to find."""
from functools import lru_cache

from agent_identity_bench.jose import PrivateKey


@lru_cache(maxsize=None)
def key(name: str) -> PrivateKey:
    return PrivateKey.generate()
