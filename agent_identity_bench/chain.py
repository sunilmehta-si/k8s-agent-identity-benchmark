"""Read who a token says asked and who it says is acting, in the order RFC 8693 section 4.1 defines."""
from __future__ import annotations

from collections.abc import Mapping

MAX_DEPTH = 16


class ChainError(ValueError):
    """An `act` claim that does not have the shape the RFC describes."""


def actors(claims: Mapping) -> list[str]:
    """The identifiers in `act`, current actor first and the earliest last. An absent claim is an empty list."""
    found: list[str] = []
    level = claims.get("act")
    while level is not None:
        if not isinstance(level, Mapping):
            raise ChainError(f"act at depth {len(found) + 1} is not an object")
        if not isinstance(level.get("sub"), str) or not level["sub"]:
            raise ChainError(f"act at depth {len(found) + 1} has no sub")
        found.append(level["sub"])
        if len(found) > MAX_DEPTH:
            raise ChainError(f"act is nested more than {MAX_DEPTH} deep")
        level = level.get("act")
    return found


def nest(current: str, earlier: object = None) -> dict:
    """The `act` claim once `current` takes over from the chain in `earlier` (itself an `act` claim, or None)."""
    return {"sub": current} if earlier is None else {"sub": current, "act": earlier}


def describe(subject: str | None, chain: list[str], names: Mapping[str, str] | None = None) -> str:
    """`alice via planner, researcher`: the user, then the agents in the order the request passed through them."""
    names = names or {}
    who = names.get(subject, subject) if subject else "nobody"
    return who + (" via " + ", ".join(names.get(a, a) for a in reversed(chain)) if chain else "")
