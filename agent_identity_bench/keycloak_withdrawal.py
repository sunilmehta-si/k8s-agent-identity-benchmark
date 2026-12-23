"""The ways Keycloak has to withdraw a request, each one call to its API, and how each is put back.

What each is expected to reach, and where in the source that comes from, is in docs/facts.md.
"""
from __future__ import annotations

from dataclasses import replace
from typing import TYPE_CHECKING

from .jose import claims_unverified
from .scenario import READ, Walk, actor_token, walk
from .system import TOOL, Refused, SystemFailure, Withdrawn

if TYPE_CHECKING:
    from .keycloak import KeycloakSystem

TRIES = 20


def withdraw(system: KeycloakSystem, way: str, journey: Walk) -> Withdrawn:
    if way not in _WAYS:
        raise Refused("unsupported_way", f"Keycloak cannot withdraw by {way}")
    if way != "everywhere-same-second":
        _let_the_second_pass(system, journey.final)
    return _WAYS[way](system, journey) or Withdrawn(journey)


def _let_the_second_pass(system: KeycloakSystem, token: str) -> None:
    """Keycloak compares whole seconds, and a token from the second of the withdrawal counts as newer than it."""
    while int(system.clock.now()) <= claims_unverified(token)["iat"]:
        system.clock.sleep(0.1)


def _nothing(_system: KeycloakSystem, _journey: Walk) -> None:
    pass


def _sign_out(system: KeycloakSystem, journey: Walk) -> None:
    system.revoke(journey.user, journey.login)


def _sign_out_everywhere(system: KeycloakSystem, journey: Walk) -> None:
    system.admin.send("POST", f"{system.user_path(journey.user)}/logout")


def _everywhere_same_second(system: KeycloakSystem, journey: Walk) -> Withdrawn:
    """Keycloak does not say when in a second it acted, so this tries until the two times it recorded are the same."""
    for _ in range(TRIES):
        final = journey.final                       # the user's own token is as new as the sign-in, and cannot be renewed
        if system.mode != "passthrough":
            _let_the_second_pass(system, journey.login)
            final = system.exchange(journey.caller, journey.handed, actor_token(system, journey.caller), TOOL, [READ])
        _sign_out_everywhere(system, journey)
        user = system.admin.get(system.user_path(journey.user))
        if isinstance(user, dict) and user.get("notBefore") == claims_unverified(final)["iat"]:
            return Withdrawn(replace(journey, final=final))
        journey = walk(system, len(journey.agents), journey.user)
    raise SystemFailure(f"in {TRIES} tries no token was issued in the second of the sign-out")


def _consent(system: KeycloakSystem, journey: Walk) -> None:
    system.admin.send("DELETE", f"{system.user_path(journey.user)}/consents/{system.portal}")


def _login_token(system: KeycloakSystem, journey: Walk) -> None:
    system.revoke_token(journey.login)


def _tool_token(system: KeycloakSystem, journey: Walk) -> None:
    system.revoke_token(journey.final)


def _permission(system: KeycloakSystem, journey: Walk) -> Withdrawn:
    system.admin.forbid_delegation()
    return Withdrawn(journey, system.admin.allow_delegation)


def _disable_user(system: KeycloakSystem, journey: Walk) -> Withdrawn:
    path = system.user_path(journey.user)
    system.admin.enable(path, False)
    return Withdrawn(journey, lambda: system.admin.enable(path, True))


def _disable_agent(system: KeycloakSystem, journey: Walk) -> Withdrawn:
    path = system.client_path(journey.caller)

    def undo() -> None:
        system.admin.enable(path, True)
        system.disabled.discard(journey.caller)
    system.admin.enable(path, False)
    system.disabled.add(journey.caller)
    return Withdrawn(journey, undo)


_WAYS = {
    "nothing": _nothing,
    "sign-out": _sign_out,
    "sign-out-everywhere": _sign_out_everywhere,
    "everywhere-same-second": _everywhere_same_second,
    "consent": _consent,
    "login-token": _login_token,
    "tool-token": _tool_token,
    "permission": _permission,
    "disable-user": _disable_user,
    "disable-agent": _disable_agent,
}
