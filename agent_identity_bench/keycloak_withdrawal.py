"""The ways Keycloak has to withdraw a request, each one call to its API, and how each is put back.

What each is expected to reach, and where in the source that comes from, is in docs/facts.md.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .jose import claims_unverified
from .scenario import Walk
from .system import Refused, Withdrawn

if TYPE_CHECKING:
    from .keycloak import KeycloakSystem


def withdraw(system: KeycloakSystem, way: str, journey: Walk) -> Withdrawn:
    if way not in _WAYS:
        raise Refused("unsupported_way", f"Keycloak cannot withdraw by {way}")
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
    "consent": _consent,
    "login-token": _login_token,
    "tool-token": _tool_token,
    "permission": _permission,
    "disable-user": _disable_user,
    "disable-agent": _disable_agent,
}
