"""The result of one run, as a JSON file: what was checked, on which releases, and whether anything real was measured."""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, callers, credentials, gateway, keychange, mcp_callers, mcp_checks, mcp_rules, signin, withdrawal
from .checks import CHECKS, OUTCOMES, QUESTIONS, Context, Finding
from .system import AGENTS, MODES

SCHEMA = 1
EVIDENCE = ("reference", "measured")
TOKENS = {"bound": "a token for a tool works only with a proof of the agent's key", "bearer": "whoever holds a token may use it"}
REFERENCE_NOTE = "A run of the in-process reference issuer. It shows that the checks work and is not a result for any product."
_TOKEN = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+|-----BEGIN [A-Z ]+-----")
# What was asked. A file without a kind is from before there were others, and holds the eighteen checks.
CHECKS_KIND, WITHDRAWALS_KIND, GATEWAY_KIND, MCP_KIND, SIGNIN_KIND, KEYCHANGE_KIND = "checks", "withdrawals", "gateway", "mcp", "signin", "keychange"
CALLERS_KIND, MCP_CALLERS_KIND, MCP_RULES_KIND = "callers", "mcp-callers", "mcp-rules"
# The kinds that are a list of checks, and which.
ASKED = {CHECKS_KIND: CHECKS, GATEWAY_KIND: gateway.CHECKS, MCP_KIND: mcp_checks.CHECKS, SIGNIN_KIND: signin.CHECKS, KEYCHANGE_KIND: keychange.CHECKS,
         CALLERS_KIND: callers.CHECKS, MCP_CALLERS_KIND: mcp_callers.CHECKS, MCP_RULES_KIND: mcp_rules.CHECKS}
# Those that are about how the agents sign in, and have headings of their own.
SIGNING_IN = {SIGNIN_KIND: signin.QUESTIONS, KEYCHANGE_KIND: keychange.QUESTIONS}
HEADINGS = {**SIGNING_IN, CALLERS_KIND: callers.QUESTIONS, MCP_CALLERS_KIND: mcp_callers.QUESTIONS, MCP_RULES_KIND: mcp_rules.QUESTIONS}
# And those about a gateway that can ask who is calling, with the ways to set it up.
DOORS = {CALLERS_KIND: callers.DOORS, MCP_CALLERS_KIND: mcp_callers.DOORS}
CACHE = ("on", "off")                               # whether the gateway remembers the tokens it exchanged
AUTHORITY = ("spire", "above")                      # what the agents' certificates lead up to: SPIRE itself, or one over it


class ResultError(ValueError):
    pass


def questions(kind: str) -> dict[str, str]:
    """The headings a kind's checks stand under. Signing in, and who may call at all, come before what the five are about."""
    return HEADINGS.get(kind, QUESTIONS)


# How the realm was set up, where that is not as it comes. Left out otherwise, as it was before there was a choice.
# The same goes for `sign_in`: the agents of a result that does not say have client secrets.
REALMS = ("downscoped",)


def build_any(ctx: Context, asked: dict, *, name: str, components: dict[str, str], validation: str, tokens: str = "bound",
              faults: list[str] | None = None, realm: str | None = None, sign_in: str | None = None, run_url: str | None = None,
              started: float | None = None) -> dict:
    """`asked` and its answers, with what every result says about its run around them."""
    system = ctx.system
    result = {
        "schema": SCHEMA,
        "tool_version": __version__,
        "evidence": system.evidence,
        "system": name,
        "components": dict(sorted(components.items())),
        "mode": system.mode,
        "hops": ctx.hops,
        "validation": validation,
        "tokens": tokens,
        "token_lifetime_seconds": system.lifetime,
        "objective_seconds": ctx.objective,
        "resolution_seconds": ctx.every,
        "started_at": datetime.fromtimestamp(system.clock.now() if started is None else started, timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "run_url": run_url,
        **({"realm": realm} if realm else {}),
        **({"sign_in": sign_in} if sign_in else {}),
        **asked,
    }
    if system.evidence == "reference":
        result |= {"note": REFERENCE_NOTE, "faults": sorted(faults or [])}
    return validate(result)


def as_json(findings: dict[str, Finding]) -> dict:
    return {name: {"outcome": f.outcome, "detail": f.detail, **({} if f.seconds is None else {"seconds": f.seconds})}
            for name, f in findings.items()}


def build(ctx: Context, findings: dict[str, Finding], **run) -> dict:
    return build_any(ctx, {"checks": as_json(findings)}, **run)


def build_withdrawals(ctx: Context, found: dict[str, dict], **run) -> dict:
    return build_any(ctx, {"kind": WITHDRAWALS_KIND, "ways": found}, **run)


def build_gateway(ctx: Context, findings: dict[str, Finding], *, cache: str, **run) -> dict:
    return build_any(ctx, {"kind": GATEWAY_KIND, "cache": cache, "checks": as_json(findings)}, **run)


def build_mcp(ctx: mcp_checks.Front, findings: dict[str, Finding], **run) -> dict:
    return build_any(ctx, {"kind": MCP_KIND, "hands_on": ctx.hands_on, "checks": as_json(findings)}, **run)


def build_signin(ctx: signin.Workloads, findings: dict[str, Finding], **run) -> dict:
    return build_any(ctx, {"kind": SIGNIN_KIND, "checks": as_json(findings)}, **run)


def build_keychange(ctx: keychange.KeyChange, findings: dict[str, Finding], **run) -> dict:
    asked = {"authority": AUTHORITY[ctx.above]} if ctx.way in credentials.CERTIFICATES else {}
    return build_any(ctx, {"kind": KEYCHANGE_KIND, **asked, "checks": as_json(findings)}, **run)


def build_callers(ctx: callers.Callers, findings: dict[str, Finding], **run) -> dict:
    return build_any(ctx, {"kind": CALLERS_KIND, "door": ctx.door, "checks": as_json(findings)}, **run)


def build_mcp_callers(ctx: mcp_callers.Door, findings: dict[str, Finding], **run) -> dict:
    return build_any(ctx, {"kind": MCP_CALLERS_KIND, "door": ctx.door, "checks": as_json(findings)}, **run)


def build_mcp_rules(ctx: mcp_rules.Ruled, findings: dict[str, Finding], **run) -> dict:
    return build_any(ctx, {"kind": MCP_RULES_KIND, "rules": ctx.rules, "checks": as_json(findings)}, **run)


def kind(result: dict) -> str:
    return result.get("kind", CHECKS_KIND)


def _is_number(value: object, minimum: float = 0) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= minimum


def _need(good: bool, source: str, what: str) -> None:
    if not good:
        raise ResultError(f"{source}: {what}")


def _validate_run(result: dict, source: str) -> None:
    def need(good: bool, what: str) -> None:
        _need(good, source, what)
    need(result.get("schema") == SCHEMA, f"schema {result.get('schema')!r}, expected {SCHEMA}")
    need(result.get("evidence") in EVIDENCE, f"evidence must be one of {', '.join(EVIDENCE)}")
    need(result.get("mode") in MODES, f"unknown mode {result.get('mode')!r}")
    need(result.get("tokens") in TOKENS, f"tokens must be one of {', '.join(TOKENS)}")
    need("realm" not in result or result["realm"] in REALMS, f"unknown realm {result.get('realm')!r}")
    need("sign_in" not in result or result["sign_in"] in credentials.WAYS, f"unknown way to sign in {result.get('sign_in')!r}")
    hops = result.get("hops")
    need(isinstance(hops, int) and not isinstance(hops, bool) and 1 <= hops <= len(AGENTS), f"hops {hops!r}")
    for key in ("system", "validation", "started_at", "tool_version"):
        need(isinstance(result.get(key), str) and bool(result[key]), f"{key} is missing")
    for key in ("token_lifetime_seconds", "objective_seconds", "resolution_seconds"):
        need(_is_number(result.get(key)), f"{key} is not a number of seconds")
    components = result.get("components")
    need(isinstance(components, dict) and bool(components) and all(isinstance(v, str) and v for v in components.values()),
         "components must name what ran")
    if result["evidence"] == "reference":
        need(result.get("note") == REFERENCE_NOTE, "a reference run must carry its note")


def _validate_checks(result: dict, source: str) -> None:
    checks = result.get("checks")
    _need(isinstance(checks, dict) and set(checks) == {item.id for item in ASKED[kind(result)]}, source, "the checks are not the ones this version knows")
    for name, finding in checks.items():
        _need(isinstance(finding, dict) and finding.get("outcome") in OUTCOMES and isinstance(finding.get("detail"), str)
              and bool(finding["detail"]), source, f"{name} has no usable outcome")
        _need("seconds" not in finding or _is_number(finding["seconds"]), source, f"{name} has an unusable time")


def _validate_ways(result: dict, source: str) -> None:
    ways = result.get("ways")
    _need(isinstance(ways, dict) and bool(ways) and set(ways) <= set(withdrawal.WAYS), source, "the ways are not ones this version knows")
    probes = {"call"} if result["mode"] == "passthrough" else set(withdrawal.PROBES)
    for way, found in ways.items():
        _need(isinstance(found, dict), source, f"{way} is not an object")
        if found.get("outcome") != "timed":
            _need(found.get("outcome") in ("unsupported", "error") and bool(found.get("reason")), source, f"{way} has no usable outcome")
            continue
        _need(set(found) == {"outcome", *probes}, source, f"{way} does not say when each of {', '.join(sorted(probes))} ended")
        for probe in probes:
            end = found[probe]
            _need(isinstance(end, dict) and end.get("ended_by") in withdrawal.ENDINGS and _is_number(end.get("seconds"))
                  and bool(end.get("reason")), source, f"{way} has an unusable time for {probe}")


def validate(result: object, source: str = "result") -> dict:
    """The result itself if it can be trusted to mean what a report would make of it, or ResultError."""
    _need(isinstance(result, dict), source, "not a JSON object")
    _validate_run(result, source)
    if kind(result) == WITHDRAWALS_KIND:
        _validate_ways(result, source)
    else:
        _need(kind(result) in ASKED, source, f"unknown kind {kind(result)!r}")
        _need(kind(result) != GATEWAY_KIND or result.get("cache") in CACHE, source, f"cache must be one of {', '.join(CACHE)}")
        _need(kind(result) != MCP_KIND or result.get("hands_on") in mcp_checks.HANDS_ON, source,
              f"hands_on must be one of {', '.join(mcp_checks.HANDS_ON)}")
        _need(kind(result) != MCP_RULES_KIND or result.get("rules") in mcp_rules.RULES, source, f"rules must be one of {', '.join(mcp_rules.RULES)}")
        doors = DOORS.get(kind(result), ())
        _need(not doors or result.get("door") in doors, source, f"door must be one of {', '.join(doors)}")
        _need(kind(result) not in SIGNING_IN or "sign_in" in result, source, "sign_in is missing, and is what this kind is about")
        _need(kind(result) != KEYCHANGE_KIND or result.get("authority") in (AUTHORITY if result["sign_in"] in credentials.CERTIFICATES else (None,)),
              source, f"authority must be one of {', '.join(AUTHORITY)} for certificates, and is for nothing else")
        _validate_checks(result, source)
    _need(not _TOKEN.search(json.dumps(result)), source, "contains something that looks like a token or a key")
    return result


def dump(result: dict) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False, allow_nan=False) + "\n"


def save(result: dict, path: Path) -> None:
    validate(result, str(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dump(result), encoding="utf-8")


def load(path: Path) -> dict:
    try:
        return validate(json.loads(path.read_text(encoding="utf-8")), str(path))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ResultError(f"{path}: {exc}") from exc
