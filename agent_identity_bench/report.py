"""Results side by side, as Markdown. A reference run and a measured one never share a table."""
from __future__ import annotations

from statistics import median

from .checks import CHECKS, QUESTIONS
from .results import REFERENCE_NOTE, ResultError

# Runs that share all of these are repeats of one configuration, and get one column.
_CONFIGURATION = ("system", "mode", "hops", "validation", "tokens")
# Runs that differ in one of these answer different questions, and are refused rather than compared.
_COMPARABLE = ("evidence", "tool_version", "token_lifetime_seconds", "objective_seconds", "resolution_seconds")


def _group(results: list[dict]) -> dict[tuple, list[dict]]:
    if not results:
        raise ResultError("no results to report")
    for key in _COMPARABLE:
        if len(values := {r[key] for r in results}) > 1:
            raise ResultError(f"these runs are not comparable: {key} is {' and '.join(sorted(map(str, values)))}")
    groups: dict[tuple, list[dict]] = {}
    for result in results:
        groups.setdefault(tuple(result[key] for key in _CONFIGURATION) + (tuple(result.get("faults", [])),), []).append(result)
    for group in groups.values():
        if len({tuple(r["components"].items()) for r in group}) > 1:
            raise ResultError(f"repeats of {group[0]['system']} ran different releases")
    return groups


def cell(findings: list[dict]) -> str:
    """One check over the repeats of one configuration. Repeats that disagree are counted, never averaged into one word."""
    outcomes = [f["outcome"] for f in findings]
    kinds = sorted(set(outcomes), key=lambda o: (-outcomes.count(o), o))
    text = kinds[0] if len(kinds) == 1 else ", ".join(f"{outcomes.count(k)} {k}" for k in kinds)
    times = [f["seconds"] for f in findings if "seconds" in f]
    if times:
        text += f" ({median(times):g} s" + (f", {min(times):g}–{max(times):g}" if min(times) != max(times) else "")
        text += ")" if len(times) == len(findings) else f" in {len(times)} of {len(findings)} runs)"
    return f"**{text}**" if set(outcomes) & {"fail", "error"} else text


def _title(result: dict) -> str:
    name = f"{result['system']}, {result['mode']}, {result['hops']} agent{'s' if result['hops'] > 1 else ''}"
    if result["validation"] != "introspection":
        name += f", {result['validation']}"
    if result["tokens"] != "bound":
        name += f", {result['tokens']} tokens"
    return name + (f", fault: {', '.join(result['faults'])}" if result.get("faults") else "")


def markdown(results: list[dict]) -> str:
    groups = _group(results)
    first = results[0]
    reference = first["evidence"] == "reference"
    lines = ["# Reference run" if reference else "# Agent identity through a chain of agents", ""]
    if reference:
        lines += [f"> **{REFERENCE_NOTE}**", ""]
    repeats = {len(g) for g in groups.values()}
    lines += [f"{len(results)} run{'s' if len(results) > 1 else ''}, "
              + (f"{repeats.pop()} per column. " if len(repeats) == 1 else "columns with different numbers of repeats. ")
              + f"Tokens live {first['token_lifetime_seconds']:g} s; a withdrawn request should stop working within "
                f"{first['objective_seconds']:g} s, measured every {first['resolution_seconds']:g} s.", ""]
    for question, text in QUESTIONS.items():
        lines += [f"## {text}", "", "| Check | " + " | ".join(_title(g[0]) for g in groups.values()) + " |",
                  "|---|" + "---|" * len(groups)]
        for item in CHECKS:
            if item.question == question:
                cells = (cell([r["checks"][item.id] for r in group]) for group in groups.values())
                lines.append(f"| {item.title} | " + " | ".join(cells) + " |")
        lines.append("")
    lines += _reasons(groups)
    lines += ["## What ran", ""]
    for group in groups.values():
        parts = "; ".join(f"{name}: {version}" for name, version in group[0]["components"].items())
        lines.append(f"- {_title(group[0])}: {parts}")
        for url in sorted({r["run_url"] for r in group if r["run_url"]}):
            lines.append(f"  - {url}")
    return "\n".join(lines) + "\n"


def _reasons(groups: dict[tuple, list[dict]]) -> list[str]:
    """Why each check that did not pass did not, in the system's own words, once per distinct reason."""
    lines = []
    for group in groups.values():
        found: dict[str, str] = {}
        for item in CHECKS:
            for result in group:
                finding = result["checks"][item.id]
                if finding["outcome"] not in ("pass", "skipped"):
                    found.setdefault(f"- `{item.id}` {finding['outcome']}: {_escape(finding['detail'])}", "")
        if found:
            lines += [f"### {_title(group[0])}", "", *found, ""]
    return ["## Why a check did not pass", "", *lines] if lines else []


def _escape(text: str) -> str:
    """Details quote what servers answered, so nothing in them may turn into markup."""
    text = " ".join(text.split())
    for char in "\\`*_[]<>|":
        text = text.replace(char, "\\" + char)
    return text
