"""Results side by side, as Markdown. A reference run and a measured one never share a table."""
from __future__ import annotations

from statistics import median

from .checks import Check
from .results import ASKED, REFERENCE_NOTE, SIGNING_IN, WITHDRAWALS_KIND, ResultError, kind, questions
from .withdrawal import PROBES, WAYS

# Runs that share all of these are repeats of one configuration, and get one column.
_CONFIGURATION = ("system", "mode", "hops", "validation", "tokens")
# Runs that differ in one of these answer different questions, and are refused rather than compared.
_COMPARABLE = ("evidence", "tool_version", "token_lifetime_seconds", "objective_seconds", "resolution_seconds")


def _group(results: list[dict]) -> dict[tuple, list[dict]]:
    if not results:
        raise ResultError("no results to report")
    if len(kinds := {kind(r) for r in results}) > 1:
        raise ResultError(f"these files hold different things: {' and '.join(sorted(kinds))}")
    for key in _COMPARABLE:
        if len(values := {r[key] for r in results}) > 1:
            raise ResultError(f"these runs are not comparable: {key} is {' and '.join(sorted(map(str, values)))}")
    groups: dict[tuple, list[dict]] = {}
    for result in results:
        groups.setdefault(tuple(result[key] for key in _CONFIGURATION) + (result.get("realm"), result.get("sign_in"), result.get("cache"), result.get("hands_on"), result.get("authority"), result.get("door"), result.get("rules"),
                                                                    tuple(result.get("faults", []))), []).append(result)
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
        text += f" ({_spread(times)}" + (")" if len(times) == len(findings) else f" in {len(times)} of {len(findings)} runs)")
    return f"**{text}**" if set(outcomes) & {"fail", "error"} else text


def _spread(times: list[float]) -> str:
    return f"{median(times):g} s" + (f", {min(times):g}–{max(times):g}" if min(times) != max(times) else "")


_ENDED = {"withdrawal": "stopped", "expiry": "went on until it expired", "neither": "went on past its expiry"}


def ending(way: str, probe: str, found: list[dict]) -> str:
    """One way of withdrawing over the repeats. What it did not stop stands out, except in the control, where that is the point."""
    texts, plain = [], True
    for name, text in _ENDED.items():
        if times := [f[probe]["seconds"] for f in found if f.get(probe, {}).get("ended_by") == name]:
            texts.append(f"{text} ({_spread(times)})" + ("" if len(times) == len(found) else f" in {len(times)} of {len(found)} runs"))
            plain = plain and name == ("expiry" if way == "nothing" else "withdrawal")
    for name in ("unsupported", "error"):
        if count := sum(f["outcome"] == name for f in found):
            texts.append(name + ("" if count == len(found) else f" in {count} of {len(found)} runs"))
            plain = plain and name != "error"
    text = "; ".join(texts) or "does not arise"
    return text if plain else f"**{text}**"


def comparison(before: list[dict], after: list[dict]) -> str:
    """The checks that came out differently, for the configurations both sides have. A changed time alone is not listed.

    The realm and the way the agents sign in are left out of what makes a configuration here: what those change is a thing to
    compare.
    """
    old, new = ({tuple(r.get(key) for key in (*_CONFIGURATION, "cache", "hands_on", "door", "rules", *(["sign_in", "authority"] if kind(r) in SIGNING_IN else []))): group for group in _group(side).values() for r in group[:1]}
                for side in (before, after))
    if len(kinds := {kind(r) for r in before + after}) > 1 or not kinds <= set(ASKED):
        raise ResultError(f"only runs of the same checks can be compared, not {' and '.join(sorted(kinds))}")
    asked = ASKED[kind(after[0])]
    _group([group[0] for group in (*old.values(), *new.values())])          # the two sides have to be comparable as well
    if not (shared := [key for key in old if key in new]):
        raise ResultError("the two sides have no configuration in common")
    lines, outcomes = ["| Configuration | Check | Before | After |", "|---|---|---|---|"], lambda found: sorted(f["outcome"] for f in found)
    for key in shared:
        for item in asked:
            was, now = ([r["checks"][item.id] for r in side[key]] for side in (old, new))
            if set(outcomes(was)) != set(outcomes(now)):
                lines.append(f"| {_where(new[key][0])} | {item.title} | {cell(was)} | {cell(now)} |")
    changed = len(lines) - 2
    head = f"{len(shared)} configuration{'s' if len(shared) > 1 else ''} on both sides, {changed} check{'' if changed == 1 else 's'} changed."
    return "\n".join([head, *(["", *lines] if changed else [])]) + "\n"


_SIGNS_IN = {"secret": "a client secret", "kubernetes": "a Kubernetes token", "spiffe": "a JWT-SVID", "x509": "an X509-SVID",
             "x509-named": "an X509-SVID that has a DNS name"}
_AUTHORITY = {"spire": "SPIRE its own authority", "above": "an authority above SPIRE"}
_DOOR = {"open": "asks nobody", "known": "any workload", "matched": "the token's own agent", "strict": "the same, for a minute at a time",
         "tools": "the token's own agent, by a rule about tools", "route": "the token's own agent, by a rule about the request"}
_RULES = {"tools": "allows each tool", "deny": "denies one tool", "kinds": "a rule for everything", "owner": "the same, and hands the token on"}
_HANDS_ON = {"nothing": "hands on nothing", "same": "hands on the same token", "exchanged": "hands on an exchanged token"}


def _where(result: dict) -> str:
    """A configuration in a comparison: what differs between the rows of one, and not what they all share."""
    if kind(result) in SIGNING_IN:
        return ", ".join(_signing_in(result))
    if "door" in result:
        return f"the gateway takes calls from {_DOOR[result['door']]}" if result["door"] != "open" else "the gateway asks nobody"
    if "rules" in result:
        return f"the gateway's rules: {_RULES[result['rules']]}"
    setting = f"cache {result['cache']}" if "cache" in result else _HANDS_ON[result["hands_on"]] if "hands_on" in result else result["validation"]
    return f"{result['mode']}, {result['hops']} agent{'s' if result['hops'] > 1 else ''}, {setting}"


def _signing_in(result: dict) -> list[str]:
    return [f"signs in with {_SIGNS_IN[result['sign_in']]}", *([_AUTHORITY[result["authority"]]] if "authority" in result else [])]


def _title(result: dict) -> list[str]:
    parts = [result["system"], result["mode"], f"{result['hops']} agent{'s' if result['hops'] > 1 else ''}"]
    if result["validation"] not in ("introspection", "none"):       # none only where nothing is handed on, which says it
        parts.append(result["validation"])
    if result["tokens"] != "bound":
        parts.append(f"{result['tokens']} tokens")
    if "hands_on" in result:
        parts.append(_HANDS_ON[result["hands_on"]])
    if "door" in result:
        parts.append(_DOOR[result["door"]])
    if "rules" in result:
        parts.append(_RULES[result["rules"]])
    if "cache" in result:
        parts.append(f"cache {result['cache']}")
    if "realm" in result:
        parts.append(f"{result['realm']} realm")
    if "sign_in" in result:
        parts += _signing_in(result)
    return parts + ([f"fault: {', '.join(result['faults'])}"] if result.get("faults") else [])


def _named(groups: dict[tuple, list[dict]]) -> tuple[str, dict[str, list[dict]]]:
    """What every configuration has in common, to be said once, and the configurations under what is left of their names."""
    titles = [_title(group[0]) for group in groups.values()]
    shared = [part for part in titles[0] if all(part in title for title in titles)]
    left = [", ".join(part for part in title if part not in shared) for title in titles]
    if not all(left):                               # one is the plain case of another, or the only one there is
        shared, left = [], [", ".join(title) for title in titles]
    return ", ".join(shared), dict(zip(left, groups.values()))


def markdown(results: list[dict]) -> str:
    shared, groups = _named(_group(results))
    what = kind(results[0])
    asked = _withdrawals(groups) if what == WITHDRAWALS_KIND else _checks(groups, ASKED[what], questions(what))
    return "\n".join([*_head(results, groups, shared), *asked, *_what_ran(groups)]) + "\n"


def _head(results: list[dict], groups: dict[str, list[dict]], shared: str) -> list[str]:
    first = results[0]
    reference = first["evidence"] == "reference"
    lines = ["# Reference run" if reference else "# Agent identity through a chain of agents", ""]
    if reference:
        lines += [f"> **{REFERENCE_NOTE}**", ""]
    repeats = {len(g) for g in groups.values()}
    return lines + [f"{len(results)} run{'s' if len(results) > 1 else ''}, "
              + (f"{repeats.pop()} per column. " if len(repeats) == 1 else "columns with different numbers of repeats. ")
              + f"Tokens live {first['token_lifetime_seconds']:g} s; a withdrawn request should stop working within "
                f"{first['objective_seconds']:g} s, measured every {first['resolution_seconds']:g} s."
              + (f" In every column: {shared}." if shared else ""), ""]


def _withdrawals(groups: dict[str, list[dict]]) -> list[str]:
    lines, tried = [], [way for way in WAYS if any(way in r["ways"] for g in groups.values() for r in g)]
    for probe, text in PROBES.items():
        lines += [f"## After it was withdrawn: {text}", "", "| Withdrawn by | " + " | ".join(groups) + " |",
                  "|---|" + "---|" * len(groups)]
        for way in tried:
            cells = (ending(way, probe, found) if (found := [r["ways"][way] for r in group if way in r["ways"]]) else "not tried"
                     for group in groups.values())
            lines.append(f"| `{way}`: {WAYS[way]} | " + " | ".join(cells) + " |")
        lines.append("")
    return lines


def _checks(groups: dict[str, list[dict]], asked: list[Check], headings: dict[str, str]) -> list[str]:
    lines = []
    for question, text in headings.items():
        lines += [f"## {text}", "", "| Check | " + " | ".join(groups) + " |",
                  "|---|" + "---|" * len(groups)]
        for item in asked:
            if item.question == question:
                cells = (cell([r["checks"][item.id] for r in group]) for group in groups.values())
                lines.append(f"| {item.title} | " + " | ".join(cells) + " |")
        lines.append("")
    return lines + _reasons(groups, asked)


def _what_ran(groups: dict[str, list[dict]]) -> list[str]:
    lines = ["## What ran", ""]
    for name, group in groups.items():
        parts = "; ".join(f"{part}: {version}" for part, version in group[0]["components"].items())
        lines.append(f"- {name}: {parts}")
        for url in sorted({r["run_url"] for r in group if r["run_url"]}):
            lines.append(f"  - {url}")
    return lines


def _reasons(groups: dict[str, list[dict]], asked: list[Check]) -> list[str]:
    """Why each check that did not pass did not, in the system's own words, once per distinct reason."""
    lines = []
    for name, group in groups.items():
        found: dict[str, str] = {}
        for item in asked:
            for result in group:
                finding = result["checks"][item.id]
                if finding["outcome"] not in ("pass", "skipped"):
                    found.setdefault(f"- `{item.id}` {finding['outcome']}: {_escape(finding['detail'])}", "")
        if found:
            lines += [f"### {name}", "", *found, ""]
    return ["## Why a check did not pass", "", *lines] if lines else []


def _escape(text: str) -> str:
    """Details quote what servers answered, so nothing in them may turn into markup."""
    text = " ".join(text.split())
    for char in "\\`*_[]<>|":
        text = text.replace(char, "\\" + char)
    return text
