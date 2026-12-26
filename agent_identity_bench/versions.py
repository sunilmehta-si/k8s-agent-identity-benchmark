"""Compare the pins in deploy/versions.env with what upstream has released since: `aib versions`.

A result names the exact releases it came from, and the cost is that a pin moves only when someone looks. This looks.
It reports and changes nothing: a new release can answer the checks differently, and the cluster workflow has to show it.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, timedelta
from pathlib import Path

from . import web
from .system import SystemFailure

VERSIONS = Path(__file__).resolve().parents[1] / "deploy" / "versions.env"
MIN_RELEASE_AGE_DAYS = 14
COMPONENTS = {
    "KIND_VERSION": "kubernetes-sigs/kind",
    "KEYCLOAK_IMAGE": "keycloak/keycloak",
    "AGENTGATEWAY_IMAGE": "agentgateway/agentgateway",
    "SPIRE_SERVER_IMAGE": "spiffe/spire",
    "SPIRE_AGENT_IMAGE": "spiffe/spire",
    "SPIRE_KEYS_IMAGE": "spiffe/spire",
}
# Every other line in versions.env, and why it is not compared, so that a new pin has to say which it is.
NOT_COMPARED = {
    "KIND_SHA256_LINUX_AMD64": "the checksum of the pinned download",
    "KIND_NODE_IMAGE": "chosen from the kind release's notes, which list the images built for it",
    "KIND_CONTEXT": "the kubectl context the scripts refuse to act outside of",
    "PYTHON_IMAGE": "follows the 3.12 line, and CPython publishes tags rather than GitHub releases",
}
SEMVER = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")


class VersionsError(RuntimeError):
    pass


@dataclass(frozen=True)
class Release:
    version: tuple[int, int, int]
    published: date

    @property
    def adoptable_on(self) -> date:
        return self.published + timedelta(days=MIN_RELEASE_AGE_DAYS)

    def __str__(self) -> str:
        return ".".join(map(str, self.version))


@dataclass(frozen=True)
class Row:
    name: str
    repo: str
    pinned: tuple[int, int, int]
    newer: tuple[Release, ...]                      # releases past the pin, highest first

    def adoptable(self, today: date) -> Release | None:
        return next((r for r in self.newer if r.adoptable_on <= today), None)


def read_pins(path: Path = VERSIONS) -> dict[str, str]:
    lines = (line.strip() for line in path.read_text(encoding="utf-8").splitlines())
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def pinned_version(value: str) -> tuple[int, int, int]:
    """The release a pin names: the value itself, or the tag of an image reference with its digest."""
    tag = value.partition("@")[0].rpartition(":")[2]
    found = SEMVER.fullmatch(tag)
    if not found:
        raise VersionsError(f"{value}: names no x.y.z release")
    return tuple(map(int, found.groups()))


def _github(path: str) -> object:
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {token}"} if token else {})}
    try:
        answer = web.request("GET", f"https://api.github.com/{path}", headers=headers)
        document = answer.json()
    except SystemFailure as failure:
        raise VersionsError(str(failure)) from failure
    if answer.status != 200:
        raise VersionsError(f"{answer.where}: answered {answer.status}")
    return document


def stable_releases(repo: str) -> list[Release]:
    """Published x.y.z releases among the newest 50: not what is marked latest, which can be a release candidate."""
    listing = _github(f"repos/{repo}/releases?per_page=50")
    if not isinstance(listing, list):
        raise VersionsError(f"{repo}: no list of releases")
    return [Release(tuple(map(int, found.groups())), datetime.fromisoformat(r["published_at"].replace("Z", "+00:00")).date())
            for r in listing if not r.get("draft") and not r.get("prerelease") and (found := SEMVER.fullmatch(str(r.get("tag_name"))))]


def report(pins: dict[str, str], fetch: Callable[[str], list[Release]] | None = None) -> list[Row]:
    fetch = fetch or stable_releases
    listed = {repo: fetch(repo) for repo in dict.fromkeys(COMPONENTS.values())}
    rows = []
    for name, repo in COMPONENTS.items():
        pinned = pinned_version(pins[name])
        newer = sorted((r for r in listed[repo] if r.version > pinned), key=lambda r: r.version, reverse=True)
        rows.append(Row(name, repo, pinned, tuple(newer)))
    return rows


def node_image_listed(pins: dict[str, str]) -> bool:
    """Whether the pinned kind release's notes list the pinned node image, digest and all."""
    notes = _github(f"repos/{COMPONENTS['KIND_VERSION']}/releases/tags/{pins['KIND_VERSION']}")
    body = str(notes.get("body")) if isinstance(notes, dict) else ""
    image = pins["KIND_NODE_IMAGE"]
    return bool(re.fullmatch(r"\S+@sha256:[0-9a-f]{64}", image)) and image in body


def markdown(rows: list[Row], node_image_ok: bool, today: date) -> str:
    lines = [f"## Pinned versions: {sum(bool(r.newer) for r in rows)} of {len(rows)} have a newer release", "",
             "| Component | Pinned | Newest release | Can be taken |", "|---|---|---|---|"]
    for row in rows:
        newest, ready = row.newer[0] if row.newer else None, row.adoptable(today)
        when = "–" if newest is None else f"**{ready}** now" if ready else f"{row.newer[-1]} from {row.newer[-1].adoptable_on}"
        lines.append(f"| {row.name} ([{row.repo}](https://github.com/{row.repo}/releases)) | {'.'.join(map(str, row.pinned))} | "
                     + (f"{newest}, {newest.published}" if newest else "current") + f" | {when} |")
    lines += ["", f"A release is taken once it is {MIN_RELEASE_AGE_DAYS} days old, except to fix a security problem.", "",
              "Node image: " + ("listed in the pinned kind release's notes." if node_image_ok
                                else "**not listed in the pinned kind release's notes**, so it was built for another release.")]
    return "\n".join(lines) + "\n"
