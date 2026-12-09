"""Semantic versions (npm flavour) and OSV affected-range evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import total_ordering
from typing import Literal

from .models import Advisory

_VERSION_RE = re.compile(
    r"^[v=]?(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)

Distance = Literal["none", "patch", "minor", "major"]


def _pre_key(part: str) -> tuple[int, int | str]:
    # Numeric identifiers sort before alphanumeric ones (semver 2.0, rule 11).
    return (0, int(part)) if part.isdigit() else (1, part)


@total_ordering
@dataclass(frozen=True)
class Version:
    major: int
    minor: int
    patch: int
    pre: tuple[str, ...] = ()

    @classmethod
    def parse(cls, text: str) -> "Version":
        m = _VERSION_RE.match(text.strip())
        if not m:
            raise ValueError(f"not a semantic version: {text!r}")
        pre = tuple(m.group("pre").split(".")) if m.group("pre") else ()
        return cls(int(m.group("major")), int(m.group("minor")), int(m.group("patch")), pre)

    @property
    def is_prerelease(self) -> bool:
        return bool(self.pre)

    def _key(self) -> tuple:
        # A release sorts above any of its prereleases.
        pre_key = (1,) if not self.pre else (0, tuple(_pre_key(p) for p in self.pre))
        return (self.major, self.minor, self.patch, pre_key)

    def __lt__(self, other: "Version") -> bool:
        return self._key() < other._key()

    def __str__(self) -> str:
        core = f"{self.major}.{self.minor}.{self.patch}"
        return f"{core}-{'.'.join(self.pre)}" if self.pre else core


def _at_or_below(bound: str, v: Version) -> bool:
    """True when the event version `bound` is <= v. OSV's "0" is below every version."""
    return bound == "0" or Version.parse(bound) <= v


def _event_sort_key(event: dict) -> tuple:
    for kind in ("introduced", "fixed", "last_affected", "limit"):
        if kind in event:
            value = event[kind]
            return (0,) if value == "0" else (1, Version.parse(value))
    raise ValueError(f"unknown OSV event: {event}")


def _in_range(v: Version, range_: dict) -> bool:
    """OSV range evaluation (https://ossf.github.io/osv-schema/#evaluation)."""
    events = sorted(range_.get("events", []), key=_event_sort_key)
    if any("limit" in e and _at_or_below(e["limit"], v) for e in events):
        return False
    vulnerable = False
    for event in events:
        if "introduced" in event and _at_or_below(event["introduced"], v):
            vulnerable = True
        elif "fixed" in event and _at_or_below(event["fixed"], v):
            vulnerable = False
        elif "last_affected" in event and Version.parse(event["last_affected"]) < v:
            vulnerable = False
    return vulnerable


def is_affected(version: str, adv: Advisory) -> bool:
    v = Version.parse(version)
    if any(Version.parse(listed) == v for listed in adv.versions if _VERSION_RE.match(listed)):
        return True
    return any(_in_range(v, r) for r in adv.ranges if r.get("type") in ("SEMVER", "ECOSYSTEM"))


def semver_distance(a: str, b: str) -> Distance:
    """How big a move from `a` to `b` is under npm caret rules (0.x minors are breaking)."""
    va, vb = Version.parse(a), Version.parse(b)
    if va == vb:
        return "none"
    if va.major != vb.major:
        return "major"
    if va.major == 0 and va.minor != vb.minor:
        return "major"
    if va.major == 0 and va.minor == 0 and va.patch != vb.patch:
        return "major"
    if va.minor != vb.minor:
        return "minor"
    return "patch"
