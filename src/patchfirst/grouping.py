"""Group ranked findings by the fix the scanner recommends ("patch these 12 things").

Grouping is by the scanner's remediation text (Nessus `solution`, OpenVAS `nvt/solution`). It is a
heuristic: two plugins that word the same fix differently end up in two groups (never the other
way round, because the comparison is deliberately strict). A finding without usable remediation
text is never merged with anything; it stays a group of its own.
"""

import re
from dataclasses import dataclass

from patchfirst.models import Enriched

# Texts scanners write when they have nothing to say; they must not glue unrelated findings.
_NO_FIX = frozenset({"", "n/a", "na", "none", "not available", "unknown", "-"})
_SPACES = re.compile(r"\s+")


def solution_key(text: str) -> str | None:
    """Comparison key for a remediation text, or None when there is no usable text.

    Conservative on purpose: lower case, whitespace collapsed, trailing full stops dropped.
    Version numbers and wording are left alone, so different fixes are never merged.
    """
    key = _SPACES.sub(" ", text).strip().lower().rstrip(". ")
    return None if key in _NO_FIX else key


@dataclass(frozen=True, slots=True)
class FixGroup:
    """Findings that share one remediation text, most urgent first."""

    key: str | None  # None: no remediation text, a group of one finding
    solution: str  # the text as the first finding wrote it ("" without remediation text)
    items: tuple[Enriched, ...]  # in ranked order

    @property
    def best(self) -> Enriched:
        """The most urgent finding; it decides the group's place in the list."""
        return self.items[0]

    @property
    def tier(self) -> int:
        return self.best.tier

    @property
    def hosts(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(item.finding.host for item in self.items))

    @property
    def cves(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(c for item in self.items for c in item.finding.cves))

    @property
    def in_kev(self) -> int:
        return sum(1 for item in self.items if item.in_kev)

    @property
    def max_epss(self) -> float | None:
        scores = [item.epss for item in self.items if item.epss is not None]
        return max(scores) if scores else None

    @property
    def max_cvss(self) -> float | None:
        scores = [item.finding.cvss for item in self.items if item.finding.cvss is not None]
        return max(scores) if scores else None


def group_by_fix(results: list[Enriched]) -> list[FixGroup]:
    """Group ranked results by remediation text; groups keep the order of their best finding.

    `results` must already be ranked (rank_findings): the group order is the rank of each
    group's most urgent finding, so the list reads top to bottom as "fix this first".
    """
    keyed: dict[str, list[Enriched]] = {}
    order: list[tuple[str | None, int]] = []  # (key, index into `loose`) in first-seen order
    loose: list[Enriched] = []
    for item in results:
        key = solution_key(item.finding.solution)
        if key is None:
            order.append((None, len(loose)))
            loose.append(item)
        elif key in keyed:
            keyed[key].append(item)
        else:
            keyed[key] = [item]
            order.append((key, 0))

    groups = []
    for key, index in order:
        if key is None:
            groups.append(FixGroup(None, "", (loose[index],)))
        else:
            items = tuple(keyed[key])
            groups.append(FixGroup(key, items[0].finding.solution, items))
    return groups
