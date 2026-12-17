"""Typosquat detection against the most-downloaded packages.

A newly-published package name is suspicious when it is a near-miss of a
popular package: one edit away, a common confusion (``requsts`` → ``requests``),
a separator swap (``python-dateutil`` ↔ ``python_dateutil``), or a scope/prefix
trick (``colourama`` → ``colorama``).

Pure-Python, no dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass


def _dl_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment)."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if not la or not lb:
        return la or lb
    prev2 = None
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if (prev2 is not None and i > 1 and j > 1
                    and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]):
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[lb]


def _canonical(name: str) -> str:
    """PyPI/npm names are case-insensitive and treat -, _, . alike."""
    return name.strip().lower().replace("_", "-").replace(".", "-")


@dataclass
class TyposquatHit:
    candidate: str
    target: str          # the popular package it resembles
    distance: int
    reason: str


class TyposquatDetector:
    def __init__(self, popular: list[str], max_distance: int = 1):
        self.max_distance = max_distance
        self.popular = {_canonical(p): p for p in popular}
        # Index by length for a cheap first-pass filter.
        self._by_len: dict[int, list[str]] = {}
        for canon in self.popular:
            self._by_len.setdefault(len(canon), []).append(canon)

    def check(self, name: str) -> TyposquatHit | None:
        canon = _canonical(name)
        if canon in self.popular:
            return None  # it IS the popular package (same registry handles that)

        best: TyposquatHit | None = None
        for canon_target, original in self.popular.items():
            # Length filter: distance >= |len difference|.
            if abs(len(canon) - len(canon_target)) > self.max_distance:
                continue
            dist = _dl_distance(canon, canon_target)
            if 0 < dist <= self.max_distance:
                reason = self._classify(canon, canon_target)
                if best is None or dist < best.distance:
                    best = TyposquatHit(name, original, dist, reason)
        return best

    @staticmethod
    def _classify(candidate: str, target: str) -> str:
        if candidate.replace("-", "") == target.replace("-", ""):
            return "separator confusion"
        if sorted(candidate) == sorted(target):
            return "character transposition"
        if len(candidate) == len(target):
            return "single-character substitution"
        if len(candidate) > len(target):
            return "character insertion"
        return "character omission"
