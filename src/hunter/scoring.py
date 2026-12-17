"""Combine typosquat, static-analysis and YARA signals into a verdict."""

from __future__ import annotations

from dataclasses import dataclass, field

from .static_analysis import Finding
from .typosquat import TyposquatHit
from .yara_scan import YaraMatch


@dataclass
class PackageVerdict:
    name: str
    ecosystem: str                     # "pypi" | "npm"
    score: int
    severity: str
    typosquat: TyposquatHit | None
    findings: list = field(default_factory=list)      # list[Finding]
    yara: list = field(default_factory=list)          # list[YaraMatch]
    recommend_detonation: bool = False

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "ecosystem": self.ecosystem,
            "score": self.score,
            "severity": self.severity,
            "typosquat": (None if not self.typosquat else {
                "target": self.typosquat.target,
                "distance": self.typosquat.distance,
                "reason": self.typosquat.reason,
            }),
            "static_findings": [
                {"rule": f.rule_id, "desc": f.description, "attack": f.attack,
                 "file": f.file, "line": f.line} for f in self.findings
            ],
            "yara": [{"rule": y.rule, "file": y.file} for y in self.yara],
            "recommend_detonation": self.recommend_detonation,
        }


def score_package(name: str, ecosystem: str, *,
                  typosquat: TyposquatHit | None,
                  findings: list[Finding],
                  yara: list[YaraMatch] | None = None) -> PackageVerdict:
    yara = yara or []
    score = 0

    if typosquat is not None:
        # Closer miss of a popular name = more suspicious.
        score += 40 if typosquat.distance == 1 else 25

    # Static findings, de-duplicated by rule id (count each rule once but add a
    # small bump for repeat hits).
    seen: dict[str, int] = {}
    for f in findings:
        seen[f.rule_id] = seen.get(f.rule_id, 0) + 1
    for rule_id, count in seen.items():
        weight = next((f.weight for f in findings if f.rule_id == rule_id), 0)
        score += weight + min(5, count - 1)

    score += 20 * len(yara)

    score = max(0, min(100, score))
    severity = (
        "critical" if score >= 80
        else "high" if score >= 55
        else "medium" if score >= 30
        else "low"
    )
    # Recommend sandbox detonation for anything that both looks like a
    # typosquat AND executes/network code at install time, or scores high.
    install_exec = any(f.rule_id in {"MPH001", "MPH002", "MPH011"} for f in findings)
    recommend = severity in {"high", "critical"} or (typosquat is not None and install_exec)

    return PackageVerdict(
        name=name, ecosystem=ecosystem, score=score, severity=severity,
        typosquat=typosquat, findings=findings, yara=yara,
        recommend_detonation=recommend,
    )
