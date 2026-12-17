"""Malicious Package Hunter — command-line orchestrator.

Examples
--------
    # Scan the bundled synthetic sample packages (offline):
    python -m hunter.cli --sample

    # Show the (dry-run) sandbox detonation plan for a package name:
    python -m hunter.cli --plan requsts
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .feeds import SamplePackageFeed, PackageRecord
from .sandbox import Sandbox
from .scoring import PackageVerdict, score_package
from .static_analysis import StaticAnalyzer
from .typosquat import TyposquatDetector
from .yara_scan import YaraScanner

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
RULES = ROOT / "rules" / "suspicious_install.yar"

_SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}


def _load_popular(fname: str) -> list[str]:
    path = DATA / fname
    return [ln.strip() for ln in path.read_text().splitlines()
            if ln.strip() and not ln.startswith("#")]


class Hunter:
    def __init__(self):
        self.ts = {
            "pypi": TyposquatDetector(_load_popular("top_pypi_packages.txt")),
            "npm": TyposquatDetector(_load_popular("top_npm_packages.txt")),
        }
        self.static = StaticAnalyzer()
        self.yara = YaraScanner(RULES)
        self.sandbox = Sandbox()

    def analyze(self, pkg: PackageRecord) -> PackageVerdict:
        ts_detector = self.ts.get(pkg.ecosystem, self.ts["pypi"])
        typo = ts_detector.check(pkg.name)
        findings = self.static.scan_files(pkg.files)
        yara_hits = self.yara.scan_files(pkg.files)
        return score_package(pkg.name, pkg.ecosystem,
                             typosquat=typo, findings=findings, yara=yara_hits)


def print_verdict(v: PackageVerdict, sandbox: Sandbox) -> None:
    emoji = _SEV_EMOJI.get(v.severity, "⚪")
    print(f"{emoji} [{v.severity.upper():8}] score={v.score:3}  "
          f"{v.ecosystem}:{v.name}")
    if v.typosquat:
        t = v.typosquat
        print(f"        typosquat → '{t.target}' (distance {t.distance}, {t.reason})")
    for f in v.findings:
        print(f"        · {f.rule_id} [{f.attack}] {f.description}  ({f.file}:{f.line})")
    for y in v.yara:
        print(f"        · YARA:{y.rule}  ({y.file})")
    if v.recommend_detonation:
        print("        ⇒ recommended for sandbox detonation:")
        for line in sandbox.describe(v.name).splitlines()[1:]:
            print(f"          {line}")


def cmd_sample(hunter: Hunter) -> int:
    feed = SamplePackageFeed(DATA / "sample_packages")
    verdicts = []
    print(f"YARA engine: {'active' if hunter.yara.available else 'not installed (static rules still run)'}")
    print(f"Docker for sandbox: {'present' if hunter.sandbox.docker_available else 'absent'} "
          f"(detonation is dry-run regardless)\n")
    for pkg in feed.stream():
        v = hunter.analyze(pkg)
        verdicts.append(v)
        print_verdict(v, hunter.sandbox)
        print()
    flagged = [v for v in verdicts if v.severity in {"high", "critical"}]
    print("─" * 64)
    print(f"Scanned {len(verdicts)} packages · "
          f"{len(flagged)} high/critical · "
          f"{sum(v.recommend_detonation for v in verdicts)} recommended for detonation")
    return 0


def cmd_plan(hunter: Hunter, name: str) -> int:
    print(hunter.sandbox.describe(name))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="hunter", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--sample", action="store_true",
                   help="scan the bundled synthetic sample packages")
    g.add_argument("--plan", metavar="NAME",
                   help="print the dry-run sandbox detonation plan for a name")
    args = p.parse_args(argv)

    hunter = Hunter()
    if args.plan:
        return cmd_plan(hunter, args.plan)
    return cmd_sample(hunter)


if __name__ == "__main__":
    sys.exit(main())
