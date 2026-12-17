"""Unit tests for Malicious Package Hunter. Run with: pytest -q"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from hunter.typosquat import TyposquatDetector  # noqa: E402
from hunter.static_analysis import StaticAnalyzer  # noqa: E402
from hunter.scoring import score_package  # noqa: E402
from hunter.feeds import SamplePackageFeed  # noqa: E402
from hunter.sandbox import Sandbox  # noqa: E402

POPULAR = ["requests", "lodash", "moment", "colorama", "numpy"]
TS = TyposquatDetector(POPULAR, max_distance=1)
SA = StaticAnalyzer()


def test_typosquat_omission():
    hit = TS.check("requsts")
    assert hit and hit.target == "requests" and hit.distance == 1


def test_typosquat_transposition():
    hit = TS.check("lodahs")
    assert hit and hit.target == "lodash"
    assert hit.reason == "character transposition"


def test_exact_popular_not_flagged():
    assert TS.check("requests") is None
    assert TS.check("numpy") is None


def test_unrelated_name_not_flagged():
    assert TS.check("my-unique-internal-tool") is None


def test_static_detects_install_exec_and_exfil():
    files = {
        "setup.py": "import base64\nexec(base64.b64decode('QQ=='))\n",
        "index.js": "fetch('https://discord.com/api/webhooks/1/x')\n",
    }
    findings = SA.scan_files(files)
    rule_ids = {f.rule_id for f in findings}
    assert "MPH003" in rule_ids   # decoded payload exec
    assert "MPH006" in rule_ids   # webhook exfil


def test_benign_has_no_findings():
    files = {"index.js": "module.exports = (a, b) => a + b;\n"}
    assert SA.scan_files(files) == []


def test_scoring_typosquat_plus_exec_is_critical():
    files = {"setup.py": "import base64\nexec(base64.b64decode('QQ=='))\n"
                         "cmdclass={'install': X}\n"}
    findings = SA.scan_files(files)
    v = score_package("requsts", "pypi", typosquat=TS.check("requsts"),
                      findings=findings)
    assert v.severity in {"high", "critical"}
    assert v.recommend_detonation is True


def test_sample_feed_loads_all_fixtures():
    feed = SamplePackageFeed(ROOT / "data" / "sample_packages")
    pkgs = list(feed.stream())
    assert len(pkgs) == 5
    assert {p.ecosystem for p in pkgs} == {"pypi", "npm"}


def test_sandbox_never_executes():
    sb = Sandbox(allow_execution=True)  # even when the gate is flipped
    plan = sb.detonate("requsts")
    assert plan.will_execute is False
    assert "docker run" in " ".join(plan.docker_argv)
