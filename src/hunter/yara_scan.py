"""Optional YARA pass over package files.

If `yara-python` is installed and a compiled/loadable ruleset is present, every
file in a package is scanned and matching rule names are returned. If YARA is
absent, this degrades to a no-op so the rest of the pipeline keeps working.

The shipped rules live in ``rules/suspicious_install.yar``.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class YaraMatch:
    rule: str
    file: str
    tags: list
    weight: int = 20


class YaraScanner:
    def __init__(self, rules_path: str | Path | None = None):
        self.available = False
        self._rules = None
        try:
            import yara  # type: ignore
            if rules_path and Path(rules_path).exists():
                self._rules = yara.compile(filepath=str(rules_path))
                self.available = True
        except Exception:
            # yara not installed or rules failed to compile — stay a no-op.
            self.available = False

    def scan_text(self, filename: str, text: str) -> list[YaraMatch]:
        if not self.available or self._rules is None:
            return []
        try:
            matches = self._rules.match(data=text.encode("utf-8", "ignore"))
        except Exception:
            return []
        return [YaraMatch(rule=m.rule, file=filename, tags=list(m.tags))
                for m in matches]

    def scan_files(self, files: dict[str, str]) -> list[YaraMatch]:
        out: list[YaraMatch] = []
        for name, text in files.items():
            out.extend(self.scan_text(name, text))
        return out
