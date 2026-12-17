"""Static analysis of package install scripts & source.

Scans a package's install entry points (``setup.py``, ``package.json``
``preinstall``/``postinstall`` hooks, and top-level module source) for
indicators commonly associated with supply-chain malware:

* code execution at *install* time (the hallmark of npm/PyPI droppers),
* network exfiltration to hard-coded hosts / paste sites,
* access to credentials, SSH keys and environment secrets,
* obfuscation (base64 / hex blobs piped into ``exec`` / ``eval``).

Each indicator is a rule with an ID, severity weight, and MITRE ATT&CK
reference. This is a **detector**: it reads text and reports — it never
executes any scanned code.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Rule:
    id: str
    description: str
    weight: int
    pattern: re.Pattern
    attack: str = ""        # MITRE ATT&CK technique id
    applies_to: tuple = ("py", "js", "json")


@dataclass
class Finding:
    rule_id: str
    description: str
    weight: int
    attack: str
    file: str
    line: int
    excerpt: str


# --------------------------------------------------------------------------- #
# Rule set. Patterns are intentionally readable; a production build would load
# these from a signed, versioned ruleset and pair them with the YARA rules.
# --------------------------------------------------------------------------- #

def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


RULES: list[Rule] = [
    Rule("MPH001", "Code execution during install (setup.py cmdclass hook)",
         30, _rx(r"cmdclass\s*=\s*\{[^}]*(install|develop|egg_info)"),
         "T1195.002", applies_to=("py",)),
    Rule("MPH002", "npm install lifecycle hook runs a script",
         25, _rx(r'"(pre|post)?install"\s*:\s*".*(curl|wget|node|python|sh|bash|eval)'),
         "T1195.002", applies_to=("json",)),
    Rule("MPH003", "Dynamic code execution of decoded payload (exec/eval)",
         35, _rx(r"\b(exec|eval)\s*\(\s*(base64|bytes\.fromhex|__import__|codecs)"),
         "T1059"),
    Rule("MPH004", "Base64/hex blob decoded at runtime",
         15, _rx(r"(b64decode|base64\.b64decode|Buffer\.from\([^)]*base64|fromCharCode)"),
         "T1140"),
    Rule("MPH005", "Outbound connection to hard-coded host",
         20, _rx(r"(requests\.(get|post)|urllib\.request|http\.client|fetch\(|axios\.)\s*\(?\s*['\"]https?://"),
         "T1041"),
    Rule("MPH006", "Exfiltration to paste / webhook / tunneling service",
         30, _rx(r"(pastebin\.com|hastebin|transfer\.sh|ngrok\.io|discord(app)?\.com/api/webhooks|requestbin|interact\.sh|burpcollaborator)"),
         "T1567"),
    Rule("MPH007", "Reads SSH keys / cloud credentials",
         30, _rx(r"(\.ssh/id_rsa|\.aws/credentials|\.npmrc|\.pypirc|id_ed25519|\.docker/config\.json)"),
         "T1552.001"),
    Rule("MPH008", "Harvests environment variables wholesale",
         15, _rx(r"(os\.environ(\.copy\(\)|\s*\))"
                 r"|process\.env\b.*(JSON\.stringify|Object\.keys)"
                 r"|(JSON\.stringify|Object\.keys)\s*\(\s*process\.env)"),
         "T1552"),
    Rule("MPH009", "Spawns a shell / subprocess",
         15, _rx(r"(subprocess\.(Popen|call|run|check_output)|os\.system|child_process|spawnSync|execSync)"),
         "T1059"),
    Rule("MPH010", "Reaches into the OS keychain / browser credential store",
         25, _rx(r"(login\.keychain|Local State|Login Data|keytar|secretstorage)"),
         "T1555"),
    Rule("MPH011", "Fetches and runs a second-stage payload",
         35, _rx(r"(curl|wget)[^\n;]*(\|\s*(sh|bash|python)|-o\s*/tmp/)"),
         "T1105"),
    Rule("MPH012", "Disables TLS verification for its callbacks",
         10, _rx(r"(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED)"),
         "T1573"),
]


class StaticAnalyzer:
    def __init__(self, rules: list[Rule] | None = None):
        self.rules = rules or RULES

    @staticmethod
    def _kind(filename: str) -> str:
        if filename.endswith(".py"):
            return "py"
        if filename.endswith(".json"):
            return "json"
        if filename.endswith((".js", ".ts", ".cjs", ".mjs")):
            return "js"
        return "other"

    def scan_text(self, filename: str, text: str) -> list[Finding]:
        kind = self._kind(filename)
        findings: list[Finding] = []
        lines = text.splitlines()
        for rule in self.rules:
            if kind not in rule.applies_to and kind != "other":
                continue
            for i, line in enumerate(lines, 1):
                if rule.pattern.search(line):
                    findings.append(Finding(
                        rule_id=rule.id, description=rule.description,
                        weight=rule.weight, attack=rule.attack,
                        file=filename, line=i, excerpt=line.strip()[:120]))
        return findings

    def scan_files(self, files: dict[str, str]) -> list[Finding]:
        """`files` maps relative path -> file contents."""
        out: list[Finding] = []
        for name, text in files.items():
            out.extend(self.scan_text(name, text))
        return out
