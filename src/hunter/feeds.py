"""New-package feeds for PyPI and npm.

Production polls:
  * PyPI  — the XML-RPC / RSS "newest packages" feed and the JSON API
            (``https://pypi.org/pypi/<name>/json``) for metadata + file list.
  * npm   — the registry changes feed
            (``https://replicate.npmjs.com/_changes``) and
            ``https://registry.npmjs.org/<name>`` for tarball URLs.

At ~8,000 new releases/day combined, packages are queued, their install
entry points + top-level source extracted, and passed to the analysis stages.

For the prototype, :class:`SamplePackageFeed` loads self-contained package
fixtures from ``data/sample_packages/*.json`` (each a safe, synthetic package
record with a `files` map) so the pipeline runs offline with no registry
access and no real downloads.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class PackageRecord:
    name: str
    ecosystem: str                 # "pypi" | "npm"
    version: str = "0.0.0"
    files: dict = field(default_factory=dict)   # relative path -> text
    metadata: dict = field(default_factory=dict)


class SamplePackageFeed:
    """Replays synthetic package fixtures from a directory of JSON files."""

    def __init__(self, directory: str | Path):
        self.directory = Path(directory)

    def stream(self) -> Iterator[PackageRecord]:
        for path in sorted(self.directory.glob("*.json")):
            data = json.loads(path.read_text())
            yield PackageRecord(
                name=data["name"],
                ecosystem=data.get("ecosystem", "pypi"),
                version=data.get("version", "0.0.0"),
                files=data.get("files", {}),
                metadata=data.get("metadata", {}),
            )


class LiveRegistryFeed:  # pragma: no cover - requires network egress
    """Placeholder for the live poller. Requires `requests` + egress to the
    registries, which are out of scope for the offline prototype."""

    def __init__(self, ecosystem: str):
        self.ecosystem = ecosystem

    def stream(self) -> Iterator[PackageRecord]:
        raise RuntimeError(
            "Live registry polling is not enabled in the prototype. Use "
            "SamplePackageFeed, or implement polling against the PyPI/npm "
            "changes feeds with network egress.")
