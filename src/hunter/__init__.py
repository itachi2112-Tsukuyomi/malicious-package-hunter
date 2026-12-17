"""Malicious Package Hunter — prototype.

A pipeline that ingests newly-published PyPI / npm packages, flags likely
typosquats and packages with suspicious install-time behaviour via static
analysis + YARA rules, and (in production) detonates the highest-risk
candidates in an isolated Docker sandbox while tracing network/file activity.

This prototype performs the full STATIC pipeline on safe, synthetic sample
packages and *describes* (never executes) the sandbox stage — it ships no
malware and runs nothing untrusted.
"""

__version__ = "0.1.0-prototype"

from .typosquat import TyposquatDetector  # noqa: F401
from .static_analysis import StaticAnalyzer, Finding  # noqa: F401
from .scoring import score_package, PackageVerdict  # noqa: F401
