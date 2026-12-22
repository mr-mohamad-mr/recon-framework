"""A small, dependency-free secret scanner for code you own (the ``leak_scanner`` module).

It favours precision over recall: every rule matches a token format with a
fixed, documented prefix. Matches are redacted before they are stored.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

__all__ = ["RULES", "SecretFinding", "redact", "scan_path", "scan_text"]

RULES: dict[str, re.Pattern[str]] = {
    "aws-access-key-id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b"),
    "gitlab-token": re.compile(r"\bglpat-[A-Za-z0-9_-]{20}\b"),
    "slack-token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,72}\b"),
    "slack-webhook": re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
    "google-api-key": re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    "stripe-live-key": re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,99}\b"),
    "openai-api-key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b"),
    "private-key-block": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
    ),
}

SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", "dist", "build"})
MAX_FILE_BYTES = 2_000_000


@dataclass(frozen=True)
class SecretFinding:
    rule: str
    file: str
    line: int
    preview: str

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": "leak_scanner",
            "rule": self.rule,
            "file": self.file,
            "line": self.line,
            "preview": self.preview,
        }


def redact(secret: str) -> str:
    """Keep a short prefix for triage and hide the rest: ``AKIA…(20 chars)``."""
    keep = 4 if len(secret) > 12 else 0
    return f"{secret[:keep]}…({len(secret)} chars)"


def scan_text(text: str, filename: str = "<text>") -> list[SecretFinding]:
    findings: list[SecretFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in RULES.items():
            for match in pattern.finditer(line):
                findings.append(SecretFinding(rule, filename, lineno, redact(match.group(0))))
    return findings


def _iter_files(root: Path) -> Iterator[Path]:
    if root.is_file():
        yield root
        return
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        if path.is_file() and not path.is_symlink():
            yield path


def scan_path(root: Path) -> list[SecretFinding]:
    """Scan a file or directory tree. Binary and very large files are skipped."""
    findings: list[SecretFinding] = []
    base = root if root.is_dir() else root.parent
    for path in _iter_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="replace")
        findings.extend(scan_text(text, str(path.relative_to(base))))
    return findings
