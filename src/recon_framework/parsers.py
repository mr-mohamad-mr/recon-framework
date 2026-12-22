"""Parsers that turn raw tool output into structured findings.

All parsers are pure functions over text so they can be tested with fixtures.
"""

from __future__ import annotations

import json
import re
from typing import Any

from recon_framework.targets import Target

__all__ = [
    "parse_crtsh_json",
    "parse_dig",
    "parse_gitleaks_json",
    "parse_hostnames",
    "parse_masscan_grepable",
    "parse_nmap_hosts_up",
    "parse_nmap_normal",
    "parse_trufflehog_jsonl",
]

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOST_RE = re.compile(rf"(?<![A-Za-z0-9_.-])(?:\*\.)?(?:{_LABEL}\.)+[A-Za-z]{{2,63}}\.?")
_NMAP_PORT_RE = re.compile(r"^(\d{1,5})/(tcp|udp|sctp)\s+open\s+(\S+)(?:\s+(.*?))?\s*$")
_MASSCAN_RE = re.compile(r"Host:\s+(\S+).*?Ports:\s+(\d+)/open/(tcp|udp)")
_NMAP_UP_RE = re.compile(r"^Host:\s+(\S+)\s+\(([^)]*)\)\s+Status:\s+Up", re.MULTILINE)


def parse_hostnames(text: str, target: Target) -> list[str]:
    """Extract in-scope hostnames from free text (subfinder, amass, theHarvester...).

    Wildcards are stripped, names are lower-cased and de-duplicated, and anything
    that is not the target or one of its subdomains is dropped. Sorted output.
    """
    found: set[str] = set()
    for match in _HOST_RE.finditer(text):
        host = match.group(0).lower().rstrip(".")
        if host.startswith("*."):
            host = host[2:]
        if target.in_scope(host):
            found.add(host)
    return sorted(found)


def parse_crtsh_json(text: str, target: Target) -> list[str]:
    """Parse crt.sh ``output=json`` (``name_value`` may hold several names per line)."""
    try:
        rows = json.loads(text) if text.strip() else []
    except json.JSONDecodeError:
        return []
    names: list[str] = []
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict):
                names.extend(str(row.get("name_value", "")).splitlines())
                names.append(str(row.get("common_name", "")))
    return parse_hostnames("\n".join(names), target)


def parse_nmap_normal(text: str) -> list[dict[str, Any]]:
    """Open ports from nmap normal output (``-oN``), any protocol, sorted by port."""
    ports: dict[tuple[int, str], dict[str, Any]] = {}
    for line in text.splitlines():
        m = _NMAP_PORT_RE.match(line.strip())
        if not m:
            continue
        port, proto, service, version = int(m.group(1)), m.group(2), m.group(3), (m.group(4) or "").strip()
        ports[(port, proto)] = {"port": port, "proto": proto, "service": service, "version": version}
    return [ports[k] for k in sorted(ports)]


def parse_masscan_grepable(text: str) -> list[dict[str, Any]]:
    """Open ports from masscan ``-oG`` output."""
    seen: dict[tuple[str, int, str], dict[str, Any]] = {}
    for m in _MASSCAN_RE.finditer(text):
        host, port, proto = m.group(1), int(m.group(2)), m.group(3)
        seen[(host, port, proto)] = {"host": host, "port": port, "proto": proto, "service": ""}
    return [seen[k] for k in sorted(seen, key=lambda k: (k[0], k[1], k[2]))]


def parse_nmap_hosts_up(text: str) -> list[str]:
    """Live hosts from ``nmap -sn -oG`` output."""
    return sorted({m.group(1) for m in _NMAP_UP_RE.finditer(text)})


def parse_dig(text: str) -> list[dict[str, str]]:
    """Records from ``dig +noall +answer`` output."""
    records: list[dict[str, str]] = []
    for line in text.splitlines():
        parts = line.split(None, 4)
        if len(parts) == 5 and parts[2].upper() == "IN" and not line.lstrip().startswith(";"):
            record = {"name": parts[0].rstrip("."), "type": parts[3].upper(), "value": parts[4].strip()}
            if record not in records:
                records.append(record)
    return records


def parse_gitleaks_json(text: str) -> list[dict[str, Any]]:
    """Findings from a gitleaks JSON report (run with ``--redact``)."""
    try:
        data = json.loads(text) if text.strip() else []
    except json.JSONDecodeError:
        return []
    if not isinstance(data, list):
        return []
    return [
        {
            "tool": "gitleaks",
            "rule": str(item.get("RuleID", "")),
            "file": str(item.get("File", "")),
            "line": int(item.get("StartLine", 0) or 0),
        }
        for item in data
        if isinstance(item, dict)
    ]


def parse_trufflehog_jsonl(text: str) -> list[dict[str, Any]]:
    """Findings from ``trufflehog --json`` (one JSON object per line). Raw secrets are not copied."""
    out: list[dict[str, Any]] = []
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict) or "DetectorName" not in item:
            continue
        meta = item.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        out.append(
            {
                "tool": "trufflehog",
                "rule": str(item.get("DetectorName", "")),
                "file": str(meta.get("file", "")),
                "line": int(meta.get("line", 0) or 0),
                "verified": bool(item.get("Verified", False)),
            }
        )
    return out
