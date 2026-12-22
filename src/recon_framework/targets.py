"""Target parsing and validation.

Every value that reaches an external tool or the filesystem goes through
:func:`parse_target` first. A target is a DNS domain, a single IP address or a
CIDR network; anything else (paths, URLs, shell metacharacters, option-like
strings starting with ``-``) is rejected before a single command is built.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import Enum

__all__ = ["InvalidTargetError", "Target", "TargetKind", "parse_target"]

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_MAX_DOMAIN_LEN = 253


class InvalidTargetError(ValueError):
    """Raised when a target string is not a domain, IP address or CIDR network."""


class TargetKind(str, Enum):
    """The shape of a validated target."""

    DOMAIN = "domain"
    IP = "ip"
    NETWORK = "network"


@dataclass(frozen=True)
class Target:
    """A validated recon target.

    ``value`` is the canonical form (lower-case, IDNA-encoded domain or
    normalised address) and is the only form ever passed to tools.
    """

    value: str
    kind: TargetKind

    @property
    def safe_name(self) -> str:
        """A filesystem-safe name for output folders (``/`` in CIDRs becomes ``_``)."""
        return self.value.replace("/", "_").replace(":", "-")

    def in_scope(self, hostname: str) -> bool:
        """Return True when ``hostname`` is this domain or one of its subdomains."""
        if self.kind is not TargetKind.DOMAIN:
            return False
        host = hostname.strip().lower().rstrip(".")
        if host.startswith("*."):
            host = host[2:]
        return host == self.value or host.endswith("." + self.value)

    def __str__(self) -> str:
        return self.value


def _parse_domain(raw: str) -> str:
    candidate = raw.lower().rstrip(".")
    try:
        encoded = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTargetError(f"not a valid domain name: {raw!r}") from exc
    if len(encoded) > _MAX_DOMAIN_LEN:
        raise InvalidTargetError(f"domain longer than {_MAX_DOMAIN_LEN} characters: {raw!r}")
    labels = encoded.split(".")
    if len(labels) < 2:
        raise InvalidTargetError(f"domain needs at least two labels (e.g. example.com): {raw!r}")
    for label in labels:
        if not _LABEL_RE.match(label):
            raise InvalidTargetError(f"invalid domain label {label!r} in {raw!r}")
    if labels[-1].isdigit():
        raise InvalidTargetError(f"top-level label cannot be numeric: {raw!r}")
    return encoded


def parse_target(raw: str) -> Target:
    """Validate ``raw`` and return a :class:`Target`.

    >>> parse_target("Example.COM.").value
    'example.com'
    >>> parse_target("10.0.0.0/24").kind.value
    'network'
    """
    if not isinstance(raw, str):
        raise InvalidTargetError("target must be a string")
    value = raw.strip()
    if not value:
        raise InvalidTargetError("target is empty")
    if value.startswith("-"):
        # Would be read as an option by nmap, whois, subfinder, ...
        raise InvalidTargetError(f"target cannot start with '-': {raw!r}")
    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise InvalidTargetError(f"not a valid CIDR network: {raw!r}") from exc
        return Target(str(net), TargetKind.NETWORK)
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return Target(_parse_domain(value), TargetKind.DOMAIN)
    return Target(str(addr), TargetKind.IP)
