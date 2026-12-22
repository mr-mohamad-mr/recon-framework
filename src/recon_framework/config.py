"""Configuration loading (``config.yaml``).

Two layouts are accepted:

* the v2 layout::

      profile: passive
      timeout: 600
      modules:
        crtsh: {enabled: true}
      options:
        masscan_rate: 1000

* the v1 layout (``tools: {dns_enum: {enabled: false}}``), whose module names are
  mapped onto their v2 replacements so existing configs keep working.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

__all__ = ["LEGACY_MODULE_MAP", "Config", "ConfigError", "load_config"]

LEGACY_MODULE_MAP: dict[str, tuple[str, ...]] = {
    "dns_enum": ("subfinder", "amass_passive", "dns_records", "crtsh", "dns_resolve"),
    "port_scan": ("nmap_services", "full_port_scan", "masscan"),
    "live_hosts": ("live_hosts",),
    "protocol_enum": ("protocol_enum",),
    "web_recon": ("web_fingerprint", "http_enum"),
    "osint_enum": ("theharvester", "shodan_host", "whois"),
    "code_recon": ("gitleaks", "trufflehog"),
    "fingerprint": ("os_fingerprint",),
    "leak_scanner": ("leak_scanner",),
    "traffic_sniffer": (),  # removed in 2.0.0: it never captured anything
}


class ConfigError(ValueError):
    """Raised for a config file that cannot be used."""


@dataclass
class Config:
    profile: str | None = None
    timeout: float | None = None
    disabled: set[str] = field(default_factory=set)
    options: dict[str, Any] = field(default_factory=dict)

    def is_enabled(self, module: str) -> bool:
        return module not in self.disabled


def _enabled(name: str, value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        flag = value.get("enabled", True)
        if not isinstance(flag, bool):
            raise ConfigError(f"'enabled' for {name!r} must be true or false, got {flag!r}")
        return flag
    raise ConfigError(f"entry for {name!r} must be a mapping like {{enabled: true}}, got {value!r}")


def load_config(path: Path | None, known_modules: set[str]) -> Config:
    """Load ``path`` (missing file -> defaults). Unknown module names are an error."""
    config = Config()
    if path is None or not path.exists():
        return config
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: top level must be a mapping")

    if "profile" in data:
        config.profile = str(data["profile"])
    if "timeout" in data:
        try:
            config.timeout = float(data["timeout"])
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{path}: timeout must be a number of seconds") from exc
        if config.timeout <= 0:
            raise ConfigError(f"{path}: timeout must be positive")
    options = data.get("options") or {}
    if not isinstance(options, dict):
        raise ConfigError(f"{path}: options must be a mapping")
    config.options = dict(options)

    for name, value in (data.get("modules") or {}).items():
        if name not in known_modules:
            raise ConfigError(f"{path}: unknown module {name!r}")
        if not _enabled(name, value):
            config.disabled.add(name)

    for name, value in (data.get("tools") or {}).items():
        if name not in LEGACY_MODULE_MAP:
            raise ConfigError(f"{path}: unknown legacy tool {name!r}")
        targets = LEGACY_MODULE_MAP[name]
        if not targets:
            warnings.warn(f"{name!r} was removed in 2.0.0 and is ignored", stacklevel=2)
        if not _enabled(name, value):
            config.disabled.update(targets)
    return config
