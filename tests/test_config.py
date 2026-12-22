from __future__ import annotations

from pathlib import Path

import pytest

from recon_framework.config import LEGACY_MODULE_MAP, ConfigError, load_config
from recon_framework.modules import default_modules

KNOWN = {m.name for m in default_modules()}
REPO_CONFIG = Path(__file__).resolve().parents[1] / "config.yaml"


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_file_gives_defaults(tmp_path: Path) -> None:
    config = load_config(tmp_path / "nope.yaml", KNOWN)
    assert config.profile is None
    assert config.timeout is None
    assert config.disabled == set()
    assert load_config(None, KNOWN).options == {}


def test_shipped_config_is_valid_and_lists_every_module() -> None:
    import yaml

    config = load_config(REPO_CONFIG, KNOWN)
    assert config.profile == "passive"
    assert config.disabled == set()
    assert set(yaml.safe_load(REPO_CONFIG.read_text())["modules"]) == KNOWN


def test_v2_layout(tmp_path: Path) -> None:
    path = write(
        tmp_path,
        "profile: active\ntimeout: 30\nmodules:\n  crtsh: {enabled: false}\n  whois: false\n  subfinder:\n"
        "options:\n  masscan_rate: 50\n",
    )
    config = load_config(path, KNOWN)
    assert config.profile == "active"
    assert config.timeout == 30.0
    assert config.disabled == {"crtsh", "whois"}
    assert config.is_enabled("subfinder")
    assert config.options == {"masscan_rate": 50}


def test_legacy_v1_layout_is_honoured(tmp_path: Path) -> None:
    """Regression: 1.x shipped config.yaml but core.sh never read it, so `enabled: false` did nothing."""
    path = write(tmp_path, "tools:\n  dns_enum: {enabled: false}\n  port_scan: {enabled: true}\n")
    config = load_config(path, KNOWN)
    assert config.disabled == set(LEGACY_MODULE_MAP["dns_enum"])
    assert config.is_enabled("nmap_services")


def test_legacy_names_map_to_real_modules() -> None:
    for targets in LEGACY_MODULE_MAP.values():
        assert set(targets) <= KNOWN


def test_removed_legacy_module_warns(tmp_path: Path) -> None:
    path = write(tmp_path, "tools:\n  traffic_sniffer: {enabled: true}\n")
    with pytest.warns(UserWarning, match="removed"):
        load_config(path, KNOWN)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("modules:\n  nope: {enabled: true}\n", "unknown module"),
        ("tools:\n  nope: {enabled: true}\n", "unknown legacy tool"),
        ("modules:\n  crtsh: {enabled: 'no'}\n", "must be true or false"),
        ("modules:\n  crtsh: [1]\n", "must be a mapping"),
        ("timeout: soon\n", "timeout must be a number"),
        ("timeout: 0\n", "timeout must be positive"),
        ("options: [1, 2]\n", "options must be a mapping"),
        ("- just\n- a list\n", "top level must be a mapping"),
        ("modules: {crtsh: [\n", "invalid YAML"),
    ],
)
def test_invalid_config(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_config(write(tmp_path, text), KNOWN)


def test_empty_file_is_fine(tmp_path: Path) -> None:
    assert load_config(write(tmp_path, ""), KNOWN).disabled == set()
