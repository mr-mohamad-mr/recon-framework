from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from recon_framework.modules import Level, Module, ModuleResult, RunContext, default_modules
from recon_framework.modules.tools import (
    DnsRecordsModule,
    LiveHostsModule,
    MasscanModule,
    NmapServicesModule,
    SubfinderModule,
    WebFingerprintModule,
)
from recon_framework.runner import AuthorizationRequiredError, plan_modules, run
from recon_framework.targets import parse_target

EXAMPLE = parse_target("example.com")
NET = parse_target("192.0.2.0/29")


def names(mods: list[Module]) -> list[str]:
    return [m.name for m in mods]


def test_registry_names_are_unique_and_described() -> None:
    mods = default_modules()
    assert len({m.name for m in mods}) == len(mods)
    assert all(m.description for m in mods)


def test_passive_profile_never_selects_active_modules() -> None:
    selection = plan_modules(EXAMPLE, Level.PASSIVE, code_path=Path())
    assert selection.selected
    assert all(m.level is Level.PASSIVE for m in selection.selected)
    assert selection.excluded["nmap_services"] == "needs the active profile"
    assert selection.excluded["masscan"] == "needs the intrusive profile"


def test_selection_respects_target_kind() -> None:
    domain = plan_modules(EXAMPLE, Level.INTRUSIVE)
    network = plan_modules(NET, Level.INTRUSIVE)
    # regression: 1.x ran masscan against domain names and fping against "<domain>/24"
    assert "masscan" not in names(domain.selected)
    assert "live_hosts" not in names(domain.selected)
    assert {"masscan", "live_hosts", "nmap_services"} <= set(names(network.selected))
    assert "crtsh" not in names(network.selected)


def test_code_modules_need_code_path() -> None:
    selection = plan_modules(EXAMPLE, Level.PASSIVE)
    assert selection.excluded["leak_scanner"] == "needs --code-path"


def test_only_skip_and_config() -> None:
    selection = plan_modules(
        EXAMPLE, Level.PASSIVE, only={"crtsh", "whois", "subfinder"}, skip={"whois"}, enabled=lambda n: n != "subfinder"
    )
    assert names(selection.selected) == ["crtsh"]
    assert selection.excluded["whois"] == "in --skip"
    assert selection.excluded["subfinder"] == "disabled in config"
    assert selection.excluded["dns_resolve"] == "not in --only"


def test_unknown_module_name_is_an_error() -> None:
    with pytest.raises(ValueError, match="unknown module 'nope'"):
        plan_modules(EXAMPLE, Level.PASSIVE, only={"nope"})


@pytest.mark.parametrize("profile", [Level.ACTIVE, Level.INTRUSIVE])
def test_active_profiles_require_authorization(tmp_path: Path, profile: Level) -> None:
    with pytest.raises(AuthorizationRequiredError, match="--authorized"):
        run(EXAMPLE, profile, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_tool_success_parses_findings_and_passes_target_as_one_argument(
    tmp_path: Path, fake_bin: Callable[..., Path], fixture_text: Callable[[str], str], calls: Callable[[], list]
) -> None:
    fake_bin("subfinder", fixture_text("subfinder.txt"))
    report = run(EXAMPLE, Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule()])
    result = report.results[0]
    assert result.status == "ok"
    assert result.findings["subdomains"][0] == "api.example.com"
    assert calls() == [["subfinder", "-d", "example.com", "-silent"]]
    assert report.findings["subdomains"] == sorted(report.findings["subdomains"])


def test_missing_tool_is_skipped_not_reported_as_completed(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    """Regression: 1.x printed "[✔] Completed" for every module even when no tool was installed."""
    report = run(EXAMPLE, Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule(), DnsRecordsModule()])
    assert [r.status for r in report.results] == ["skipped", "skipped"]
    assert report.results[1].detail == "dig not installed"  # one message, not seven
    assert not (tmp_path / "out" / "subfinder").exists()


def test_tool_failure_is_reported(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    fake_bin("subfinder", "", exit_code=1, stderr="rate limited\n")
    result = run(EXAMPLE, Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule()]).results[0]
    assert result.status == "failed"
    assert result.detail == "subfinder exited with code 1"
    stderr = tmp_path / "out" / "subfinder" / "subfinder.txt.stderr"
    assert stderr.read_text() == "rate limited\n"


def test_tool_timeout(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    fake_bin("subfinder", "", sleep=5)
    result = run(EXAMPLE, Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule()], timeout=0.5).results[0]
    assert result.status == "timeout"
    assert "timed out" in result.detail


def test_partial_when_one_step_fails(
    tmp_path: Path, fake_bin: Callable[..., Path], fixture_text: Callable[[str], str]
) -> None:
    fake_bin("whatweb", "", exit_code=2)
    fake_bin("nmap", fixture_text("nmap_normal.txt"))
    report = run(EXAMPLE, Level.ACTIVE, tmp_path / "out", authorized=True, modules=[WebFingerprintModule()])
    result = report.results[0]
    assert result.status == "partial"
    assert len(result.findings["open_ports"]) == 5


def test_tools_that_write_their_own_file(
    tmp_path: Path, fake_bin: Callable[..., Path], fixture_text: Callable[[str], str], calls: Callable[[], list]
) -> None:
    fake_bin("nmap", fixture_text("nmap_sn.gnmap"))
    fake_bin("masscan", fixture_text("masscan.gnmap"))
    report = run(
        NET,
        Level.INTRUSIVE,
        tmp_path / "out",
        authorized=True,
        modules=[LiveHostsModule(), MasscanModule()],
        options={"masscan_rate": 50},
    )
    assert [r.status for r in report.results] == ["ok", "ok"]
    assert report.findings["live_hosts"] == ["192.0.2.1", "192.0.2.5"]
    assert len(report.findings["open_ports"]) == 3
    masscan_call = calls()[1]
    assert masscan_call[:2] == ["masscan", "192.0.2.0/29"]
    assert masscan_call[masscan_call.index("--rate") + 1] == "50"


def test_each_module_writes_only_into_its_own_folder(
    tmp_path: Path, fake_bin: Callable[..., Path], fixture_text: Callable[[str], str]
) -> None:
    """Regression: 1.x ran `cat $OUTDIR/*.txt > $OUTDIR/<module>.txt`, so every module's
    "result" swallowed the raw output of all modules before it (and earlier aggregates)."""
    fake_bin("subfinder", "a.example.com\n")
    fake_bin("nmap", fixture_text("nmap_normal.txt"))
    out = tmp_path / "out"
    run(EXAMPLE, Level.ACTIVE, out, authorized=True, modules=[SubfinderModule(), NmapServicesModule()])
    assert sorted(p.name for p in out.iterdir()) == ["nmap_services", "subfinder", "summary.json"]
    assert (out / "subfinder" / "subfinder.txt").read_text() == "a.example.com\n"
    assert "a.example.com" not in (out / "nmap_services" / "nmap_services.txt").read_text()


def test_summary_json(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    fake_bin("subfinder", "www.example.com\n")
    run(EXAMPLE, Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule()])
    data = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert data["target"] == "example.com"
    assert data["profile"] == "passive"
    assert data["summary"]["subdomains"] == 1
    assert data["summary"]["module_status"] == {"ok": 1}
    assert data["modules"][0]["commands"][0][1:] == ["-d", "example.com", "-silent"]


def test_dry_run_writes_nothing(tmp_path: Path, fake_bin: Callable[..., Path], calls: Callable[[], list]) -> None:
    report = run(EXAMPLE, Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule()], dry_run=True)
    assert report.results[0].status == "planned"
    assert report.results[0].commands == [["subfinder", "-d", "example.com", "-silent"]]
    assert not (tmp_path / "out").exists()
    assert calls() == []


class Boom(Module):
    name = "boom"
    description = "always crashes"

    def run(self, ctx: RunContext) -> ModuleResult:
        raise RuntimeError("kaput")


def test_crashing_module_does_not_stop_the_run(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    fake_bin("subfinder", "x.example.com\n")
    seen: list[str] = []
    report = run(
        EXAMPLE,
        Level.PASSIVE,
        tmp_path / "out",
        modules=[Boom(), SubfinderModule()],
        on_result=lambda r: seen.append(r.name),
    )
    assert [r.status for r in report.results] == ["failed", "ok"]
    assert "RuntimeError: kaput" in report.results[0].detail
    assert seen == ["boom", "subfinder"]
