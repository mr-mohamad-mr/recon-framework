from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from recon_framework import __version__
from recon_framework.cli import EXIT_ALL_FAILED, EXIT_OK, EXIT_UNAUTHORIZED, EXIT_USAGE, main

REPO = Path(__file__).resolve().parents[1]


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"recon {__version__}"


def test_list_modules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--list-modules"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "crtsh" in out
    assert "intrusive" in out


def test_target_required(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == EXIT_USAGE
    assert "a target is required" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["../../etc", "localhost", "a;b.com"])
def test_invalid_target(bad: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([bad]) == EXIT_USAGE
    assert "recon: error:" in capsys.readouterr().err
    assert not Path("output").exists()


def test_active_without_authorization_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["example.com", "--profile", "active"]) == EXIT_UNAUTHORIZED
    assert "--authorized" in capsys.readouterr().err


def test_profile_from_config_also_needs_authorization(tmp_path: Path) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("profile: intrusive\n")
    assert main(["example.com", "-c", str(cfg)]) == EXIT_UNAUTHORIZED


def test_bad_config_profile(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / "c.yaml"
    cfg.write_text("profile: yolo\n")
    assert main(["example.com", "-c", str(cfg)]) == EXIT_USAGE
    assert "unknown profile 'yolo'" in capsys.readouterr().err


def test_unknown_only_module(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["example.com", "--only", "nope"]) == EXIT_USAGE
    assert "unknown module" in capsys.readouterr().err


def test_dry_run_prints_commands_and_writes_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["192.0.2.0/30", "--profile", "intrusive", "--authorized", "--dry-run"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "$ masscan 192.0.2.0/30 -p1-65535 --rate 1000" in out
    assert "crtsh            not run: not applicable to a network target" in out
    assert not Path("output").exists()


def test_end_to_end_with_fake_tools(fake_bin: Callable[..., Path], capsys: pytest.CaptureFixture[str]) -> None:
    fake_bin("subfinder", "www.example.com\napi.example.com\n")
    assert main(["example.com", "--only", "subfinder,whois"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "subdomains=2" in out
    base = Path("output/example.com")
    summary = json.loads((base / "summary.json").read_text())
    assert summary["summary"]["module_status"] == {"ok": 1, "skipped": 1}
    assert (base / "report.html").exists()
    assert (base / "report.md").exists()


def test_legacy_config_disables_modules(fake_bin: Callable[..., Path], tmp_path: Path) -> None:
    fake_bin("subfinder", "www.example.com\n")
    cfg = tmp_path / "old.yaml"
    cfg.write_text("tools:\n  dns_enum: {enabled: false}\n")
    assert main(["example.com", "-c", str(cfg), "--only", "subfinder", "--no-report", "-q"]) == EXIT_OK
    summary = json.loads(Path("output/example.com/summary.json").read_text())
    assert summary["modules"] == []
    assert summary["excluded"]["subfinder"] == "disabled in config"
    assert not Path("output/example.com/report.html").exists()


def test_all_modules_failing_returns_nonzero(fake_bin: Callable[..., Path]) -> None:
    fake_bin("subfinder", "", exit_code=1)
    assert main(["example.com", "--only", "subfinder", "-q"]) == EXIT_ALL_FAILED


def test_code_path_runs_secret_scan(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    code = tmp_path / "code"
    code.mkdir()
    (code / "x.py").write_text("t = '" + "ghp_" + "k" * 36 + "'\n")
    assert main(["example.com", "--only", "leak_scanner", "--code-path", str(code), "-q"]) == EXIT_OK
    summary = json.loads(Path("output/example.com/summary.json").read_text())
    assert summary["summary"]["secrets"] == 1


def _env_without_installed_cli() -> dict[str, str]:
    env = dict(os.environ)
    env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + "/usr/bin:/bin"
    return env


def test_python_dash_m(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "recon_framework", "--version"], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"recon {__version__}"


def test_core_sh_wrapper_usage_and_passthrough() -> None:
    script = REPO / "core.sh"
    assert os.access(script, os.X_OK), "core.sh must be executable (1.x shipped it as 0644)"
    no_args = subprocess.run([str(script)], capture_output=True, text=True, check=False)
    assert no_args.returncode == 2
    assert "Usage" in no_args.stderr
    version = subprocess.run(
        [str(script), "--version"], capture_output=True, text=True, check=False, env=_env_without_installed_cli()
    )
    assert version.returncode == 0, version.stderr
    assert version.stdout.strip() == f"recon {__version__}"
