from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from recon_framework.modules import Level
from recon_framework.modules.tools import SubfinderModule, WhoisModule
from recon_framework.report import render_html, render_markdown, write_reports
from recon_framework.runner import run
from recon_framework.targets import parse_target

PAYLOAD = '<script>alert("xss")</script><img src=x onerror=alert(1)>'


def test_raw_tool_output_is_escaped_in_html(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    """Regression: the 1.x report rendered raw tool output with autoescape off (stored XSS)."""
    fake_bin("whois", f"Registrant: {PAYLOAD}\n")
    report = run(parse_target("example.com"), Level.PASSIVE, tmp_path / "out", modules=[WhoisModule()])
    html = render_html(report)
    assert PAYLOAD not in html
    assert "&lt;script&gt;alert(" in html
    assert "<img src=x" not in html


def test_html_has_restrictive_csp_and_summary(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    fake_bin("subfinder", "www.example.com\napi.example.com\n")
    report = run(parse_target("example.com"), Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule()])
    html = render_html(report)
    assert "Content-Security-Policy" in html
    assert "default-src 'none'" in html
    assert "api.example.com\nwww.example.com" in html
    assert "subfinder/subfinder.txt" in html


def test_markdown_report(tmp_path: Path, fake_bin: Callable[..., Path]) -> None:
    fake_bin("subfinder", "www.example.com\n")
    report = run(parse_target("example.com"), Level.PASSIVE, tmp_path / "out", modules=[SubfinderModule()])
    report.results[0].detail = "a|b"
    md = render_markdown(report)
    assert md.startswith("# Recon report: example.com")
    assert "| subfinder | passive | ok | a\\|b |" in md
    assert "- www.example.com" in md


def test_markdown_lists_ports_secrets_and_excluded(tmp_path: Path) -> None:
    report = run(parse_target("example.com"), Level.PASSIVE, tmp_path / "out", modules=[])
    report.findings = {
        "open_ports": [{"host": "192.0.2.1", "port": 22, "proto": "tcp", "service": "ssh", "version": ""}],
        "secrets": [{"tool": "leak_scanner", "rule": "github-token", "file": "a.py", "line": 3}],
    }
    report.excluded = {"masscan": "needs the intrusive profile"}
    md = render_markdown(report)
    assert "- 192.0.2.1 22/tcp ssh" in md
    assert "- [leak_scanner] github-token in `a.py`:3" in md
    assert "- `masscan`: needs the intrusive profile" in md
    html = render_html(report)
    assert "github-token" in html
    assert "192.0.2.1" in html


def test_write_reports(tmp_path: Path) -> None:
    report = run(parse_target("example.com"), Level.PASSIVE, tmp_path / "out", modules=[])
    html, md = write_reports(report)
    assert html.name == "report.html"
    assert md.read_text().startswith("# Recon report")
