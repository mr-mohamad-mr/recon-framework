from __future__ import annotations

import io
import json
import urllib.error
from collections.abc import Callable
from pathlib import Path

import pytest

from recon_framework.modules.base import RunContext, Status
from recon_framework.modules.builtin import CrtShModule, DnsResolveModule, LeakScannerModule, _http_get
from recon_framework.targets import parse_target


def ctx(tmp_path: Path, target: str = "example.com", **kw: object) -> RunContext:
    return RunContext(target=parse_target(target), outdir=tmp_path / "out", **kw)  # type: ignore[arg-type]


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("https://crt.sh/", code, "err", {}, io.BytesIO())  # type: ignore[arg-type]


def test_crtsh_url_is_encoded() -> None:
    assert CrtShModule().url_for("example.com") == "https://crt.sh/?q=%25.example.com&output=json"


def test_crtsh_success(tmp_path: Path, fixture_text: Callable[[str], str]) -> None:
    seen: list[str] = []

    def fetch(url: str, timeout: float) -> str:
        seen.append(url)
        return fixture_text("crtsh.json")

    result = CrtShModule(fetch=fetch).run(ctx(tmp_path))
    assert result.status == Status.OK
    assert result.findings["subdomains"] == ["example.com", "shop.example.com", "www.example.com"]
    assert Path(result.artifacts[0]).name == "crtsh.json"
    assert seen == ["https://crt.sh/?q=%25.example.com&output=json"]


def test_crtsh_retries_server_errors(tmp_path: Path) -> None:
    answers: list[object] = [http_error(502), urllib.error.URLError("reset"), "[]"]

    def fetch(url: str, timeout: float) -> str:
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return str(answer)

    result = CrtShModule(fetch=fetch, backoff_s=0).run(ctx(tmp_path))
    assert result.status == Status.OK
    assert answers == []


def test_crtsh_does_not_retry_client_errors(tmp_path: Path) -> None:
    calls = 0

    def fetch(url: str, timeout: float) -> str:
        nonlocal calls
        calls += 1
        raise http_error(404)

    result = CrtShModule(fetch=fetch, backoff_s=0).run(ctx(tmp_path))
    assert result.status == Status.FAILED
    assert "404" in result.detail
    assert calls == 1


def test_crtsh_gives_up_after_attempts(tmp_path: Path) -> None:
    def fetch(url: str, timeout: float) -> str:
        raise http_error(503)

    result = CrtShModule(fetch=fetch, backoff_s=0).run(ctx(tmp_path))
    assert result.status == Status.FAILED


def test_crtsh_dry_run_touches_nothing(tmp_path: Path) -> None:
    def fetch(url: str, timeout: float) -> str:
        raise AssertionError("must not fetch")

    result = CrtShModule(fetch=fetch).run(ctx(tmp_path, dry_run=True))
    assert result.status == Status.PLANNED
    assert not (tmp_path / "out").exists()


def test_http_get_refuses_non_https() -> None:
    with pytest.raises(ValueError, match="non-https"):
        _http_get("file:///etc/passwd", 1)


def test_dns_resolve(tmp_path: Path) -> None:
    result = DnsResolveModule(resolver=lambda host: ["192.0.2.1", "2001:db8::1"]).run(ctx(tmp_path))
    assert result.status == Status.OK
    assert result.findings == {"addresses": ["192.0.2.1", "2001:db8::1"]}
    assert json.loads(Path(result.artifacts[0]).read_text()) == ["192.0.2.1", "2001:db8::1"]


def test_dns_resolve_failure(tmp_path: Path) -> None:
    def boom(host: str) -> list[str]:
        raise OSError("NXDOMAIN")

    result = DnsResolveModule(resolver=boom).run(ctx(tmp_path))
    assert result.status == Status.FAILED
    assert "NXDOMAIN" in result.detail


def test_dns_resolve_default_resolver_handles_localhost() -> None:
    addresses = DnsResolveModule._resolve("localhost")
    assert addresses
    assert addresses == sorted(set(addresses))


def test_dns_resolve_only_for_domains() -> None:
    assert not DnsResolveModule().applies_to(parse_target("192.0.2.1"))


def test_leak_scanner_module(tmp_path: Path) -> None:
    code = tmp_path / "code"
    code.mkdir()
    (code / "a.py").write_text("x = '" + "AKIA" + "Z" * 16 + "'\n")
    result = LeakScannerModule().run(ctx(tmp_path, code_path=code))
    assert result.status == Status.OK
    assert result.findings["secrets"][0]["rule"] == "aws-access-key-id"
    saved = Path(result.artifacts[0]).read_text()
    assert "Z" * 16 not in saved  # the stored artifact is redacted too


def test_leak_scanner_missing_path(tmp_path: Path) -> None:
    result = LeakScannerModule().run(ctx(tmp_path, code_path=tmp_path / "missing"))
    assert result.status == Status.FAILED
