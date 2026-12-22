"""Pure-Python passive modules: they work with no external tools installed."""

from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

from recon_framework import __version__
from recon_framework.modules.base import Level, Module, ModuleResult, RunContext, Status
from recon_framework.parsers import parse_crtsh_json
from recon_framework.secrets import scan_path
from recon_framework.targets import TargetKind

__all__ = ["CrtShModule", "DnsResolveModule", "LeakScannerModule"]

USER_AGENT = f"recon-framework/{__version__} (+https://github.com/mr-mohamad-mr/recon-framework)"


def _http_get(url: str, timeout: float) -> str:
    if not url.startswith("https://"):
        raise ValueError(f"refusing non-https URL: {url}")
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    request = urllib.request.Request(url, headers=headers)  # noqa: S310 - https enforced above
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - fixed https URL
        body: bytes = response.read()
    return body.decode("utf-8", errors="replace")


class DnsResolveModule(Module):
    name = "dns_resolve"
    description = "Resolve A/AAAA addresses through the system resolver (no packets to the target's hosts)."
    level = Level.PASSIVE
    target_kinds = frozenset({TargetKind.DOMAIN})

    resolver: Callable[[str], list[str]]

    def __init__(self, resolver: Callable[[str], list[str]] | None = None) -> None:
        self.resolver = resolver or self._resolve

    @staticmethod
    def _resolve(host: str) -> list[str]:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        return sorted({str(info[4][0]) for info in infos})

    def run(self, ctx: RunContext) -> ModuleResult:
        started = time.monotonic()
        if ctx.dry_run:
            return self.result(Status.PLANNED, detail=f"getaddrinfo({ctx.target.value})")
        out = ctx.module_dir(self.name) / "addresses.json"
        try:
            addresses = self.resolver(ctx.target.value)
        except OSError as exc:
            return self.result(Status.FAILED, detail=f"resolution failed: {exc}", duration_s=time.monotonic() - started)
        out.write_text(json.dumps(addresses, indent=2) + "\n", encoding="utf-8")
        return self.result(
            Status.OK,
            artifacts=[str(out)],
            findings={"addresses": addresses},
            duration_s=time.monotonic() - started,
        )


class CrtShModule(Module):
    name = "crtsh"
    description = "Subdomains from Certificate Transparency logs via crt.sh (third-party data only)."
    level = Level.PASSIVE
    target_kinds = frozenset({TargetKind.DOMAIN})
    base_url = "https://crt.sh/"

    fetch: Callable[[str, float], str]
    attempts = 3
    backoff_s = 2.0

    def __init__(self, fetch: Callable[[str, float], str] | None = None, *, backoff_s: float | None = None) -> None:
        self.fetch = fetch or _http_get
        if backoff_s is not None:
            self.backoff_s = backoff_s

    def _fetch_with_retry(self, url: str, timeout: float) -> str:
        """crt.sh often answers 502/503 under load; retry server errors with backoff."""
        for attempt in range(1, self.attempts + 1):
            try:
                return self.fetch(url, timeout)
            except urllib.error.HTTPError as exc:
                if exc.code < 500 or attempt == self.attempts:
                    raise
            except (urllib.error.URLError, TimeoutError):
                if attempt == self.attempts:
                    raise
            time.sleep(self.backoff_s * attempt)
        raise AssertionError("unreachable")  # pragma: no cover

    def url_for(self, domain: str) -> str:
        return self.base_url + "?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})

    def run(self, ctx: RunContext) -> ModuleResult:
        started = time.monotonic()
        url = self.url_for(ctx.target.value)
        if ctx.dry_run:
            return self.result(Status.PLANNED, detail=f"GET {url}")
        out = ctx.module_dir(self.name) / "crtsh.json"
        try:
            body = self._fetch_with_retry(url, min(ctx.timeout, 120.0))
        except (OSError, ValueError) as exc:
            elapsed = time.monotonic() - started
            return self.result(Status.FAILED, detail=f"crt.sh request failed: {exc}", duration_s=elapsed)
        out.write_text(body, encoding="utf-8")
        subdomains = parse_crtsh_json(body, ctx.target)
        return self.result(
            Status.OK,
            detail=f"GET {url}",
            artifacts=[str(out)],
            findings={"subdomains": subdomains},
            duration_s=time.monotonic() - started,
        )


class LeakScannerModule(Module):
    name = "leak_scanner"
    description = "Regex secret scan of a local code path you own (--code-path); matches are redacted."
    level = Level.PASSIVE
    needs_code_path = True

    def run(self, ctx: RunContext) -> ModuleResult:
        started = time.monotonic()
        assert ctx.code_path is not None  # guaranteed by the runner
        if ctx.dry_run:
            return self.result(Status.PLANNED, detail=f"scan {ctx.code_path}")
        if not ctx.code_path.exists():
            return self.result(Status.FAILED, detail=f"code path not found: {ctx.code_path}")
        findings = [f.to_dict() for f in scan_path(ctx.code_path)]
        out = ctx.module_dir(self.name) / "secrets.json"
        out.write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
        return self.result(
            Status.OK,
            artifacts=[str(out)],
            findings={"secrets": findings},
            duration_s=time.monotonic() - started,
        )
