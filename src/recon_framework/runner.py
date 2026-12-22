"""Select modules for a target and profile, run them, and aggregate the results."""

from __future__ import annotations

import json
import shutil
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from recon_framework import __version__
from recon_framework.modules import Level, Module, ModuleResult, RunContext, default_modules
from recon_framework.modules.base import merge_findings
from recon_framework.targets import Target

__all__ = ["AuthorizationRequiredError", "RunReport", "plan_modules", "run"]


class AuthorizationRequiredError(PermissionError):
    """Active and intrusive profiles touch the target; they need explicit confirmation."""


@dataclass
class Selection:
    selected: list[Module] = field(default_factory=list)
    excluded: dict[str, str] = field(default_factory=dict)  # module -> reason


@dataclass
class RunReport:
    target: Target
    profile: Level
    started_at: str
    finished_at: str
    outdir: Path
    results: list[ModuleResult]
    excluded: dict[str, str]
    findings: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "recon-framework",
            "version": __version__,
            "target": self.target.value,
            "target_kind": self.target.kind.value,
            "profile": self.profile.name.lower(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "summary": summarize(self.findings, self.results),
            "findings": self.findings,
            "modules": [r.to_dict() for r in self.results],
            "excluded": self.excluded,
        }


def summarize(findings: dict[str, Any], results: Sequence[ModuleResult]) -> dict[str, Any]:
    statuses: dict[str, int] = {}
    for r in results:
        statuses[r.status] = statuses.get(r.status, 0) + 1
    return {
        "subdomains": len(findings.get("subdomains", [])),
        "addresses": len(findings.get("addresses", [])),
        "open_ports": len(findings.get("open_ports", [])),
        "live_hosts": len(findings.get("live_hosts", [])),
        "secrets": len(findings.get("secrets", [])),
        "module_status": dict(sorted(statuses.items())),
    }


def plan_modules(
    target: Target,
    profile: Level,
    *,
    modules: Iterable[Module] | None = None,
    enabled: Callable[[str], bool] = lambda _: True,
    only: set[str] | None = None,
    skip: set[str] | None = None,
    code_path: Path | None = None,
) -> Selection:
    """Decide which modules run, and record why the others do not."""
    selection = Selection()
    all_modules = list(modules) if modules is not None else default_modules()
    known = {m.name for m in all_modules}
    for name in (only or set()) | (skip or set()):
        if name not in known:
            raise ValueError(f"unknown module {name!r}; see --list-modules")
    for module in all_modules:
        reason = None
        if only and module.name not in only:
            reason = "not in --only"
        elif skip and module.name in skip:
            reason = "in --skip"
        elif not enabled(module.name):
            reason = "disabled in config"
        elif module.level > profile:
            reason = f"needs the {module.level.name.lower()} profile"
        elif not module.applies_to(target):
            reason = f"not applicable to a {target.kind.value} target"
        elif module.needs_code_path and code_path is None:
            reason = "needs --code-path"
        if reason:
            selection.excluded[module.name] = reason
        else:
            selection.selected.append(module)
    return selection


def run(
    target: Target,
    profile: Level,
    outdir: Path,
    *,
    authorized: bool = False,
    modules: Iterable[Module] | None = None,
    enabled: Callable[[str], bool] = lambda _: True,
    only: set[str] | None = None,
    skip: set[str] | None = None,
    code_path: Path | None = None,
    timeout: float = 600.0,
    options: dict[str, Any] | None = None,
    dry_run: bool = False,
    which: Callable[[str], str | None] = shutil.which,
    on_result: Callable[[ModuleResult], None] | None = None,
) -> RunReport:
    """Run every selected module and write ``summary.json`` into ``outdir``."""
    if profile > Level.PASSIVE and not authorized:
        raise AuthorizationRequiredError(
            f"the {profile.name.lower()} profile sends traffic to {target.value}; "
            "re-run with --authorized only if you own it or have written permission to test it"
        )
    selection = plan_modules(
        target, profile, modules=modules, enabled=enabled, only=only, skip=skip, code_path=code_path
    )
    ctx = RunContext(
        target=target,
        outdir=outdir,
        timeout=timeout,
        code_path=code_path,
        options=dict(options or {}),
        dry_run=dry_run,
        which=which,
    )
    if not dry_run:
        outdir.mkdir(parents=True, exist_ok=True)
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    results: list[ModuleResult] = []
    findings: dict[str, Any] = {}
    for module in selection.selected:
        t0 = time.monotonic()
        try:
            result = module.run(ctx)
        except Exception as exc:  # a broken module must not end the whole run
            result = module.result("failed", detail=f"crashed: {type(exc).__name__}: {exc}")
            result.duration_s = time.monotonic() - t0
        results.append(result)
        merge_findings(findings, result.findings)
        if on_result is not None:
            on_result(result)
    for key, value in findings.items():
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            findings[key] = sorted(set(value))
    report = RunReport(
        target=target,
        profile=profile,
        started_at=started,
        finished_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        outdir=outdir,
        results=results,
        excluded=selection.excluded,
        findings=findings,
    )
    if not dry_run:
        (outdir / "summary.json").write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
    return report
