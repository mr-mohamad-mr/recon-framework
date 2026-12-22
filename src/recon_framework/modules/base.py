"""Module contract shared by built-in (pure Python) and external-tool modules."""

from __future__ import annotations

import shutil
import subprocess
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any

from recon_framework.targets import Target, TargetKind

__all__ = [
    "ALL_KINDS",
    "Level",
    "Module",
    "ModuleResult",
    "RunContext",
    "Status",
    "Step",
    "ToolModule",
]

ALL_KINDS = frozenset(TargetKind)
Findings = dict[str, Any]


class Level(IntEnum):
    """How much a module touches the target. Profiles run every level up to theirs."""

    PASSIVE = 0  # third-party data sources, DNS resolvers, local files; no packets to the target
    ACTIVE = 1  # light, low-volume contact with the target (service scan of top ports, one HTTP request)
    INTRUSIVE = 2  # high volume or enumeration (full port range, masscan, user enumeration, OS detection)

    @classmethod
    def parse(cls, value: str) -> Level:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            choices = ", ".join(level.name.lower() for level in cls)
            raise ValueError(f"unknown profile {value!r}; choose one of: {choices}") from exc


class Status:
    OK = "ok"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"
    TIMEOUT = "timeout"
    PLANNED = "planned"  # dry run


@dataclass
class RunContext:
    """Everything a module needs for one run."""

    target: Target
    outdir: Path
    timeout: float = 600.0
    code_path: Path | None = None
    options: dict[str, Any] = field(default_factory=dict)
    dry_run: bool = False
    which: Callable[[str], str | None] = shutil.which

    def module_dir(self, name: str) -> Path:
        path = self.outdir / name
        if not self.dry_run:
            path.mkdir(parents=True, exist_ok=True)
        return path


@dataclass
class ModuleResult:
    name: str
    level: str
    status: str
    detail: str = ""
    commands: list[list[str]] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    findings: Findings = field(default_factory=dict)
    duration_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "level": self.level,
            "status": self.status,
            "detail": self.detail,
            "commands": self.commands,
            "artifacts": self.artifacts,
            "findings": self.findings,
            "duration_s": round(self.duration_s, 3),
        }


class Module(ABC):
    """A unit of recon work."""

    name: str = ""
    description: str = ""
    level: Level = Level.PASSIVE
    target_kinds: frozenset[TargetKind] = ALL_KINDS
    needs_code_path: bool = False

    def required_tools(self) -> tuple[str, ...]:
        """External executables this module calls (empty for pure-Python modules)."""
        return ()

    def applies_to(self, target: Target) -> bool:
        return target.kind in self.target_kinds

    def result(self, status: str, **kwargs: Any) -> ModuleResult:
        return ModuleResult(name=self.name, level=self.level.name.lower(), status=status, **kwargs)

    @abstractmethod
    def run(self, ctx: RunContext) -> ModuleResult:
        """Run the module and return its result. Must not raise for tool failures."""


@dataclass(frozen=True)
class Step:
    """One external command of a :class:`ToolModule`."""

    tool: str
    build: Callable[[RunContext, Path], list[str]]
    output: str  # file name inside the module folder; stdout is written here
    parse: Callable[[RunContext, Path], Findings] | None = None
    stdout_to_file: bool = True  # False when the tool writes ``output`` itself (e.g. ``-oN``)


def merge_findings(into: Findings, new: Findings) -> None:
    for key, value in new.items():
        if isinstance(value, list):
            existing = into.setdefault(key, [])
            for item in value:
                if item not in existing:
                    existing.append(item)
        elif isinstance(value, int) and not isinstance(value, bool) and isinstance(into.get(key), int):
            into[key] += value
        else:
            into[key] = value


class ToolModule(Module):
    """A module made of one or more external commands, run without a shell."""

    steps: Sequence[Step] = ()

    def required_tools(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(step.tool for step in self.steps))

    def run(self, ctx: RunContext) -> ModuleResult:
        started = time.monotonic()
        folder = ctx.outdir / self.name
        commands: list[list[str]] = []
        artifacts: list[str] = []
        findings: Findings = {}
        problems: list[str] = []
        ran = 0
        timed_out = False

        for step in self.steps:
            exe = ctx.which(step.tool)
            out_path = folder / step.output
            argv = step.build(ctx, out_path)
            if exe is None and not ctx.dry_run:
                problems.append(f"{step.tool} not installed")
                continue
            argv = [exe or step.tool, *argv]
            commands.append(argv)
            if ctx.dry_run:
                continue
            folder.mkdir(parents=True, exist_ok=True)
            err_path = out_path.with_name(out_path.name + ".stderr")
            try:
                with err_path.open("wb") as err:
                    if step.stdout_to_file:
                        with out_path.open("wb") as out:
                            proc = subprocess.run(  # noqa: S603 - argv list, no shell
                                argv, stdout=out, stderr=err, stdin=subprocess.DEVNULL, timeout=ctx.timeout, check=False
                            )
                    else:
                        proc = subprocess.run(  # noqa: S603 - argv list, no shell
                            argv,
                            stdout=err,
                            stderr=subprocess.STDOUT,
                            stdin=subprocess.DEVNULL,
                            timeout=ctx.timeout,
                            check=False,
                        )
            except subprocess.TimeoutExpired:
                timed_out = True
                problems.append(f"{step.tool} timed out after {ctx.timeout:g}s")
                continue
            except OSError as exc:
                problems.append(f"{step.tool} could not start: {exc}")
                continue
            if err_path.exists() and err_path.stat().st_size == 0:
                err_path.unlink()
            if out_path.exists():
                artifacts.append(str(out_path))
            if proc.returncode != 0:
                problems.append(f"{step.tool} exited with code {proc.returncode}")
                continue
            ran += 1
            if step.parse is not None and out_path.exists():
                merge_findings(findings, step.parse(ctx, out_path))

        duration = time.monotonic() - started
        if ctx.dry_run:
            return self.result(Status.PLANNED, commands=commands, duration_s=duration)
        detail = "; ".join(dict.fromkeys(problems))
        if ran == len(self.steps):
            status = Status.OK
        elif ran > 0:
            status = Status.PARTIAL
        elif not commands:
            status = Status.SKIPPED
        elif timed_out:
            status = Status.TIMEOUT
        else:
            status = Status.FAILED
        return self.result(
            status, detail=detail, commands=commands, artifacts=artifacts, findings=findings, duration_s=duration
        )
